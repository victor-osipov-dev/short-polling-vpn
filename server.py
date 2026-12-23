"""
VPN-сервер.

Принимает короткие GET-запросы на /poll. На каждый запрос:
1. Проверяет HMAC и временное окно (anti-replay).
2. Расшифровывает батч кадров, применяет их (открывает новые TCP-соединения
   по FLAG_NEW, пишет данные по FLAG_DATA, закрывает по FLAG_FIN).
3. Отдаёт клиенту всё, что успело накопиться от целевых хостов, одним
   зашифрованным блоком в теле ответа — с заранее известным Content-Length,
   без chunked-передачи и без удержания соединения открытым.

Данные, приходящие от целевого хоста (интернета) в промежутках между
опросами клиента, буферизуются в ServerSession.incoming фоновой задачей
_pump_remote_to_buffer — так short polling не теряет данные между запросами.
"""

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import socket
import struct
import time
from collections import deque

import aiohttp
from aiohttp import web

from protocol import (
    Frame, FLAG_NEW, FLAG_DATA, FLAG_FIN, FLAG_DNS, FLAG_PAD,
    PROTO_VERSION, RESP_STREAM_MAGIC,
    pack_frames, unpack_frames,
)
from crypto_utils import (
    derive_key, derive_hmac_key, encrypt, decrypt, verify,
    b64u_encode, b64u_decode,
)
from user_auth import UserAuth

logger = logging.getLogger("vpn-server")

# Максимальный payload одного рекорда в потоковом ответе (X-Proto: 2).
# Рекорд = [2B длина][AESGCM(кадр)]; длина записи должна влезать в 2 байта,
# т.е. 60000 + overhead(28) <= 65535. Мелкие рекорды позволяют клиенту
# писать данные в SOCKS5 по мере поступления, а не после полной загрузки
# огромного тела ответа (лечит WinError 64 на больших ответах).
STREAM_RECORD_SIZE = 60000
AES_GCM_OVERHEAD = 12 + 16  # nonce + tag

# X-Proto: 3 — надёжный режим. Сервер держит окно неподтверждённых кадров
# (unacked) и повторяет их, пока клиент не пришлёт X-Ack с последним
# непрерывно полученным seq. Без этого потерянный ответ poll-а навсегда
# вырезал кусок TCP-потока: TLS получал дырку и падал с
# SEC_E_DECRYPT_FAILURE / ERR_SSL_CIPHER_OPERATION_FAILED.
PROTO_RELIABLE = "3"

# Переотправка кадра, не подтверждённого за это время.
RELIABLE_RTO_SECONDS = 0.4
# Максимальный размер одного кадра в надёжном режиме: кадр должен целиком
# влезать в один рекорд, иначе ack по seq не может быть атомарным.
RELIABLE_CHUNK_SIZE = STREAM_RECORD_SIZE


def parse_acks(raw: str) -> dict[bytes, int]:
    """X-Ack: '<sid-hex>=<seq>,<sid-hex>=<seq>'. Битый заголовок просто
    игнорируется — доверять ему всё равно нельзя сильнее, чем HMAC."""
    acks: dict[bytes, int] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if not item or "=" not in item:
            continue
        sid_hex, _, seq_raw = item.partition("=")
        if len(sid_hex) != 32:
            continue
        try:
            sid = bytes.fromhex(sid_hex)
            seq = int(seq_raw)
        except ValueError:
            continue
        if seq >= 0:
            acks[sid] = seq
    return acks


def _auth_session_key(user_id: str, device_id: str) -> bytes:
    """Стабильный ключ сессий пользователя/устройства (32 байта)."""
    return hashlib.sha256(f"user:{user_id}:{device_id}".encode()).digest()


def _relay_mac(secret: str, method: str, path_qs: str, route: list[str],
               ts: str, body: bytes) -> str:
    message = (f"{method}\n{path_qs}\n{','.join(route)}\n{ts}\n"
               f"{hashlib.sha256(body).hexdigest()}").encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def _parse_route(raw: str) -> list[str]:
    if not raw:
        return []
    route = [part.strip() for part in raw.split(",") if part.strip()]
    if len(route) > 3 or len(set(route)) != len(route):
        return []
    if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", part) for part in route):
        return []
    return route


def _route_reject_reason(raw: str) -> str:
    if not raw:
        return "empty route"
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if len(parts) > 3:
        return f"too many hops ({len(parts)}), max 3"
    if len(set(parts)) != len(parts):
        dup = sorted({p for p in parts if parts.count(p) > 1})
        return f"duplicate node_id in route: {', '.join(dup)}"
    bad = [p for p in parts if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", p)]
    if bad:
        return f"invalid node_id: {', '.join(bad)}"
    return "invalid route"


def iter_stream_records(frames):
    """Генерирует зашифрованно-сырые plaintext каждого рекорда потокового
    ответа (без шифрования). Крупные DATA-кадры режутся на рекорды по
    STREAM_RECORD_SIZE."""
    for f in frames:
        if (f.flags & FLAG_DATA) and len(f.payload) > STREAM_RECORD_SIZE:
            for i in range(0, len(f.payload), STREAM_RECORD_SIZE):
                chunk = f.payload[i:i + STREAM_RECORD_SIZE]
                yield Frame(f.session_id, f.seq, FLAG_DATA, chunk).encode()
        else:
            yield f.encode()


def build_stream_response(enc_key, frames) -> bytes:
    """Собирает потоковый ответ целиком: magic + записи [2B len][AESGCM(кадр)].
    Используется в тестах; на проде ответ стримится по частям, чтобы не держать
    в памяти весь ответ (лечит OOM на больших закачках)."""
    out = bytearray(RESP_STREAM_MAGIC)
    for plain in iter_stream_records(frames):
        rec = encrypt(enc_key, plain)
        out += struct.pack("!H", len(rec)) + rec
    return bytes(out)


# ── Фейковый контент для повторных / невалидных запросов ──────────────
# Если запрос не прошёл проверку протокола (повтор из истории CDN, отсутствие
# параметров, устаревший timestamp), мы НЕ отдаём ошибки протокола (missing
# params / bad mac / stale) — они палят туннель. Вместо этого отвечаем
# правдоподобным контентом под тип URL (js/css/json/картинка и т.п.), а для
# всего остального — HTML-заглушкой 404. Ошибки протокола доступны только при
# заголовке X-Debug: 1 (диагностика своего клиента).

TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\x7f"
    b"\x1f\x00\x07\x06\x01\x80/\x9e\x17\x00\x00\x00\x00IEND\xaeB`\x82"
)

_FAKE_TEXT = {
    "application/javascript; charset=utf-8": (
        "/* __g.rev 2026.08.14 */\n"
        "var __g={rev:1,cache:true,ready:false};\n"
        "function __ready(f){if(document.readyState!=='loading')f();"
        "else document.addEventListener('DOMContentLoaded',f)}\n"
        "__ready(function(){__g.ready=true});\n"
    ),
    "text/css; charset=utf-8": (
        ":root{--a:#3b82f6}\n*{box-sizing:border-box}\n"
        "html,body{margin:0;height:100%}\n"
        "body{font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;"
        "background:#f8fafc;color:#0f172a}\n"
    ),
    "application/json; charset=utf-8": '{"ok":true,"version":1,"status":"OK","data":[]}\n',
    "application/xml; charset=utf-8": '<?xml version="1.0" encoding="UTF-8"?><root><status>OK</status></root>\n',
    "text/plain; charset=utf-8": "OK\n",
    "application/vnd.apple.mpegurl": (
        "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:6\n"
        "#EXT-X-MEDIA-SEQUENCE:0\n#EXTINF:6.0,\n/media/segment001.ts\n"
        "#EXTINF:6.0,\n/media/segment002.ts\n#EXT-X-ENDLIST\n"
    ),
    "image/svg+xml": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16">'
        '<rect width="16" height="16" fill="#e2e8f0"/></svg>\n'
    ),
}

# Расширение (нижний регистр, с точкой) -> content-type
_FAKE_EXT = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".svg": "image/svg+xml",
    ".m3u8": "application/vnd.apple.mpegurl",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".avif": "image/avif",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".ttf": "font/ttf",
    ".otf": "font/otf",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mkv": "video/x-matroska",
    ".ts": "video/mp2t",
    ".mp3": "audio/mpeg",
    ".ogg": "audio/ogg",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".wav": "audio/wav",
    ".zip": "application/zip",
    ".gz": "application/gzip",
    ".tar": "application/x-tar",
    ".apk": "application/vnd.android.package-archive",
    ".pdf": "application/pdf",
    ".exe": "application/octet-stream",
    ".bin": "application/octet-stream",
}

_FAKE_JSON_PREFIXES = (
    "/api/", "/config", "/health", "/status", "/manifest",
    "/locales/", "/i18n/", "/edge/", "/cdn/config", "/content/",
)


def fake_response(request) -> web.Response:
    """Возвращает правдоподобный ответ под тип URL; иначе 404-заглушку."""
    path = request.path.lower()
    for prefix in _FAKE_JSON_PREFIXES:
        if path.startswith(prefix):
            ct = "application/json"
            return web.Response(body=_FAKE_TEXT["application/json; charset=utf-8"].encode(),
                                headers={"Content-Type": ct, "Cache-Control": "public, max-age=3600"})
    for ext, ct in _FAKE_EXT.items():
        if path.endswith(ext):
            body = _FAKE_TEXT.get(ct, TINY_PNG)
            if isinstance(body, str):
                body = body.encode()
            return web.Response(body=body,
                                headers={"Content-Type": ct, "Cache-Control": "public, max-age=3600"})
    return web.Response(
        status=404,
        headers={"Content-Type": "text/html; charset=utf-8"},
        body=('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
              '<title>404 Not Found</title></head><body><center>'
              '<h1>404 Not Found</h1><p>The requested URL was not found on '
              'this server.</p></center></body></html>'),
    )


async def socks5_open(proxy: str, host: str, port: int, timeout: float = 10):
    """Открыть TCP-соединение к host:port через SOCKS5-прокси (без авторизации).

    Используется для выхода через внешние VLESS-узлы: на сервере крутится
    xray с локальными socks-inbound'ами, каждый из которых смотрит в свой
    outbound. proxy задаётся строкой "127.0.0.1:1101".
    """
    phost, _, pport = proxy.rpartition(":")
    if not phost or not pport.isdigit():
        raise OSError("bad socks5 proxy address %r" % proxy)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(phost.strip("[]"), int(pport)), timeout=timeout)
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        if await reader.readexactly(2) != b"\x05\x00":
            raise OSError("socks5: proxy requires authentication")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if isinstance(ip, ipaddress.IPv4Address):
            addr = b"\x01" + ip.packed
        elif isinstance(ip, ipaddress.IPv6Address):
            addr = b"\x04" + ip.packed
        else:
            name = host.encode("idna")
            if len(name) > 255:
                raise OSError("socks5: hostname too long")
            addr = b"\x03" + bytes([len(name)]) + name
        writer.write(b"\x05\x01\x00" + addr + struct.pack("!H", int(port)))
        await writer.drain()
        head = await reader.readexactly(4)
        if head[0] != 5 or head[1] != 0:
            raise OSError("socks5: connect rejected (code %d)" % head[1])
        atyp = head[3]
        if atyp == 1:
            await reader.readexactly(4)
        elif atyp == 3:
            await reader.readexactly((await reader.readexactly(1))[0])
        elif atyp == 4:
            await reader.readexactly(16)
        else:
            raise OSError("socks5: bad address type %d" % atyp)
        await reader.readexactly(2)
        return reader, writer
    except BaseException:
        writer.close()
        raise


_relay_http_session: aiohttp.ClientSession | None = None


def _relay_session() -> aiohttp.ClientSession:
    """Одна общая keep-alive сессия для relay-запросов к соседним узлам."""
    global _relay_http_session
    if _relay_http_session is None or _relay_http_session.closed:
        connector = aiohttp.TCPConnector(
            limit=128,
            limit_per_host=64,
            keepalive_timeout=10,
            enable_cleanup_closed=True,
        )
        _relay_http_session = aiohttp.ClientSession(connector=connector)
    return _relay_http_session


async def _close_relay_session() -> None:
    global _relay_http_session
    session = _relay_http_session
    _relay_http_session = None
    if session is not None and not session.closed:
        await session.close()


async def _reset_relay_session() -> None:
    try:
        await _close_relay_session()
    except Exception:
        pass


async def relay_forward(app, request: web.Request, route: list[str],
                        next_id: str, body: bytes,
                        self_id: str = "") -> web.Response:
    """Форвардит poll на следующий узел цепочки (payload не расшифровывается).

    self_id — id, под которым этот узел записан в маршруте. Он может
    отличаться от node_id, если у сервера несколько входных имён
    (например, прямое и через CDN); следующий узел сверяет именно его.
    """
    base = (app.get("peers") or {}).get(next_id)
    secret = app.get("relay_secret") or ""
    if not base or not secret:
        return fake_response(request)
    headers = {}
    for key in ("X-Cid", "X-Mac", "X-Proto", "X-Data", "X-User", "X-Device", "X-Ack"):
        value = request.headers.get(key)
        if value is not None:
            headers[key] = value
    # Клиент шлёт идентификаторы в верхнем регистре (иначе CDN отдаёт 403),
    # а узлы-соседи могут работать на старой версии, где MAC считается по
    # значению как есть. Опускаем регистр: MAC у клиента считался по нижнему.
    for key in ("X-User", "X-Device"):
        if headers.get(key):
            headers[key] = headers[key].lower()
    headers["X-Route"] = ",".join(route)
    ts = str(int(time.time()))
    headers["X-Relay-Id"] = self_id or app.get("node_id", "")
    headers["X-Relay-Ts"] = ts
    headers["X-Relay-Mac"] = _relay_mac(
        app.get("relay_secret", ""), "POST", request.path_qs, route, ts, body
    )
    url = str(base).rstrip("/") + request.path_qs
    timeout = aiohttp.ClientTimeout(total=2.4, connect=1.5, sock_connect=1.5, sock_read=1.8)
    last_exc = None
    for attempt in range(4):
        try:
            session = _relay_session()
            async with session.post(url, data=body, headers=headers, timeout=timeout) as resp:
                payload = await resp.read()
                ct = resp.headers.get("Content-Type", "")
                logger.debug("relay ok %s: status=%s ct=%s len=%s", next_id, resp.status, ct, len(payload))
                if resp.status != 200 or "octet-stream" not in ct.lower() or not payload:
                    logger.debug(
                        "relay to %s bad response: status=%s ct=%s len=%s path=%s route=%s",
                        next_id, resp.status, ct, len(payload), request.path, route,
                    )
                out_headers = {}
                for key in ("Content-Type", "Cache-Control", "X-Proto"):
                    if key in resp.headers:
                        out_headers[key] = resp.headers[key]
                return web.Response(status=resp.status, body=payload, headers=out_headers)
        except Exception as exc:
            last_exc = exc
            if attempt < 3:
                await _reset_relay_session()
                await asyncio.sleep(0.05 + 0.05 * attempt)
                continue
    logger.warning("relay to %s failed after 4 attempts: %s", next_id, last_exc)
    return fake_response(request)


async def subscription_proxy_handler(request: web.Request) -> web.Response:
    """Проксирует /sub/<token> в локальную admin-панель.

    Панель слушает только 127.0.0.1 и доступна админу через SSH-туннель,
    но подписка должна быть доступна клиентам снаружи — поэтому отдаём
    её через VPN-сервер (8443, TLS).
    """
    base = request.app.get("admin_service_url")
    token = request.match_info.get("token", "")
    if not base or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", token):
        return fake_response(request)
    try:
        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(f"{base}/sub/{token}") as resp:
                body = await resp.read()
                return web.Response(
                    status=resp.status,
                    body=body,
                    content_type=resp.content_type,
                    headers={"Cache-Control": "no-store"},
                )
    except Exception:
        return fake_response(request)


async def ai_report_proxy_handler(request: web.Request) -> web.Response:
    """Accept an AI report from an Android client and store it via admin panel."""
    base = request.app.get("admin_service_url")
    if not base:
        return web.json_response({"ok": False, "error": "report service unavailable"}, status=503)
    try:
        body = await request.read()
    except Exception:
        return web.json_response({"ok": False, "error": "bad body"}, status=400)
    if not body or len(body) > 1_000_000:
        return web.json_response({"ok": False, "error": "empty or too large"}, status=400)
    headers = {}
    for key in ("X-AI-Token", "Content-Type", "User-Agent"):
        if key in request.headers:
            headers[key] = request.headers[key]
    try:
        timeout = aiohttp.ClientTimeout(total=15)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(f"{base}/ai/report", data=body, headers=headers) as resp:
                payload = await resp.read()
                return web.Response(
                    status=resp.status,
                    body=payload,
                    content_type=resp.content_type or "application/json",
                    headers={"Cache-Control": "no-store"},
                )
    except Exception as exc:
        logger.warning("ai report proxy failed: %s", exc)
        return web.json_response({"ok": False, "error": "report service unavailable"}, status=503)


async def replication_proxy_handler(request: web.Request) -> web.Response:
    """Проксирует /replicate/ops в admin-панель на localhost.

    Подпись запроса проверяет панель по публичным ключам peers.
    """
    base = request.app.get("admin_service_url")
    if not base:
        return fake_response(request)
    body = await request.read()
    headers = {
        k: request.headers[k]
        for k in ("X-Node-Id", "X-Node-Ts", "X-Node-Sig", "Content-Type")
        if k in request.headers
    }
    url = f"{base}/replicate/ops"
    if request.query_string:
        url += "?" + request.query_string
    try:
        timeout = aiohttp.ClientTimeout(total=20)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.request(
                request.method, url, data=body if request.method == "POST" else None,
                headers=headers,
            ) as resp:
                payload = await resp.read()
                return web.Response(
                    status=resp.status,
                    body=payload,
                    content_type=resp.content_type,
                    headers={"Cache-Control": "no-store"},
                )
    except Exception:
        return fake_response(request)


async def rules_proxy_handler(request: web.Request) -> web.Response:
    """Проксирует /rules/<name> в admin-панель (публичные списки)."""
    base = request.app.get("admin_service_url")
    name = request.match_info.get("name", "")
    if not base or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name):
        return fake_response(request)
    try:
        timeout = aiohttp.ClientTimeout(total=15)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(f"{base}/rules/{name}") as resp:
                body = await resp.read()
                headers = {}
                if "Cache-Control" in resp.headers:
                    headers["Cache-Control"] = resp.headers["Cache-Control"]
                return web.Response(
                    status=resp.status,
                    body=body,
                    content_type=resp.content_type,
                    headers=headers,
                )
    except Exception:
        return fake_response(request)


def enable_tcp_keepalive(transport) -> None:
    """Включает TCP keepalive на сокете, чтобы idle-соединения не резались
    таймаутами, а реально мёртвые — закрывались ОС."""
    sock = transport.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 15)
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 4)
    except OSError:
        pass


class ServerSession:
    def __init__(self, session_id: bytes, writer: asyncio.StreamWriter):
        self.session_id = session_id
        self.writer = writer
        self.reader: asyncio.StreamReader | None = None
        self.incoming = bytearray()
        self.seq = 0
        self.fin_pending = False
        self.closed = False
        self.pump_task: asyncio.Task | None = None
        # Окно надёжной доставки (X-Proto: 3): кадры, отправленные клиенту,
        # но ещё не подтверждённые. Элемент: [seq, payload|None, sent_at,
        # attempts, flags].
        self.unacked: deque = deque()
        self.unacked_bytes = 0
        self.acked = 0
        self.fin_seq: int | None = None

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq

    def close(self) -> None:
        """Полностью закрывает сессию: отменяет пум-таск и сокет, чтобы
        не копить FD/таски/буферы при клиентском FIN или реапе."""
        self.closed = True
        if self.pump_task is not None and not self.pump_task.done():
            self.pump_task.cancel()
        try:
            self.writer.close()
        except Exception:
            pass


def _dns_question(query: bytes):
    """Return (qtype, question_end) for a valid standard single-question DNS query."""
    if len(query) < 12:
        return None, None
    try:
        qd = struct.unpack_from("!H", query, 4)[0]
        flags = struct.unpack_from("!H", query, 2)[0]
    except struct.error:
        return None, None
    if qd != 1 or flags & 0x8000:  # single question, must be a query (QR=0)
        return None, None
    off = 12
    while off < len(query):
        ln = query[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0:  # no compression pointers expected in a question
            return None, None
        off += 1 + ln
        if off > len(query):
            return None, None
    if off + 4 > len(query):
        return None, None
    qtype, _qclass = struct.unpack_from("!HH", query, off)
    return qtype, off + 4


def _dns_nodata(query: bytes, qend: int) -> bytes:
    """NOERROR/NODATA response preserving the question (used to drop AAAA/SVCB)."""
    header = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0)
    return header + query[12:qend]


class SessionManager:
    def __init__(self, max_chunk_bytes: int, idle_timeout: int, dns_resolver: str = "8.8.8.8",
                 dns_port: int = 53, max_frames: int = 16):
        self.clients: dict = {}   # client_id -> {session_id: ServerSession}
        self.last_seen: dict = {}  # client_id -> monotonic timestamp
        self.lock = asyncio.Lock()
        self.max_chunk_bytes = max_chunk_bytes
        self.max_frames = max(1, max_frames)
        self._incoming_cap = max_chunk_bytes * 2  # мягкий предел буфера сессии (backpressure)
        self._pending_data_cap = max_chunk_bytes * 16  # предел накопления данных для pending-сессии
        # Надёжный режим (X-Proto: 3).
        self.reliable_chunk = min(max_chunk_bytes, RELIABLE_CHUNK_SIZE)
        self.reliable_window = max(self.reliable_chunk * 8, 512 * 1024)
        self.reliable_rto = RELIABLE_RTO_SECONDS
        self.idle_timeout = idle_timeout
        self._pending_opens: dict[bytes, set[bytes]] = {}
        self._pending_data: dict[bytes, dict[bytes, list[bytes]]] = {}
        self._dns_replies: dict[bytes, dict[bytes, bytes]] = {}  # client_id -> {sid: dns_response}
        # Сессии, о которых сервер не знает (например, после рестарта/падения
        # сервера): клиент продолжает слать DATA/FIN по старым sid. Отвечаем
        # ему FIN, чтобы приложение закрыло зависший TCP-сокет и переподключилось,
        # а не ждало ответа в чёрной дыре.
        self._orphan_fins: dict[bytes, set[bytes]] = {}
        # Резолверы перебираются по порядку при таймауте/ошибке. 8.8.8.8 молча
        # дропает запросы с EDNS0-паддингом (шлёт happ DoU), 1.1.1.1 отвечает.
        self._dns_resolvers = [(host.strip(), int(port)) for host, port in
                               self._parse_resolvers(dns_resolver, dns_port)]

    @staticmethod
    def _parse_resolvers(dns_resolver: str, dns_port: int):
        """Принимает '8.8.8.8' или '8.8.8.8:53,1.1.1.1:53'."""
        items = [part.strip() for part in dns_resolver.split(",") if part.strip()]
        for part in items:
            if ":" in part:
                h, p = part.rsplit(":", 1)
                try:
                    yield h.strip(), int(p)
                except ValueError:
                    yield part, dns_port
            else:
                yield part, dns_port
        if not items:
            yield dns_resolver, dns_port

    async def handle_incoming(self, client_id: bytes, frames, egress: str = None):
        cid = client_id.hex()[:8]
        async with self.lock:
            self.last_seen[client_id] = time.monotonic()
            self.clients.setdefault(client_id, {})

        logger.debug(f"[server] handling {len(frames)} frames from client {cid}")
        for f in frames:
            sid = f.session_id.hex()[:8]
            if f.flags & FLAG_NEW:
                host, port = f.parse_new_target()
                logger.info(f"[server] NEW: client {cid} -> session {sid} (target {host}:{port})")
                async with self.lock:
                    self._pending_opens.setdefault(client_id, set()).add(f.session_id)
                asyncio.create_task(self._open_remote(client_id, f.session_id, host, port,
                                                     egress))
            elif f.flags & FLAG_DNS:
                logger.debug(f"[server] DNS: client {cid} query {len(f.payload)}B (sid {sid})")
                asyncio.create_task(self._resolve_dns(client_id, f.session_id, f.payload))
            elif f.flags & FLAG_DATA:
                async with self.lock:
                    sess = self.clients.get(client_id, {}).get(f.session_id)
                if sess is not None and not sess.closed:
                    try:
                        logger.debug(f"[server] DATA: session {sid} writing {len(f.payload)} bytes to remote")
                        sess.writer.write(f.payload)
                        await sess.writer.drain()
                    except Exception as e:
                        logger.error(f"[server] session {sid} write failed: {e}")
                        sess.closed = True
                else:
                    async with self.lock:
                        if client_id in self._pending_opens and f.session_id in self._pending_opens[client_id]:
                            buf = self._pending_data.setdefault(client_id, {}).setdefault(f.session_id, [])
                            used = sum(len(b) for b in buf if b is not None)
                            if used + len(f.payload) > self._pending_data_cap:
                                logger.warning(f"[server] DATA: dropping {len(f.payload)}B, pending session {sid} buffer full")
                            else:
                                buf.append(f.payload)
                                logger.debug(f"[server] DATA: buffered {len(f.payload)} bytes for pending session {sid}")
                        else:
                            logger.warning(f"[server] DATA: session {sid} not found or closed; sending FIN")
                            self._orphan_fins.setdefault(client_id, set()).add(f.session_id)
            elif f.flags & FLAG_PAD:
                logger.debug(f"[server] PAD: client {cid} ignored {len(f.payload)}B (sid {sid})")
            elif f.flags & FLAG_FIN:
                logger.info(f"[server] FIN: session {sid}")
                async with self.lock:
                    sess = self.clients.get(client_id, {}).get(f.session_id)
                if sess is not None:
                    sess.close()
                else:
                    async with self.lock:
                        if client_id in self._pending_opens and f.session_id in self._pending_opens[client_id]:
                            self._pending_data.setdefault(client_id, {}).setdefault(f.session_id, []).append(None)
                            logger.debug(f"[server] FIN: buffered for pending session {sid}")
                        else:
                            self._orphan_fins.setdefault(client_id, set()).add(f.session_id)
                            logger.debug(f"[server] FIN: unknown session {sid}; echoing FIN")

    async def _queue_fin(self, client_id: bytes, session_id: bytes):
        async with self.lock:
            self._orphan_fins.setdefault(client_id, set()).add(session_id)

    async def _open_remote(self, client_id: bytes, session_id: bytes, host: str, port: int,
                           egress: str = None):
        logger.debug(f"[server] attempting to connect to {host}:{port}"
                     + (f" via {egress}" if egress else ""))
        # Android Private DNS (DoT) на старых клиентах (1.1.10) пробует
        # VPN-DNS 1.1.1.1:853. Не даём ей висеть в remote-connect: сразу
        # закрываем сессию, чтобы резолвер мгновенно откатился на UDP DNS.
        if port == 853 and host in ("1.1.1.1", "10.8.0.1", "8.8.8.8"):
            logger.info(f"[server] reject DoT probe {host}:{port} for session {session_id.hex()[:8]}")
            self._cleanup_pending(client_id, session_id)
            await self._queue_fin(client_id, session_id)
            return
        try:
            if egress:
                connect = socks5_open(egress, host, port)
            else:
                connect = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(connect, timeout=10)
        except asyncio.TimeoutError:
            logger.error(f"[server] timeout connecting to {host}:{port}")
            self._cleanup_pending(client_id, session_id)
            await self._queue_fin(client_id, session_id)
            return
        except Exception as e:
            logger.error(f"[server] connect to {host}:{port} failed: {e}")
            self._cleanup_pending(client_id, session_id)
            await self._queue_fin(client_id, session_id)
            return
        sess = ServerSession(session_id, writer)
        sess.reader = reader
        enable_tcp_keepalive(writer.transport)

        buffered = []
        async with self.lock:
            self.clients.setdefault(client_id, {})[session_id] = sess
            self._cleanup_pending_locked(client_id, session_id)
            buffered = self._pending_data.get(client_id, {}).pop(session_id, [])

        logger.debug(f"[server] opened remote {host}:{port} for session {session_id.hex()[:8]}")

        if buffered:
            for data in buffered:
                if data is None:
                    logger.info(f"[server] closing session immediately (FIN was buffered)")
                    sess.closed = True
                    try:
                        sess.writer.close()
                    except Exception:
                        pass
                    return
                sess.writer.write(data)
            try:
                await sess.writer.drain()
                logger.debug(f"[server] flushed {len(buffered)} buffered frames for session {session_id.hex()[:8]}")
            except Exception as e:
                logger.error(f"[server] flush failed for session {session_id.hex()[:8]}: {e}")

        sess.pump_task = asyncio.create_task(self._pump_remote_to_buffer(reader, sess))
        return sess

    def _cleanup_pending_locked(self, client_id: bytes, session_id: bytes):
        if client_id in self._pending_opens:
            self._pending_opens[client_id].discard(session_id)
            if not self._pending_opens[client_id]:
                del self._pending_opens[client_id]

    async def _cleanup_pending(self, client_id: bytes, session_id: bytes):
        async with self.lock:
            self._cleanup_pending_locked(client_id, session_id)
            self._pending_data.get(client_id, {}).pop(session_id, None)

    async def _pump_remote_to_buffer(self, reader: asyncio.StreamReader, sess: ServerSession):
        sid = sess.session_id.hex()[:8]
        try:
            while True:
                # Backpressure: не читаем из remote, пока клиент не забрал
                # накопленное — иначе буфер сессии растёт безгранично (OOM).
                while True:
                    async with self.lock:
                        full = (len(sess.incoming) + sess.unacked_bytes) > self._incoming_cap
                    if not full:
                        break
                    await asyncio.sleep(0.05)
                data = await reader.read(self.max_chunk_bytes)
                if not data:
                    logger.debug(f"[server] session {sid} got EOF from remote")
                    break
                logger.debug(f"[server] pump: session {sid} buffered {len(data)} bytes from remote")
                async with self.lock:
                    sess.incoming.extend(data)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"[server] pump error for session {sid}: {e}")
        finally:
            async with self.lock:
                sess.fin_pending = True
            logger.debug(f"[server] pump finished for session {sid}")

    async def _resolve_dns(self, client_id: bytes, session_id: bytes, query: bytes):
        """Резолвит raw DNS-запрос через резолверы (с fallback) и кладёт ответ в outbox клиента."""
        # Android не умеет корректно обрабатывать IPv6 через наш TUN (нет
        # IPv6-маршрута/DoT к виртуальному DNS). Отвечаем NODATA на AAAA и
        # HTTPS/SVCB-запросы, чтобы приложения сразу шли по IPv4 и не
        # пытались использовать HTTP/3 (QUIC), который через UDP-релей не
        # поддерживается. Невалидные пакеты (например, QUIC от старых
        # клиентов) не отправляем в DNS-резолверы.
        qtype, qend = _dns_question(query)
        if qend is None:
            logger.debug(f"[server] drop non-DNS FLAG_DNS payload from {client_id.hex()[:8]} ({len(query)}B)")
            return
        if qtype in (28, 64, 65):  # AAAA, SVCB, HTTPS
            reply = _dns_nodata(query, qend)
            async with self.lock:
                self._dns_replies.setdefault(client_id, {})[session_id] = reply
            return
        loop = asyncio.get_event_loop()
        last_error = None
        for host, port in self._dns_resolvers:
            fut = loop.create_future()

            class _Proto(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    if not fut.done():
                        fut.set_result(data)

                def error_received(self, exc):
                    if not fut.done():
                        fut.set_exception(exc)

            transport = None
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: _Proto(),
                    remote_addr=(host, port),
                )
                transport.sendto(query)
                reply = await asyncio.wait_for(fut, timeout=4)
            except Exception as e:
                last_error = e
                if transport is not None:
                    transport.close()
                continue
            finally:
                if transport is not None:
                    transport.close()

            if reply and len(reply) >= 12:
                async with self.lock:
                    self._dns_replies.setdefault(client_id, {})[session_id] = reply
                logger.debug(f"[server] DNS reply {len(reply)}B stored for sid {session_id.hex()[:8]}")
                return
            last_error = ValueError(f"bad reply len {len(reply) if reply else 0}")
        logger.error(f"[server] DNS resolve failed for sid {session_id.hex()[:8]}: {last_error}")

    async def collect_outgoing(self, client_id: bytes, acks: dict[bytes, int] | None = None):
        frames = []
        reliable = acks is not None
        now = time.monotonic()
        async with self.lock:
            dns_replies = self._dns_replies.pop(client_id, {})
            for sid, payload in dns_replies.items():
                frames.append(Frame(sid, 0, FLAG_DNS, payload))
            orphan_fins = self._orphan_fins.pop(client_id, None)
            if orphan_fins:
                for sid in orphan_fins:
                    frames.append(Frame(sid, 0, FLAG_FIN, b""))
            sessions = self.clients.get(client_id, {})
            dead = []
            for sid, sess in sessions.items():
                if reliable:
                    # Подтверждённые кадры больше не нужны.
                    ack = acks.get(sid, 0)
                    while sess.unacked and sess.unacked[0][0] <= ack:
                        item = sess.unacked.popleft()
                        sess.unacked_bytes -= len(item[1] or b"")
                    sess.acked = max(sess.acked, min(ack, sess.seq))

                    # Новые данные — в окно и в ответ.
                    while (sess.incoming
                           and sess.unacked_bytes < self.reliable_window
                           and len(frames) < self.max_frames):
                        chunk = bytes(sess.incoming[: self.reliable_chunk])
                        del sess.incoming[: len(chunk)]
                        sess.seq += 1
                        sess.unacked.append([sess.seq, chunk, now, 1, FLAG_DATA])
                        sess.unacked_bytes += len(chunk)
                        frames.append(Frame(sid, sess.seq, FLAG_DATA, chunk))

                    # Повтор неподтверждённого кадра (не больше одного за poll).
                    if len(frames) < self.max_frames:
                        for item in sess.unacked:
                            if now - item[2] < self.reliable_rto:
                                continue
                            item[2] = now
                            item[3] += 1
                            frames.append(Frame(sid, item[0], item[4], item[1] or b""))
                            break

                    # FIN тоже часть окна: потерянный FIN = вечно висящий сокет.
                    if ((sess.fin_pending or sess.closed)
                            and not sess.incoming and sess.fin_seq is None):
                        sess.seq += 1
                        sess.fin_seq = sess.seq
                        sess.unacked.append([sess.seq, None, now, 1, FLAG_FIN])
                        frames.append(Frame(sid, sess.seq, FLAG_FIN, b""))
                    elif sess.fin_seq is not None and sess.acked >= sess.fin_seq:
                        dead.append(sid)
                    continue

                if sess.incoming:
                    chunk = bytes(sess.incoming[: self.max_chunk_bytes])
                    del sess.incoming[: len(chunk)]
                    frames.append(Frame(sid, sess.next_seq(), FLAG_DATA, chunk))
                if sess.fin_pending and not sess.incoming:
                    frames.append(Frame(sid, sess.next_seq(), FLAG_FIN, b""))
                    dead.append(sid)
                elif sess.closed and not sess.incoming:
                    dead.append(sid)
            for sid in dead:
                del sessions[sid]
        return frames

    async def drop_client(self, client_id: bytes) -> None:
        """Закрывает все сессии клиента (например, при отключении пользователя)."""
        async with self.lock:
            sessions = self.clients.pop(client_id, {})
            self._pending_opens.pop(client_id, None)
            self._pending_data.pop(client_id, None)
            self._dns_replies.pop(client_id, None)
            self.last_seen.pop(client_id, None)
        for sess in sessions.values():
            sess.close()

    async def reap_idle_clients(self):
        """Периодически закрывает все сессии клиентов, которые давно не опрашивали сервер."""
        while True:
            await asyncio.sleep(30)
            now = time.monotonic()
            async with self.lock:
                stale = [cid for cid, t in self.last_seen.items() if now - t > self.idle_timeout]
                for cid in stale:
                    clients_sessions = self.clients.pop(cid, {})
                    for sess in clients_sessions.values():
                        sess.close()
                    # Полная очистка всего состояния клиента (пум-таски и сокеты уже
                    # закрыты в close(); чистим и pending-буферы, чтобы не копить память).
                    self._pending_opens.pop(cid, None)
                    self._pending_data.pop(cid, None)
                    self._dns_replies.pop(cid, None)
                    self.last_seen.pop(cid, None)
                    logger.info("reaped idle client %s", cid.hex()[:8])


async def poll_handler(request: web.Request):
    app = request.app
    debug = request.headers.get("X-Debug") == "1"
    qs = request.query
    ts = qs.get("t")
    cid_b64 = request.headers.get("X-Cid")
    mac = request.headers.get("X-Mac")

    # Каждый poll-запрос — это низкоуровневый шум (клиент опрашивает ~5-20 раз/с).
    # В INFO он не попадёт: это детальная отладка, доступная только в DEBUG.
    logger.debug("poll: method=%s path=%s ts=%s cid=%s mac=%s",
                 request.method, request.path, ts, cid_b64, bool(mac))

    if not all([cid_b64, ts, mac]):
        if debug:
            logger.warning("400 missing params: cid=%s ts=%s mac=%s", cid_b64 is not None, ts, mac is not None)
            return web.Response(status=400, text="missing params")
        return fake_response(request)

    read_body = await request.read()
    d_b64 = request.headers.get("X-Data")
    if not d_b64:
        d_b64 = read_body.decode()
    if not d_b64:
        d_b64 = qs.get("d")
    if not d_b64:
        if debug:
            logger.warning("400 missing data: cid=%s ts=%s X-Data=%s body_len=%s",
                           cid_b64, ts, bool(request.headers.get("X-Data")), len(read_body))
            return web.Response(status=400, text="missing data")
        return fake_response(request)

    try:
        client_id = b64u_decode(cid_b64)
        blob = b64u_decode(d_b64)
    except Exception as e:
        if debug:
            logger.warning("400 bad encoding: %s", e)
            return web.Response(status=400, text="bad encoding")
        return fake_response(request)

    # CDN (TurboFlare) рубит запросы, где в заголовке встречается UUID в нижнем
    # регистре, поэтому клиент отправляет идентификаторы в верхнем. Приводим к
    # нижнему до проверки MAC и поиска пользователя — тогда старые клиенты,
    # которые шлют обычный UUID, работают как раньше.
    user_id = (request.headers.get("X-User") or "").strip().lower() or None
    device_id = (request.headers.get("X-Device") or "").strip().lower() or None
    raw_route = request.headers.get("X-Route", "")
    route = _parse_route(raw_route)
    if raw_route and not route:
        if debug:
            logger.warning("403 %s: %s", _route_reject_reason(raw_route), raw_route)
        return fake_response(request)
    auth: UserAuth | None = app.get("user_auth")
    mgr: SessionManager = app["session_mgr"]

    if user_id or device_id:
        # Новый режим: пользователь + устройство, ключи из per-user секрета.
        if not (user_id and device_id and auth):
            if debug:
                logger.warning("403 incomplete user headers: user=%s device=%s",
                               bool(user_id), bool(device_id))
            return fake_response(request)
        session_client = _auth_session_key(user_id, device_id)
        secret = auth.authenticate(user_id, device_id)
        if secret is None:
            await mgr.drop_client(session_client)
            if debug:
                logger.warning("403 user disabled/unknown: user=%s device=%s", user_id, device_id)
            return fake_response(request)
        psk_b64 = base64.b64encode(secret).decode()
        hmac_key = derive_hmac_key(psk_b64)
        enc_key = derive_key(psk_b64)
        mac_data = (client_id + user_id.encode() + device_id.encode()
                    + raw_route.encode() + ts.encode() + blob)
    else:
        hmac_key = app["hmac_key"]
        enc_key = app["enc_key"]
        session_client = client_id
        mac_data = client_id + raw_route.encode() + ts.encode() + blob

    if not verify(hmac_key, mac_data, mac):
        if debug:
            from crypto_utils import sign as _sign
            expected = _sign(hmac_key, mac_data)
            logger.warning("403 bad mac: cid=%s user=%s ts=%s blob_len=%s d64_len=%s "
                           "got_mac=%s expected_mac=%s",
                           cid_b64, user_id, ts, len(blob), len(d_b64), mac, expected)
            return web.Response(status=403, text="bad mac")
        return fake_response(request)

    window = app["hmac_window_seconds"]
    try:
        ts_int = int(ts)
    except ValueError:
        if debug:
            logger.warning("400 bad timestamp: ts=%s", ts)
            return web.Response(status=400, text="bad timestamp")
        return fake_response(request)
    diff = abs(int(time.time()) - ts_int)
    if diff > window:
        if debug:
            logger.warning("403 stale request: ts=%s now=%s diff=%ss window=%ss", ts, int(time.time()), diff, window)
            return web.Response(status=403, text="stale request")
        return fake_response(request)

    if user_id:
        # Регистрируем устройство не чаще раза в минуту и проверяем лимиты.
        ok, reason = auth.touch_device(user_id, device_id, request.remote or "")
        if not ok:
            await mgr.drop_client(session_client)
            if debug:
                logger.warning("403 device rejected: user=%s device=%s reason=%s",
                               user_id, device_id, reason)
            return fake_response(request)

    # ── relay-цепочка ────────────────────────────────────────────────
    node_id = app.get("node_id") or ""
    node_ids = [node_id] + [str(alias) for alias in
                            (app.get("node_aliases") or []) if alias]
    egress = None
    if route:
        idx = next((i for i, hop in enumerate(route) if hop in node_ids), -1)
        if idx < 0:
            if debug:
                logger.warning("403 route %s does not include node %s", route, node_id)
            return fake_response(request)
        if user_id and auth:
            user_obj = auth.store.get_user(user_id)
            if user_obj and user_obj.allowed_hops and any(
                    hop not in user_obj.allowed_hops for hop in route):
                if debug:
                    logger.warning("403 route %s not allowed for user %s", route, user_id)
                return fake_response(request)
        if idx > 0:
            relay_secret = app.get("relay_secret") or ""
            relay_id = request.headers.get("X-Relay-Id", "")
            relay_ts = request.headers.get("X-Relay-Ts", "")
            relay_mac = request.headers.get("X-Relay-Mac", "")
            valid = False
            if relay_secret and relay_id == route[idx - 1]:
                try:
                    if abs(int(time.time()) - int(relay_ts)) <= 300:
                        expected = _relay_mac(
                            relay_secret, request.method, request.path_qs, route,
                            relay_ts, read_body,
                        )
                        valid = hmac.compare_digest(expected, relay_mac)
                except (ValueError, TypeError):
                    valid = False
            if not valid:
                if debug:
                    logger.warning("403 bad relay signature from %s for %s", relay_id, route)
                return fake_response(request)
        if idx < len(route) - 1:
            proxies = app.get("egress_proxies") or {}
            if route[idx + 1] in proxies:
                # Следующий hop — внешний VLESS-узел (xray socks). Кадры
                # обрабатываем локально, но соединения открываем через прокси.
                egress = proxies[route[idx + 1]]
            else:
                if not (app.get("relay_secret") and app.get("peers")):
                    return fake_response(request)
                return await relay_forward(app, request, route, route[idx + 1],
                                           read_body, route[idx])
        # idx == len(route)-1 — это exit, обрабатываем кадры локально.

    try:
        plaintext = decrypt(enc_key, blob)
        frames = unpack_frames(plaintext)
    except Exception as e:
        if debug:
            logger.warning("400 bad payload: %s", e)
        return web.Response(status=400, text="bad payload")

    # X-Proto: 3 — клиент умеет подтверждать приём (X-Ack). Тогда сервер
    # хранит окно неподтверждённых кадров и повторяет потерянные.
    proto = request.headers.get("X-Proto", "1")
    acks = parse_acks(request.headers.get("X-Ack", "")) if proto == PROTO_RELIABLE else None

    await mgr.handle_incoming(session_client, frames, egress=egress)
    out_frames = await mgr.collect_outgoing(session_client, acks)

    if proto in (PROTO_VERSION, PROTO_RELIABLE):
        # Потоковый формат: magic + независимо зашифрованные рекорды.
        # Стримим по частям с заранее известным Content-Length, чтобы не держать
        # весь ответ в памяти (OOM на больших закачках при 1GB RAM сервера).
        total = len(RESP_STREAM_MAGIC) + sum(
            2 + len(plain) + AES_GCM_OVERHEAD for plain in iter_stream_records(out_frames)
        )
        resp = web.StreamResponse(status=200)
        resp.content_type = "application/octet-stream"
        resp.content_length = total
        instance_id = app.get("instance_id", "")
        if instance_id:
            resp.headers["X-Server-Instance"] = instance_id
        if acks is not None:
            resp.headers["X-Proto"] = PROTO_RELIABLE
        await resp.prepare(request)
        try:
            await resp.write(RESP_STREAM_MAGIC)
            for plain in iter_stream_records(out_frames):
                rec = encrypt(enc_key, plain)
                await resp.write(struct.pack("!H", len(rec)) + rec)
        except (ConnectionError, ConnectionResetError, asyncio.CancelledError):
            # Клиент оборвал ответ (таймаут/смена сети). Данные остались в
            # окне unacked и будут повторены по X-Ack.
            logger.debug("poll response aborted by client")
        return resp

    resp_batch = pack_frames(out_frames)
    resp_blob = encrypt(enc_key, resp_batch)
    # Content-Length ставится aiohttp автоматически по длине body — ответ всегда
    # имеет заранее известную длину, никакого chunked transfer encoding.
    headers = {}
    instance_id = app.get("instance_id", "")
    if instance_id:
        headers["X-Server-Instance"] = instance_id
    return web.Response(body=resp_blob, content_type="application/octet-stream",
                        headers=headers)


def build_app(cfg: dict) -> web.Application:
    sec_cfg = cfg["security"]
    server_cfg = cfg["server"]

    # aiohttp по умолчанию отклоняет тела запросов > 1MB (413). Клиент шлёт
    # исходящие данные (до max_chunk_bytes на сессию, base64+шифрование ~1.5x)
    # в теле poll-запроса — поднимаем лимит с запасом на несколько сессий.
    max_chunk = int(server_cfg.get("max_chunk_bytes", 4096))
    client_max = max(max_chunk * 3, 16 * 1024 * 1024)

    app = web.Application(client_max_size=client_max)
    app["instance_id"] = os.urandom(8).hex()
    app["egress_proxies"] = {
        str(k): str(v) for k, v in (server_cfg.get("egress_proxies") or {}).items()
        if k and v
    }
    app["enc_key"] = derive_key(sec_cfg["psk"])
    app["hmac_key"] = derive_hmac_key(sec_cfg["psk"])
    app["hmac_window_seconds"] = int(sec_cfg.get("hmac_window_seconds", 30))

    users_cfg = cfg.get("users") or {}
    app["user_auth"] = None
    if users_cfg.get("db_path") and users_cfg.get("cluster_key"):
        app["user_auth"] = UserAuth(users_cfg["db_path"], users_cfg["cluster_key"])

    app["node_id"] = str(cfg.get("node_id") or server_cfg.get("node_id") or "")
    raw_aliases = cfg.get("node_aliases") or server_cfg.get("node_aliases") or []
    app["node_aliases"] = [str(a) for a in raw_aliases] if isinstance(
        raw_aliases, (list, tuple)) else []
    raw_peers = cfg.get("peers") or server_cfg.get("peers") or {}
    app["peers"] = ({str(k): str(v).rstrip("/") for k, v in raw_peers.items()}
                    if isinstance(raw_peers, dict) else {})
    app["relay_secret"] = str(cfg.get("relay_secret") or server_cfg.get("relay_secret") or "")
    app["session_mgr"] = SessionManager(
        max_chunk_bytes=int(server_cfg.get("max_chunk_bytes", 4096)),
        idle_timeout=int(server_cfg.get("idle_timeout_seconds", 120)),
        dns_resolver=str(server_cfg.get("dns_resolver", "8.8.8.8:53,1.1.1.1:53")),
        dns_port=int(server_cfg.get("dns_resolver_port", 53)),
        max_frames=int(server_cfg.get("max_frames_per_poll", 16)),
    )
    poll_path = server_cfg.get("poll_path", "/poll")
    app.router.add_route("GET", poll_path, poll_handler)
    app.router.add_route("POST", poll_path, poll_handler)

    # Публичная выдача подписок: проксируем в admin-панель на localhost.
    admin_cfg = cfg.get("admin") or {}
    admin_url = admin_cfg.get("service_url") or server_cfg.get("admin_service_url")
    if admin_url:
        app["admin_service_url"] = str(admin_url).rstrip("/")
        app.router.add_route("GET", "/sub/{token}", subscription_proxy_handler)
        app.router.add_route("GET", "/rules/{name}", rules_proxy_handler)
        app.router.add_route("GET", "/replicate/ops", replication_proxy_handler)
        app.router.add_route("POST", "/replicate/ops", replication_proxy_handler)
    app.router.add_route("POST", "/ai/report", ai_report_proxy_handler)
    # Клиент генерирует случайное "CDN-образное" продолжение пути поверх poll_path.
    # Принимаем любой путь как poll-хендлер (наиболее специфичные маршруты выше
    # имеют приоритет, этот catch-all ловит всё остальное).
    app.router.add_route("GET", "/{tail:.*}", poll_handler)
    app.router.add_route("POST", "/{tail:.*}", poll_handler)

    async def _start_background(app):
        app["reaper_task"] = asyncio.create_task(app["session_mgr"].reap_idle_clients())

    async def _stop_background(app):
        app["reaper_task"].cancel()
        auth = app.get("user_auth")
        if auth:
            auth.close()
        await _close_relay_session()

    app.on_startup.append(_start_background)
    app.on_cleanup.append(_stop_background)
    return app


def run_server(cfg: dict):
    server_cfg = cfg["server"]
    app = build_app(cfg)

    ssl_context = None
    tls_cfg = server_cfg.get("tls")
    if tls_cfg and tls_cfg.get("cert") and tls_cfg.get("key"):
        import ssl
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.load_cert_chain(tls_cfg["cert"], tls_cfg["key"])
    else:
        logger.warning("TLS not configured — running plain HTTP (only for local testing!)")

    web.run_app(app, host=server_cfg["bind_host"], port=server_cfg["bind_port"], ssl_context=ssl_context)