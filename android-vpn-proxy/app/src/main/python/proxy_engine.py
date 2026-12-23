"""
Short Polling VPN engine – adapted for Android + Chaquopy.
Protocol, crypto, SOCKS5 server, and polling loop in one file.
Config is read from JSON (passed by Kotlin via CONFIG_PATH env or default path).
"""

import asyncio
import base64
import hashlib
import hmac as hmac_mod
import json
import logging
import os
import random
import socket
import struct
import sys
import time
import threading
import uuid
from collections import defaultdict

import httpx

from subscription import load_and_apply
from split_routing import SplitRouter

logger = logging.getLogger("proxy")

# ── Protocol ──────────────────────────────────────────────────────────

FLAG_NEW = 1
FLAG_DATA = 2
FLAG_FIN = 4
FLAG_DNS = 8
FLAG_PAD = 16
SESSION_ID_LEN = 16
# Клиент шлёт X-Proto: 3 — потоковый ответ плюс подтверждения (X-Ack):
# сервер держит окно неподтверждённых кадров и повторяет потерянные, поэтому
# обрыв poll-ответа больше не вырезает кусок TCP-потока (и не ломает TLS).
PROTO_VERSION = "3"
RESP_STREAM_MAGIC = b"\x02\x00"
_FRAME_HEADER_FMT = "!16sIBI"
_FRAME_HEADER_LEN = struct.calcsize(_FRAME_HEADER_FMT)


class Frame:
    __slots__ = ("session_id", "seq", "flags", "payload")

    def __init__(self, session_id: bytes, seq: int, flags: int, payload: bytes = b""):
        if len(session_id) != SESSION_ID_LEN:
            raise ValueError("session_id must be 16 bytes")
        self.session_id = session_id
        self.seq = seq
        self.flags = flags
        self.payload = payload

    def encode(self) -> bytes:
        return struct.pack(_FRAME_HEADER_FMT, self.session_id,
                           self.seq & 0xFFFFFFFF, self.flags, len(self.payload)) + self.payload

    @classmethod
    def decode(cls, data: bytes, offset: int = 0):
        if offset + _FRAME_HEADER_LEN > len(data):
            raise ValueError("truncated frame header")
        sid, seq, flags, plen = struct.unpack_from(_FRAME_HEADER_FMT, data, offset)
        offset += _FRAME_HEADER_LEN
        if offset + plen > len(data):
            raise ValueError("truncated frame payload")
        payload = data[offset:offset + plen]
        offset += plen
        return cls(sid, seq, flags, payload), offset

    @classmethod
    def new_frame(cls, session_id: bytes, seq: int, host: str, port: int):
        host_b = host.encode()
        if len(host_b) > 255:
            raise ValueError("host too long")
        payload = struct.pack("!B", len(host_b)) + host_b + struct.pack("!H", port)
        return cls(session_id, seq, FLAG_NEW, payload)

    def parse_new_target(self):
        hl = self.payload[0]
        host = self.payload[1:1 + hl].decode()
        port = struct.unpack_from("!H", self.payload, 1 + hl)[0]
        return host, port


def pack_frames(frames) -> bytes:
    out = bytearray(struct.pack("!H", len(frames)))
    for f in frames:
        out += f.encode()
    return bytes(out)


PAD_TARGETS = (192, 256, 320, 384, 512, 640, 768)


def pad_frames(frames):
    """Дополняет poll случайным padding-кадром (FLAG_PAD)."""
    frames = list(frames)
    base = len(pack_frames(frames))
    if not frames:
        target = random.choice(PAD_TARGETS)
    else:
        target = base + random.randint(64, 256)
    need = target - base - _FRAME_HEADER_LEN
    if need <= 0:
        return frames
    return frames + [
        Frame(os.urandom(SESSION_ID_LEN), 0, FLAG_PAD, os.urandom(need))
    ]


def unpack_frames(data: bytes):
    if len(data) < 2:
        return []
    count = struct.unpack_from("!H", data, 0)[0]
    offset = 2
    frames = []
    for _ in range(count):
        f, offset = Frame.decode(data, offset)
        frames.append(f)
    return frames


def new_session_id() -> bytes:
    return os.urandom(SESSION_ID_LEN)

# ── Crypto ────────────────────────────────────────────────────────────

def derive_key(psk: str) -> bytes:
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    raw = base64.b64decode(psk)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"vpn-poller-enc")
    return hkdf.derive(raw)

def derive_hmac_key(psk: str) -> bytes:
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    raw = base64.b64decode(psk)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"vpn-poller-hmac")
    return hkdf.derive(raw)

def encrypt(key: bytes, plaintext: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ct

def decrypt(key: bytes, ciphertext: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce, ct = ciphertext[:12], ciphertext[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, None)

def sign(key: bytes, data: bytes) -> str:
    return hmac_mod.new(key, data, "sha256").hexdigest()

def verify(key: bytes, data: bytes, sig: str) -> bool:
    return hmac_mod.new(key, data, "sha256").hexdigest() == sig

def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def b64u_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "==")

import base64

# ── Client Tunnel ─────────────────────────────────────────────────────

class ClientSession:
    def __init__(self, session_id: bytes, writer: asyncio.StreamWriter):
        self.session_id = session_id
        self.writer = writer
        self.seq = 0
        self.outgoing = bytearray()
        self.pending_new = None
        self.closed = False
        self.fin_sent = False
        # Последний seq, записанный в локальный поток (уходит в X-Ack).
        self.expected = 0
        # Входной URL, за которым закреплена сессия (per-session affinity).
        self.server_base: str = ""
        # Полная цепочка node_id для relay-маршрута.
        self.route: tuple[str, ...] = ()

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq


class ClientTunnel:
    def __init__(self, cfg: dict):
        cfg = load_and_apply(cfg)
        self.cfg = cfg
        client_cfg = cfg["client"]
        sec_cfg = cfg["security"]

        self.client_id = os.urandom(16)
        urls = client_cfg.get("server_urls") or [client_cfg.get("server_url", "")]
        self.all_server_urls = [u.rstrip("/") for u in urls if u]
        disabled = client_cfg.get("disabled_urls") or []
        self.disabled_urls = {u.rstrip("/") for u in disabled if u}
        self.server_urls = [u for u in self.all_server_urls if u not in self.disabled_urls]
        self.server_base = (self.server_urls[0] if self.server_urls else
                            (self.all_server_urls[0] if self.all_server_urls
                             else client_cfg.get("server_url", "").rstrip("/")))
        self._no_url_warned = False
        self.server_selector = str(client_cfg.get("server_selector", "round")).lower()
        self._rr_index = 0
        self._url_failures = {}
        self._url_cooldown_until = {}
        self.url_fail_limit = max(1, int(client_cfg.get("url_fail_limit", 3)))
        self.url_cooldown_seconds = max(1, int(client_cfg.get("url_cooldown_seconds", 60)))
        self._all_q_logged = False
        self.poll_path = client_cfg.get("poll_path", "/poll")
        self.server_url = self.server_base + self.poll_path
        self.poll_interval_ms = int(client_cfg.get("poll_interval_ms", 200))
        self.poll_jitter_ms = int(client_cfg.get("poll_jitter_ms", 50))
        self.pad_polls = bool(client_cfg.get("pad_polls", True))
        self.max_chunk_bytes = int(client_cfg.get("max_chunk_bytes", 4096))
        self.poll_method = client_cfg.get("poll_method", "POST").upper()
        self.poll_data_in = client_cfg.get("poll_data_in", "body")
        self.host_header = client_cfg.get("host_header") or None
        verify_tls = client_cfg.get("verify_tls", True)

        self.enc_key = derive_key(sec_cfg["psk"].strip())
        self.hmac_key = derive_hmac_key(sec_cfg["psk"].strip())

        user_cfg = cfg.get("user") or {}
        self.user_id = str(user_cfg.get("uuid") or "").strip()
        self.device_id = str(user_cfg.get("device_id") or "").strip()
        user_secret = user_cfg.get("secret") or ""
        if self.user_id and user_secret:
            if not self.device_id:
                self.device_id = str(uuid.uuid4())
            secret = b64u_decode(str(user_secret))
            psk_b64 = base64.b64encode(secret).decode()
            self.enc_key = derive_key(psk_b64)
            self.hmac_key = derive_hmac_key(psk_b64)
        else:
            self.user_id = ""
            self.device_id = ""

        idle_cfg = client_cfg.get("idle_timeout", {})
        self.idle_timeout_enabled = idle_cfg.get("enabled", False)
        self.idle_timeout_seconds = int(idle_cfg.get("seconds", 300))
        self._last_activity = time.monotonic()
        self._idle_logged = False

        self.sessions: dict = {}
        self.lock = asyncio.Lock()
        # Короткий connect timeout: недоступный узел не должен надолго
        # задерживать poll-цикл (read timeout остаётся длинным для long-poll).
        self.http = httpx.AsyncClient(
            http2=True, verify=verify_tls, timeout=httpx.Timeout(15.0, connect=4.0))
        self._stop = False
        self._on_log = None
        # Смещение времени своё для каждого URL: часы серверов могут
        # расходиться, общий offset ломал бы HMAC при мультисервере.
        self._time_offsets: dict[str, int] = {}
        self.split_router = SplitRouter(cfg)

        dns_cfg = client_cfg.get("dns_relay", {})
        self.dns_relay_enabled = dns_cfg.get("enabled", False)
        self.dns_bind_host = dns_cfg.get("bind_host", "127.0.0.1")
        self.dns_bind_port = int(dns_cfg.get("bind_port", 5353))
        self._dns_pending: dict = {}
        self._dns_outbox: list = []
        self._fin_outbox: list = []
        self._dns_transport = None
        self._dns_protocol = None
        self._dns_task = None
        self._poll_count = 0
        self._health_inflight: set[str] = set()
        self._server_instance = ""
        self.socks_bind_host = client_cfg.get("socks5", {}).get("bind_host", "127.0.0.1")
        self.tx_bytes = 0
        self.rx_bytes = 0
        self.started_at = time.time()

    def set_log_callback(self, cb):
        self._on_log = cb

    def log(self, msg: str):
        if self._on_log:
            self._on_log(msg)
        else:
            logger.info(msg)

    async def _handle_udp_associate_datagram(self, transport, data, addr):
        if len(data) < 4:
            return
        _rsv = data[0:2]
        frag = data[2]
        atyp = data[3]
        if frag != 0:
            logger.warning("[udp] fragmented datagram not supported")
            return
        offset = 4
        if atyp == 0x01:
            if offset + 4 > len(data):
                return
            host = socket.inet_ntoa(data[offset:offset + 4])
            offset += 4
        elif atyp == 0x03:
            if offset >= len(data):
                return
            hl = data[offset]
            if offset + 1 + hl > len(data):
                return
            host = data[offset + 1:offset + 1 + hl].decode("ascii", "ignore")
            offset += 1 + hl
        elif atyp == 0x04:
            if offset + 16 > len(data):
                return
            host = socket.inet_ntop(socket.AF_INET6, data[offset:offset + 16])
            offset += 16
        else:
            return
        if offset + 2 > len(data):
            return
        dst_port = struct.unpack("!H", data[offset:offset + 2])[0]
        offset += 2
        payload = data[offset:]
        if len(payload) < 12:
            return
        # Через TUN идут не только DNS, но и QUIC/другой UDP (порт 443 и т.п.).
        # Сервер умеет только DNS-релей (FLAG_DNS), поэтому не-DNS датаграммы
        # не отправляем как DNS-запросы: иначе они впустую занимают очередь,
        # создают таймауты на сервере и мешают резолву. Приложения откатятся
        # на TCP/HTTP2; для DNS-запросов порт всегда 53.
        if dst_port != 53:
            logger.debug(f"[udp] drop non-DNS {host}:{dst_port} ({len(payload)}B)")
            return
        self.tx_bytes += len(payload)
        prefix = data[:offset]
        sid = new_session_id()
        frame = Frame(sid, 0, FLAG_DNS, payload)
        async with self.lock:
            self._dns_pending[sid] = (transport, addr, prefix, time.monotonic())
        logger.debug(f"[udp] queued {len(payload)}B dns from {addr}")
        self._last_activity = time.monotonic()
        await self._enqueue_dns_frame(frame)

    async def create_udp_associate(self, bind_host):
        loop = asyncio.get_event_loop()

        class UdpAssocProtocol(asyncio.DatagramProtocol):
            def __init__(self, owner):
                self.owner = owner

            def datagram_received(self, data, addr):
                asyncio.create_task(
                    self.owner._handle_udp_associate_datagram(self.transport, data, addr))

            def error_received(self, exc):
                logger.warning(f"[udp] associate error: {exc}")

        proto = UdpAssocProtocol(self)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: proto, local_addr=(bind_host, 0))
        proto.transport = transport
        return transport

    def route_for(self, host: str):
        """Возвращает (mode, base_url, category) для split-routing."""
        return self.split_router.route_for(host, set(self._available_urls()))

    async def register_session(self, writer: asyncio.StreamWriter, host: str, port: int,
                               server_base: str | None = None,
                               route: tuple[str, ...] = ()) -> bytes:
        sid = new_session_id()
        sess = ClientSession(sid, writer)
        # Закрепляем сессию за входным URL на всё время жизни.
        sess.server_base = server_base or self._pick_server_base() or self.server_base
        sess.route = tuple(route or ())
        frame = Frame.new_frame(sid, sess.next_seq(), host, port)
        sess.pending_new = frame
        async with self.lock:
            self.sessions[sid] = sess
        self._last_activity = time.monotonic()
        self.log(f"new session {sid.hex()[:8]} -> {host}:{port}")
        return sid

    async def feed_outgoing(self, sid: bytes, data: bytes):
        self.tx_bytes += len(data)
        async with self.lock:
            sess = self.sessions.get(sid)
            if sess:
                sess.outgoing.extend(data)
        self._last_activity = time.monotonic()

    async def mark_closed(self, sid: bytes):
        async with self.lock:
            sess = self.sessions.get(sid)
            if sess:
                sess.closed = True

    # ── DNS relay ─────────────────────────────────────────────────────

    def _start_dns_relay(self):
        if not self.dns_relay_enabled:
            return
        loop = asyncio.get_event_loop()

        class DnsUdpProtocol(asyncio.DatagramProtocol):
            def __init__(self, owner):
                self.owner = owner

            def datagram_received(self, data, addr):
                asyncio.create_task(self.owner._handle_dns_query(data, addr))

            def error_received(self, exc):
                logger.warning(f"dns relay udp error: {exc}")

        self._dns_protocol = DnsUdpProtocol(self)

        async def _bind():
            try:
                self._dns_transport, _ = await loop.create_datagram_endpoint(
                    lambda: self._dns_protocol,
                    local_addr=(self.dns_bind_host, self.dns_bind_port),
                )
                self.log(f"DNS relay listening on {self.dns_bind_host}:{self.dns_bind_port}")
            except Exception as e:
                logger.error(f"failed to start DNS relay on {self.dns_bind_host}:{self.dns_bind_port}: {e}")
                self._dns_transport = None

        self._dns_task = loop.create_task(_bind())

    async def _handle_dns_query(self, data: bytes, addr):
        if len(data) < 12 or len(data) > 4096:
            return
        sid = new_session_id()
        frame = Frame(sid, 0, FLAG_DNS, data)
        async with self.lock:
            self._dns_pending[sid] = (self._dns_transport, addr, None, time.monotonic())
        logger.debug(f"[dns] queued {len(data)}B query from {addr}")
        self._last_activity = time.monotonic()
        await self._enqueue_dns_frame(frame)

    async def _enqueue_dns_frame(self, frame: Frame):
        async with self.lock:
            self._dns_outbox.append(frame)

    def _prune_dns_pending(self):
        now = time.monotonic()
        expired = [sid for sid, (_t, _addr, _prefix, ts) in self._dns_pending.items()
                   if now - ts > 30]
        for sid in expired:
            del self._dns_pending[sid]

    async def poll_loop(self):
        while not self._stop:
            if not self.server_urls:
                if not self._no_url_warned:
                    self.log("no enabled server URLs; polling paused")
                    self._no_url_warned = True
                await asyncio.sleep(1.0)
                continue
            self._no_url_warned = False
            self._expire_quarantines()
            if not self._available_urls():
                now = time.time()
                until = min(self._url_cooldown_until.get(u, now) for u in self.server_urls)
                wait = max(0.5, min(until - now, 30.0))
                if not self._all_q_logged:
                    self.log(f"all server URLs are quarantined; waiting {wait:.0f}s")
                    self._all_q_logged = True
                await asyncio.sleep(wait)
                continue
            self._all_q_logged = False
            if self.idle_timeout_enabled:
                idle_elapsed = time.monotonic() - self._last_activity
                if idle_elapsed >= self.idle_timeout_seconds:
                    if not self._idle_logged:
                        self.log(f"idle timeout ({self.idle_timeout_seconds}s): pausing polls")
                        self._idle_logged = True
                    async with self.lock:
                        for sid, sess in list(self.sessions.items()):
                            try:
                                sess.writer.close()
                            except Exception:
                                pass
                        self.sessions.clear()
                    await asyncio.sleep(0.5)
                    continue
                elif self._idle_logged:
                    self.log("activity resumed, resuming polls")
                    self._idle_logged = False
            try:
                await self._poll_once()
            except Exception as e:
                logger.warning(f"poll error: {e}")
            jitter = random.randint(-self.poll_jitter_ms, self.poll_jitter_ms)
            delay_ms = max(10, self.poll_interval_ms + jitter)
            await asyncio.sleep(delay_ms / 1000)

    def _expire_quarantines(self):
        """Снимает истёкшие карантины и даёт URL свежую попытку."""
        now = time.time()
        for url, until in list(self._url_cooldown_until.items()):
            if until <= now:
                self._url_cooldown_until.pop(url, None)
                self._url_failures.pop(url, None)

    def _available_urls(self):
        now = time.time()
        avail = [u for u in self.server_urls
                 if self._url_cooldown_until.get(u, 0) <= now]
        if not avail and self.server_urls:
            # Не оставляем профиль без единого рабочего URL: если в
            # карантине оказались все включённые адреса, сбрасываем карантин
            # и сразу пробуем их снова (disabled_urls при этом не трогаем).
            logger.warning("all server URLs quarantined; resetting cooldowns")
            self._url_cooldown_until.clear()
            self._url_failures.clear()
            self.log("all server URLs are quarantined: cooldowns reset")
            return list(self.server_urls)
        return avail

    def _mark_success(self, url):
        fails = self._url_failures.get(url, 0)
        was_quarantined = url in self._url_cooldown_until
        if fails > 0 or was_quarantined:
            self._url_failures.pop(url, None)
            self._url_cooldown_until.pop(url, None)
            self.log(f"URL recovered: {url}")
        self._url_failures[url] = 0

    def _mark_failure(self, url):
        now = time.time()
        fails = self._url_failures.get(url, 0) + 1
        self._url_failures[url] = fails
        # Перевзводим карантин после истечения предыдущего.
        if fails >= self.url_fail_limit and self._url_cooldown_until.get(url, 0) <= now:
            self._url_cooldown_until[url] = now + self.url_cooldown_seconds
            self.log(f"URL quarantined for {self.url_cooldown_seconds}s: {url}")

    def _pick_server_base(self):
        """Выбирает базу URL на каждый poll: round-robin или random (без
        URL в карантине)."""
        pool = self._available_urls()
        if not pool:
            return ""
        if len(pool) == 1 or self.server_selector == "random":
            return random.choice(pool)
        base = pool[self._rr_index % len(pool)]
        self._rr_index += 1
        return base

    def _random_path(self):
        """Генерирует случайное 'CDN-образное' продолжение пути поверх poll_path."""
        r = random
        dig = lambda n: ''.join(r.choice('0123456789abcdef') for _ in range(n))
        nid = lambda: str(r.randint(100, 99999999))
        base = self.poll_path.rstrip("/")

        pick = r.random()
        if pick < 0.18:
            ext = r.choice(['js', 'css'])
            nm = r.choice(['app', 'main', 'vendor', 'runtime', 'index', 'chunk'])
            p = f"/assets/{nm}.{dig(6)}.{ext}"
        elif pick < 0.30:
            p = f"/assets/{r.choice(['app', 'main', 'index', 'styles', 'vendor', 'bundle'])}.{r.choice(['js', 'css'])}"
        elif pick < 0.42:
            p = r.choice([
                f"/images/{nid()}.{r.choice(['jpg', 'webp', 'avif', 'png'])}",
                f"/img/{r.choice(['logo', 'banner', 'hero'])}.{r.choice(['png', 'webp'])}",
                f"/cdn/images/{nid()}.jpg",
                f"/media/{nid()}/thumbnail.jpg",
            ])
        elif pick < 0.52:
            p = r.choice([
                "/config.json", "/manifest.json", "/api/config",
                f"/locales/{r.choice(['en', 'de', 'fr', 'ru', 'es', 'it'])}.json",
                "/assets/config.json", "/assets/i18n/en-US.json",
            ])
        elif pick < 0.62:
            p = r.choice([
                f"/hls/{nid()}/master.m3u8",
                f"/hls/{nid()}/720p/index.m3u8",
                f"/video/{nid()}/seg-{r.randint(1, 99):03d}.ts",
                f"/videos/{nid()}.{r.choice(['mp4', 'mkv'])}",
            ])
        elif pick < 0.72:
            p = r.choice([
                "/_next/static/chunks/main.js",
                "/_next/static/chunks/webpack.js",
                "/_next/static/css/app.css",
                f"/assets/chunk-{r.choice(['settings', 'dashboard', 'editor', 'chat', 'login', 'profile'])}.js",
                "/_nuxt/app.js",
            ])
        elif pick < 0.80:
            p = r.choice([
                f"/download/{nid()}.zip",
                f"/objects/{nid()}/data",
                f"/uploads/{r.randint(2020, 2026)}/{r.randint(1, 12):02d}/{dig(8)}.{r.choice(['jpg', 'png'])}",
                f"/packages/{r.choice(['app', 'utils', 'core', 'tools'])}.tar.gz",
                f"/releases/v{r.randint(1, 9)}.{r.randint(0, 9)}.{r.randint(0, 9)}/app.zip",
            ])
        elif pick < 0.90:
            fam = r.choice(['inter', 'roboto', 'montserrat', 'lato', 'source-sans'])
            style = r.choice(['', 'bold-', 'regular-', 'medium-', 'semi-bold-'])
            p = f"/assets/fonts/{fam}-{style}{r.choice(['v1', 'v2', 'v3'])}.{r.choice(['woff2', 'woff', 'ttf'])}"
        else:
            p = r.choice([
                f"/api/users", f"/api/v{r.randint(1, 3)}/status",
                f"/content/{nid()}", f"/articles/{nid()}",
                f"/edge/config", f"/cdn/health",
            ])

        if r.random() < 0.35:
            p += r.choice([
                "?v=" + str(r.randint(1, 4)),
                "?v=" + str(r.randint(20260800, 20260899)),
                "?_=" + str(r.randint(1700000000, 1800000000)),
                "?cache=" + dig(6),
                "?version=" + str(r.randint(100, 999)),
            ])

        # CDN кеширует ответы по пути, игнорируя query, поэтому каждый poll
        # должен получать уникальный URL — иначе можно залипнуть на кеше
        # фейкового ответа. Токен ставим перед расширением, чтобы путь
        # сохранял вид статики.
        path, sep, qs = p.partition("?")
        head, slash, last = path.rpartition("/")
        stem, dot, ext = last.rpartition(".")
        if dot:
            last = f"{stem}.{dig(6)}.{ext}"
        else:
            last = f"{last}-{dig(6)}" if last else dig(6)
        p = head + slash + last + sep + qs
        return base + p

    async def _poll_once(self):
        groups: dict[tuple[str, tuple[str, ...]], list] = defaultdict(list)
        async with self.lock:
            dead_sids = []
            for sid, sess in self.sessions.items():
                base = sess.server_base or self.server_base
                key = (base, tuple(sess.route or ()))
                group = groups[key]
                if sess.pending_new is not None:
                    group.append(sess.pending_new)
                    sess.pending_new = None
                if sess.outgoing:
                    chunk = bytes(sess.outgoing[: self.max_chunk_bytes])
                    del sess.outgoing[: len(chunk)]
                    group.append(Frame(sid, sess.next_seq(), FLAG_DATA, chunk))
                if sess.closed and not sess.outgoing and not sess.fin_sent:
                    group.append(Frame(sid, sess.next_seq(), FLAG_FIN, b""))
                    sess.fin_sent = True
                    dead_sids.append(sid)
            for sid in dead_sids:
                del self.sessions[sid]

            if self._fin_outbox:
                for base, sid in self._fin_outbox:
                    groups[(base or self.server_base, ())].append(Frame(sid, 0, FLAG_FIN, b""))
                self._fin_outbox = []

            if self._dns_outbox:
                # DNS шлём через узел, где уже есть живые сессии: так запрос
                # не уйдёт на заведомо заблокированный URL.
                live_bases = sorted({sess.server_base or self.server_base
                                     for sess in self.sessions.values()})
                for frame in self._dns_outbox:
                    base = (random.choice(live_bases) if live_bases
                            else self._pick_server_base() or self.server_base)
                    groups[(base, ())].append(frame)
                self._dns_outbox = []
            self._prune_dns_pending()

            available = set(self._available_urls())
            # Боевые poll-запросы — только на входные узлы живых сессий.
            # Остальные URL проверяем фоном: их таймауты не должны
            # задерживать ни трафик, ни первый запрос после простоя.

        needed = {key[0] for key in groups}
        for base in available - needed:
            if base not in self._health_inflight:
                self._health_inflight.add(base)
                asyncio.create_task(self._health_probe(base))

        if not groups:
            return

        for key in list(groups):
            base = key[0]
            if base not in available:
                await self._fail_base_sessions(base, "URL disabled or quarantined")
                for k in [k for k in groups if k[0] == base]:
                    groups.pop(k, None)

        if not groups:
            return

        results = await asyncio.gather(
            *(self._poll_base(base, frames, route) for (base, route), frames in groups.items()),
            return_exceptions=True,
        )
        for r in results:
            if isinstance(r, Exception):
                logger.error(f"poll task error: {r}")

    async def _health_probe(self, url_base: str) -> None:
        """Фоновая проверка неиспользуемого URL: карантин и выбор маршрута
        должны видеть реальную доступность, но не тормозить трафик."""
        try:
            await self._poll_base(url_base, [], timeout=3.0)
        except Exception as exc:
            logger.debug(f"health poll error ({url_base}): {exc}")
        finally:
            self._health_inflight.discard(url_base)

    async def _ack_header(self, url_base: str) -> str:
        """X-Ack: '<sid-hex>=<seq>,...' для сессий, закреплённых за этим URL.

        Подтверждаем только непрерывно принятые кадры — сервер повторит
        остальное. Без этого потерянный poll навсегда вырезал кусок потока.
        """
        async with self.lock:
            items = [(sid, sess.expected) for sid, sess in self.sessions.items()
                     if (sess.server_base or self.server_base) == url_base]
        return ",".join(f"{sid.hex()}={expected}" for sid, expected in items)

    async def _poll_base(self, url_base: str, frames_to_send,
                         route: tuple[str, ...] = (),
                         timeout: float | None = None) -> None:
        """Один poll-запрос к конкретному входному URL."""
        if self.pad_polls:
            frames_to_send = pad_frames(frames_to_send)
        batch = pack_frames(frames_to_send)
        blob = encrypt(self.enc_key, batch)

        offset = self._time_offsets.get(url_base, 0)
        now = time.time() + offset
        ts = str(int(now))
        route_hdr = ",".join(route) if len(route) > 1 else ""
        route_bytes = route_hdr.encode() if route_hdr else b""
        if self.user_id:
            mac = sign(self.hmac_key, self.client_id + self.user_id.encode()
                       + self.device_id.encode() + route_bytes + ts.encode() + blob)
        else:
            mac = sign(self.hmac_key, self.client_id + route_bytes + ts.encode() + blob)

        params = {"t": ts}
        headers = {"X-Cid": b64u_encode(self.client_id), "X-Mac": mac,
                   "X-Proto": PROTO_VERSION, "X-Ack": await self._ack_header(url_base)}
        if self.user_id:
            # CDN (TurboFlare) отдаёт 403, если в заголовке UUID в нижнем
            # регистре; верхний регистр проходит, сервер приводит обратно.
            headers["X-User"] = self.user_id.upper()
            headers["X-Device"] = self.device_id.upper()
        if route_hdr:
            headers["X-Route"] = route_hdr

        if self.host_header:
            headers["Host"] = self.host_header

        if self.poll_data_in == "header":
            headers["X-Data"] = b64u_encode(blob)

        kwargs = {"params": params, "headers": headers}
        if self.poll_data_in == "body":
            kwargs["content"] = b64u_encode(blob)
        if timeout is not None:
            kwargs["timeout"] = timeout

        self._poll_count += 1
        if self._poll_count % 25 == 0:
            logger.debug(f"Poll TS={ts} (device time: {time.ctime(now)})")
        stream_started = False
        reliable = False
        try:
            async with self.http.stream(self.poll_method, url_base + self._random_path(), **kwargs) as resp:
                # Пытаемся синхронизировать время по заголовку Date от сервера
                if "Date" in resp.headers:
                    try:
                        import email.utils
                        server_time = email.utils.parsedate_to_datetime(resp.headers["Date"]).timestamp()
                        new_offset = int(server_time - time.time())
                        if abs(new_offset - offset) > 2:
                            self.log(f"Time sync: {url_base} drift {new_offset}s. Adjusting...")
                            self._time_offsets[url_base] = new_offset
                    except:
                        pass

                if resp.status_code == 403:
                    self.log("ERROR 403: Forbidden. Check PSK and Time Sync!")
                if resp.status_code >= 400:
                    # Считаем ошибку ровно один раз (раньше было двойное списание).
                    self._mark_failure(url_base)
                    self.log(f"poll HTTP {resp.status_code} from {url_base}")
                    await self._handle_base_failure(url_base, f"HTTP {resp.status_code}", bool(frames_to_send))
                    return
                ctype = resp.headers.get("Content-Type", "").lower()
                if "octet-stream" not in ctype:
                    self._mark_failure(url_base)
                    self.log(f"unexpected response from {url_base} ({ctype or 'no content-type'}); "
                             f"check user/device/route")
                    await self._handle_base_failure(url_base, "unexpected content-type",
                                                    bool(frames_to_send))
                    return
                instance_id = (resp.headers.get("X-Server-Instance") or "").strip()
                if instance_id:
                    if self._server_instance and instance_id != self._server_instance:
                        # Сервер перезапустился: его таблица сессий пуста, старые
                        # TCP-сессии приложений больше не обслуживаются. Закрываем
                        # их локально, чтобы приложения сразу переподключились.
                        self.log("server instance changed: closing stale sessions")
                        async with self.lock:
                            for sess in list(self.sessions.values()):
                                try:
                                    sess.writer.close()
                                except Exception:
                                    pass
                            self.sessions.clear()
                    self._server_instance = instance_id
                self._mark_success(url_base)
                # Сервер подтверждает надёжный режим заголовком X-Proto: 3.
                reliable = resp.headers.get("X-Proto") == PROTO_VERSION
                stream_started = True
                await self._handle_stream_response(resp, reliable)
        except Exception as e:
            self._mark_failure(url_base)
            if "403" in str(e):
                pass # Already logged
            else:
                self.log(f"poll request failed ({url_base}): {e}")
            # Если поток уже начал приниматься, сервер мог отдать кадры,
            # которые до нас не дошли. В надёжном режиме он их повторит,
            # иначе сессии надо закрыть, чтобы TLS не получил дырку.
            await self._handle_base_failure(
                url_base, str(e), bool(frames_to_send),
                stream_broken=stream_started and not reliable)

    async def _handle_base_failure(self, url_base: str, reason: str, had_frames: bool,
                                   stream_broken: bool = False) -> None:
        """Закрывает сессии, закреплённые за упавшим URL, если в запросе
        были их данные или URL уже ушёл в карантин."""
        quarantined = self._url_cooldown_until.get(url_base, 0) > time.time()
        if had_frames or quarantined or stream_broken:
            await self._fail_base_sessions(url_base, reason)

    async def _fail_base_sessions(self, url_base: str, reason: str) -> None:
        closed = 0
        async with self.lock:
            for sid, sess in list(self.sessions.items()):
                if (sess.server_base or self.server_base) != url_base:
                    continue
                self.sessions.pop(sid, None)
                closed += 1
                try:
                    sess.writer.close()
                except Exception:
                    pass
        if closed:
            self.log(f"closed {closed} session(s) pinned to failed URL {url_base} ({reason})")

    async def _handle_stream_response(self, resp, reliable: bool = False):
        buf = bytearray()
        mode = "unknown"  # unknown | stream | batch
        first_record = True
        dns_replies = []
        records = 0
        async for chunk in resp.aiter_bytes():
            if not chunk:
                continue
            buf.extend(chunk)
            if mode == "unknown" and len(buf) >= 2:
                if bytes(buf[:2]) == RESP_STREAM_MAGIC:
                    mode = "stream"
                    del buf[:2]
                else:
                    mode = "batch"
            if mode == "batch":
                continue
            while len(buf) >= 2:
                rec_len = struct.unpack_from("!H", buf, 0)[0]
                if rec_len == 0 or len(buf) < 2 + rec_len:
                    break
                record = bytes(buf[2:2 + rec_len])
                del buf[:2 + rec_len]
                try:
                    plain = decrypt(self.enc_key, record)
                    frame, _ = Frame.decode(plain, 0)
                except Exception as e:
                    if first_record:
                        logger.warning(f"stream record decrypt failed, falling back to batch: {e}")
                        mode = "batch"
                        buf = bytearray(RESP_STREAM_MAGIC) + buf
                        break
                    logger.error(f"stream record error: {e}")
                    continue
                first_record = False
                records += 1
                reply = await self._dispatch_single_frame(frame, reliable)
                if reply:
                    dns_replies.append(reply)
        if mode == "batch":
            body = bytes(buf)
            if body:
                try:
                    incoming_batch = decrypt(self.enc_key, body)
                    incoming_frames = unpack_frames(incoming_batch)
                except Exception as e:
                    logger.error(f"decrypt/unpack error: {e!r}")
                else:
                    for f in incoming_frames:
                        reply = await self._dispatch_single_frame(f, False)
                        if reply:
                            dns_replies.append(reply)
        else:
            if records > 0:
                logger.debug(f"got {records} stream records")
        for transport, addr, prefix, payload in dns_replies:
            try:
                if prefix is not None and transport is not None:
                    transport.sendto(prefix + payload, addr)
                else:
                    self._dns_transport.sendto(payload, addr)
                self.rx_bytes += len(payload)
                logger.debug(f"[dns] reply {len(payload)}B to {addr}")
            except Exception as e:
                logger.error(f"[dns] failed to send reply to {addr}: {e}")

    async def _dispatch_single_frame(self, f, reliable: bool = False):
        if f.flags & FLAG_DNS:
            async with self.lock:
                entry = self._dns_pending.pop(f.session_id, None)
            if entry:
                transport, addr, prefix, _ts = entry
                return (transport, addr, prefix, f.payload)
            logger.warning(f"[dns] no pending query for sid {f.session_id.hex()[:8]}")
            return None

        async with self.lock:
            sess = self.sessions.get(f.session_id)
        sid = f.session_id.hex()[:8]
        if not sess:
            return None

        # Надёжный режим: пишем только строго следующий кадр. Дубликаты
        # (после ретрансмита) и разрывы отбрасываем — сервер повторит
        # пропущенное. Без этого дырка в потоке ломала TLS.
        if reliable and f.seq > 0 and (f.flags & (FLAG_DATA | FLAG_FIN)):
            if f.seq <= sess.expected:
                return None
            if f.seq != sess.expected + 1:
                logger.debug(f"session {sid} out-of-order seq {f.seq} "
                             f"(expected {sess.expected + 1})")
                return None

        if (f.flags & FLAG_DATA) and f.payload:
            try:
                sess.writer.write(f.payload)
                await sess.writer.drain()
            except Exception as e:
                logger.error(f"session {sid} write error, dropping session: {e}")
                await self._drop_session(f.session_id)
                return None
            if reliable:
                sess.expected = f.seq
            self.rx_bytes += len(f.payload)
            self._last_activity = time.monotonic()
        if f.flags & FLAG_FIN:
            if reliable:
                sess.expected = f.seq
            try:
                sess.writer.close()
            except Exception:
                pass
        return None

    async def _drop_session(self, sid: bytes):
        async with self.lock:
            sess = self.sessions.pop(sid, None)
            if sess is not None:
                self._fin_outbox.append((sess.server_base, sid))
        if sess is not None:
            try:
                sess.writer.close()
            except Exception:
                pass

    async def stop(self):
        self._stop = True
        if self._dns_task:
            self._dns_task.cancel()
        if self._dns_transport:
            self._dns_transport.close()
        await self.http.aclose()

# ── SOCKS5 ────────────────────────────────────────────────────────────

SOCKS_VERSION = 0x05


def _enable_tcp_keepalive(transport):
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

async def socks5_handshake(reader, writer):
    header = await reader.readexactly(2)
    ver, nmethods = header
    if ver != SOCKS_VERSION:
        raise ConnectionError("bad SOCKS version")
    await reader.readexactly(nmethods)
    writer.write(bytes([SOCKS_VERSION, 0x00]))
    await writer.drain()
    req = await reader.readexactly(4)
    ver, cmd, _rsv, atyp = req
    if cmd not in (0x01, 0x03):
        writer.write(bytes([SOCKS_VERSION, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
        await writer.drain()
        raise ConnectionError("unsupported command")
    if atyp == 0x01:
        host = socket.inet_ntoa(await reader.readexactly(4))
    elif atyp == 0x03:
        length = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(length)).decode()
    elif atyp == 0x04:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    else:
        raise ConnectionError("unsupported address type")
    port = struct.unpack("!H", await reader.readexactly(2))[0]
    return cmd, host, port


async def _handle_direct(tunnel, reader, writer, host: str, port: int) -> None:
    """Прямое соединение для split-routing direct."""
    try:
        remote_reader, remote_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=10
        )
    except Exception as exc:
        tunnel.log(f"direct connect {host}:{port} failed: {exc}")
        writer.write(bytes([SOCKS_VERSION, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
        await writer.drain()
        writer.close()
        return
    writer.write(bytes([SOCKS_VERSION, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
    await writer.drain()
    _enable_tcp_keepalive(remote_writer.transport)

    async def pump(src, dst):
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except Exception:
            pass
        finally:
            try:
                dst.close()
            except Exception:
                pass

    await asyncio.gather(pump(reader, remote_writer), pump(remote_reader, writer))


async def handle_socks_client(tunnel, reader, writer):
    peer = writer.get_extra_info("peername")
    tunnel.log(f"socks: new connection from {peer}")
    try:
        cmd, host, port = await socks5_handshake(reader, writer)
    except Exception as e:
        logger.debug(f"socks handshake failed from {peer}: {e}")
        writer.close()
        return
    if cmd == 0x03:
        await handle_udp_associate(tunnel, reader, writer, host, port)
        return
    # Android Private DNS (opportunistic DoT) probes the VPN-provided DNS
    # server on TCP/853. Our VPN DNS (10.8.0.1) is a virtual DNS handled via
    # SOCKS5 UDP ASSOCIATE/FLAG_DNS; accepting TCP/853 and hanging in a
    # remote connect makes Android wait for TLS and never fall back to
    # plain UDP DNS. Reject it immediately so the resolver falls back to
    # UDP/53, which goes through the tunnel correctly.
    if port == 853 and host in ("10.8.0.1",):
        logger.debug(f"socks: reject DoT probe to VPN DNS {host}:{port}")
        try:
            writer.write(bytes([SOCKS_VERSION, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
        except Exception:
            pass
        writer.close()
        return

    route = ("tunnel", None, None)
    try:
        route = tunnel.route_for(host)
    except Exception as exc:
        tunnel.log(f"route_for({host}) failed: {exc}")
        route = ("error", None, (), None, f"route selection failed: {exc}")
    if route[0] == "direct":
        await _handle_direct(tunnel, reader, writer, host, port)
        return

    if route[0] == "error":
        reason = route[4] if len(route) > 4 else "route unavailable"
        tunnel.log(f"SOCKS CONNECT {host}:{port} rejected: {reason}")
        try:
            writer.write(bytes([SOCKS_VERSION, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
        except Exception:
            pass
        writer.close()
        return

    try:
        writer.write(bytes([SOCKS_VERSION, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
        await writer.drain()
    except Exception as e:
        logger.debug(f"socks CONNECT reply failed from {peer}: {e}")
        writer.close()
        return
    sid = await tunnel.register_session(writer, host, port, server_base=route[1],
                                        route=route[2] if len(route) > 2 else ())
    _enable_tcp_keepalive(writer.transport)

    async def read_loop():
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                await tunnel.feed_outgoing(sid, data)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            tunnel.log(f"socks read error: {e}")
        finally:
            await tunnel.mark_closed(sid)

    asyncio.create_task(read_loop())


async def handle_udp_associate(tunnel, reader, writer, host, port):
    peer = writer.get_extra_info("peername")
    try:
        udp_transport = await tunnel.create_udp_associate(tunnel.socks_bind_host)
        bind_host, bind_port = udp_transport.get_extra_info("sockname")[:2]
    except Exception as e:
        logger.error(f"[udp] failed to create udp associate for {peer}: {e}")
        writer.close()
        return
    if ":" in str(bind_host):
        resp = bytes([SOCKS_VERSION, 0x00, 0x00, 0x04]) + socket.inet_pton(socket.AF_INET6, bind_host)
    else:
        resp = bytes([SOCKS_VERSION, 0x00, 0x00, 0x01]) + socket.inet_aton(bind_host)
    resp += struct.pack("!H", bind_port)
    try:
        writer.write(resp)
        await writer.drain()
    except Exception as e:
        logger.error(f"[udp] failed to reply to {peer}: {e}")
        udp_transport.close()
        writer.close()
        return
    tunnel.log(f"socks: udp associate for {peer} -> {bind_host}:{bind_port}")
    try:
        while True:
            data = await reader.read(4096)
            if not data:
                break
    except Exception as e:
        logger.debug(f"socks udp associate read error from {peer}: {e}")
    finally:
        udp_transport.close()
        writer.close()


async def run_socks5_server(tunnel, bind_host, bind_port):
    server = await asyncio.start_server(
        lambda r, w: handle_socks_client(tunnel, r, w), bind_host, bind_port
    )
    tunnel.log(f"SOCKS5 listening on {bind_host}:{bind_port}")
    async with server:
        await server.serve_forever()

# ── Connection test for the UI ("Проверить") ─────────────────────────

TEST_TARGET = ("api.ipify.org", 80)
TEST_TARGET_FALLBACK = ("ifconfig.me", 80)


class _ProbeSink:
    """Подменяет StreamWriter локального клиента и собирает ответ туннеля."""

    def __init__(self):
        self.data = bytearray()
        self.first_byte_at = None
        self.done = asyncio.Event()

    def write(self, data: bytes, *args, **kwargs):
        if not data:
            return
        if self.first_byte_at is None:
            self.first_byte_at = time.monotonic()
        self.data.extend(data)
        # Не ждём FIN, если тело уже пришло целиком по Content-Length.
        text = self.data.decode("latin-1", "ignore")
        head, sep, body = text.partition("\r\n\r\n")
        if sep:
            lower = head.lower()
            if "content-length:" in lower:
                try:
                    length = int(lower.split("content-length:", 1)[1]
                                 .split("\r\n", 1)[0].strip())
                    if len(body) >= length:
                        self.done.set()
                except Exception:
                    pass

    async def drain(self):
        return None

    def close(self):
        self.done.set()

    def get_extra_info(self, name, default=None):
        return default


def _is_ip(value: str) -> bool:
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, value)
            return True
        except OSError:
            continue
    return False


def _node_label(cfg: dict, url: str) -> str:
    if not url:
        return "auto"
    target = str(url).rstrip("/")
    for node in cfg.get("nodes") or []:
        if str(node.get("url") or "").rstrip("/") == target:
            return str(node.get("id") or target)
    return target


def _route_label(cfg: dict, route: tuple) -> str:
    if route[0] == "direct":
        return "direct"
    ids = list(route[2]) if len(route) > 2 and route[2] else []
    if ids:
        return " → ".join(str(x) for x in ids)
    return _node_label(cfg, route[1] or "")


def _parse_http(raw: bytes):
    text = raw.decode("utf-8", "replace")
    head, _sep, body = text.partition("\r\n\r\n")
    status = 0
    parts = head.split("\r\n", 1)[0].split() if head else []
    if len(parts) >= 2 and parts[1].isdigit():
        status = int(parts[1])
    return status, body.strip()


def _extract_ip(body: str) -> str:
    for line in body.replace("\r", "\n").split("\n"):
        candidate = line.strip().strip('"').strip()
        if not candidate:
            continue
        if _is_ip(candidate):
            return candidate
        for key in ('"ip"', '"query"', '"origin"'):
            idx = candidate.find(key)
            if idx < 0:
                continue
            rest = candidate[idx + len(key):].lstrip(": ").lstrip('"')
            value = rest.split('"', 1)[0].strip()
            if _is_ip(value):
                return value
    return ""


async def _probe_target(tunnel, host: str, port: int, timeout: float) -> dict:
    """Одна проверка через уже построенный туннель."""
    route = tunnel.route_for(host)
    result = {
        "ok": False,
        "latency_ms": 0,
        "exit_ip": "",
        "route": _route_label(tunnel.cfg, route),
        "mode": route[0],
        "error": "",
    }
    if route[0] == "error":
        result["error"] = route[4] if len(route) > 4 else "route unavailable"
        return result

    request = (
        f"GET / HTTP/1.0\r\nHost: {host}\r\n"
        "Accept: text/plain\r\nUser-Agent: vpn-client/1.0\r\n"
        "Connection: close\r\n\r\n"
    ).encode()

    started = time.monotonic()
    if route[0] == "direct":
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
        try:
            writer.write(request)
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=timeout)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        result["latency_ms"] = int((time.monotonic() - started) * 1000)
        status, body = _parse_http(raw)
        ip = _extract_ip(body)
        if status and ip:
            result.update(ok=True, exit_ip=ip)
        else:
            result["error"] = f"direct: HTTP {status or '?'}, exit IP not found"
        return result

    sink = _ProbeSink()
    sid = await tunnel.register_session(
        sink, host, port,
        server_base=route[1],
        route=route[2] if len(route) > 2 else (),
    )
    await tunnel.feed_outgoing(sid, request)
    try:
        await asyncio.wait_for(sink.done.wait(), timeout=timeout)
    except asyncio.TimeoutError:
        pass

    latency = ((sink.first_byte_at or time.monotonic()) - started) * 1000
    result["latency_ms"] = max(0, int(latency))
    status, body = _parse_http(bytes(sink.data))
    ip = _extract_ip(body)
    if status and ip:
        result.update(ok=True, exit_ip=ip)
    elif not sink.data:
        result["error"] = "no response (timeout or route unreachable)"
    elif status:
        result["error"] = f"HTTP {status}, but exit IP not found"
    else:
        result["error"] = "invalid HTTP response"
    return result


async def _probe_profile_async(cfg: dict, timeout: float) -> dict:
    tunnel = None
    poll_task = None
    try:
        tunnel = ClientTunnel(cfg)
        tunnel._on_log = lambda _msg: None
        poll_task = asyncio.create_task(tunnel.poll_loop())
        last_error = ""
        last_result = None
        per_try = max(4.0, timeout / 2.0)
        for host, port in (TEST_TARGET, TEST_TARGET_FALLBACK):
            try:
                result = await _probe_target(tunnel, host, port, per_try)
            except Exception as exc:
                result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            if result.get("ok"):
                return result
            last_result = result
            last_error = str(result.get("error") or "no response")
            # Если сам маршрут невозможен — второй таргет не поможет.
            if "route" in last_error.lower() or "unavailable" in last_error.lower():
                break
        if last_result:
            last_result["ok"] = False
            last_result["error"] = last_error
            return last_result
        return {"ok": False, "error": last_error, "route": "",
                "exit_ip": "", "latency_ms": 0, "mode": ""}
    finally:
        if tunnel is not None:
            tunnel._stop = True
        if poll_task is not None:
            poll_task.cancel()
            try:
                await poll_task
            except BaseException:
                pass
        if tunnel is not None:
            try:
                await tunnel.http.aclose()
            except Exception:
                pass


def test_profile(config_json: str, timeout: float = 15.0) -> str:
    """Проверяет подключение по конфигу одного профиля.

    Возвращает JSON: ok, latency_ms, exit_ip, route, mode, error.
    Рассчитан на вызов из Kotlin в фоновом потоке.
    """
    try:
        cfg = json.loads(config_json)
        if not isinstance(cfg, dict):
            raise ValueError("config must be a JSON object")
        result = asyncio.run(_probe_profile_async(cfg, max(3.0, float(timeout))))
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({
            "ok": False, "latency_ms": 0, "exit_ip": "", "route": "",
            "mode": "", "error": f"{type(exc).__name__}: {exc}",
        }, ensure_ascii=False)


# ── Entry point for Android ───────────────────────────────────────────

_config = None
_loop = None
_tunnel = None
_thread = None
_server = None


def load_config(path: str) -> dict:
    with open(path, "r") as f:
        return json.load(f)


async def run_socks5_server(tunnel, bind_host, bind_port):
    global _server
    _server = await asyncio.start_server(
        lambda r, w: handle_socks_client(tunnel, r, w), bind_host, bind_port
    )
    tunnel.log(f"SOCKS5 listening on {bind_host}:{bind_port}")
    async with _server:
        await _server.serve_forever()


class LogCallbackHandler(logging.Handler):
    def __init__(self, cb):
        super().__init__()
        self.cb = cb
    def emit(self, record):
        try:
            msg = self.format(record)
            self.cb(msg)
        except Exception:
            pass


def _run(config_path: str, log_cb):
    global _loop, _tunnel, _server
    try:
        asyncio.set_event_loop(asyncio.new_event_loop())
        _loop = asyncio.get_event_loop()

        cfg = load_config(config_path)

        # Configure Python logging from config file
        log_level = cfg.get("logging", {}).get("level", "INFO").upper()
        root = logging.getLogger()
        root.setLevel(logging.WARNING)
        ch = LogCallbackHandler(log_cb)
        ch.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        root.addHandler(ch)
        app_logger = logging.getLogger("proxy")
        app_logger.setLevel(getattr(logging, log_level, logging.INFO))

        logger.info("Log level set to %s", log_level)
        logger.debug("Config loaded: server_url=%s", cfg.get("client", {}).get("server_url"))

        _tunnel = ClientTunnel(cfg)
        _tunnel.set_log_callback(log_cb)

        _tunnel._start_dns_relay()

        socks_cfg = cfg["client"]["socks5"]
        poll_task = _loop.create_task(_tunnel.poll_loop())

        log_cb(f"Starting SOCKS5 on {socks_cfg['bind_host']}:{socks_cfg['bind_port']}")
        _loop.run_until_complete(
            run_socks5_server(_tunnel, socks_cfg["bind_host"], socks_cfg["bind_port"])
        )
    except Exception as e:
        if log_cb:
            log_cb(f"CRITICAL ERROR: {e}")
        import traceback
        if log_cb:
            log_cb(traceback.format_exc())
    finally:
        root.handlers = [h for h in root.handlers if not isinstance(h, LogCallbackHandler)]
        if _loop:
            if _server:
                _server.close()
            if _tunnel:
                _loop.run_until_complete(_tunnel.stop())
            _loop.stop()
        _loop = None
        _tunnel = None
        _server = None


def start(config_path: str, log_cb):
    global _thread
    if _thread and _thread.is_alive():
        return
    _thread = threading.Thread(target=_run, args=(config_path, log_cb), daemon=True)
    _thread.start()


def stop():
    global _tunnel, _loop, _server
    if _server:
        _server.close()
    if _tunnel:
        asyncio.run_coroutine_threadsafe(_tunnel.stop(), _loop)



def is_running() -> bool:
    return _thread is not None and _thread.is_alive()


def get_stats() -> str:
    """Счётчики для уведомления Android: трафик, сессии, аптайм."""
    tunnel = _tunnel
    if tunnel is None:
        return "{}"
    return json.dumps({
        "tx": int(getattr(tunnel, "tx_bytes", 0)),
        "rx": int(getattr(tunnel, "rx_bytes", 0)),
        "sessions": len(tunnel.sessions),
        "polls": int(getattr(tunnel, "_poll_count", 0)),
        "uptime": max(0, int(time.time() - getattr(tunnel, "started_at", time.time()))),
    })


def get_url_status() -> str:
    """Снимок состояния URL для интерфейса Android: enabled/quarantine/errors.
    Возвращает JSON-массив (пустой, если туннель ещё не запущен)."""
    tunnel = _tunnel
    if tunnel is None:
        return "[]"
    now = time.time()
    status = []
    for url in tunnel.all_server_urls:
        until = tunnel._url_cooldown_until.get(url, 0)
        quarantined = until > now
        status.append({
            "url": url,
            "enabled": url not in tunnel.disabled_urls,
            "quarantined": quarantined,
            "cooldown_remaining": max(0, int(round(until - now))) if quarantined else 0,
            "errors": int(tunnel._url_failures.get(url, 0)),
        })
    return json.dumps(status)


def reset_url_status():
    """Сбрасывает счётчики ошибок и карантин всех URL."""
    tunnel = _tunnel
    if tunnel is None:
        return
    tunnel._url_failures.clear()
    tunnel._url_cooldown_until.clear()
    tunnel.log("URL error counters and quarantines reset")
