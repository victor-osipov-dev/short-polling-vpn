"""E2E-тест надёжной доставки данных через poll-туннель.

Проверяет главную причину битых TLS-соединений: раньше сервер удалял
отправленные кадры из буфера сразу, и потерянный/обрезанный poll-ответ
навсегда вырезал кусок TCP-потока. TLS получал дырку и падал с
SEC_E_DECRYPT_FAILURE / ERR_SSL_CIPHER_OPERATION_FAILED.

Запуск: python -m unittest test_reliable_delivery -v
"""

import asyncio
import base64
import hashlib
import os
import struct
import time
import unittest

import aiohttp
from aiohttp import web

from crypto_utils import (
    b64u_encode,
    decrypt,
    derive_hmac_key,
    derive_key,
    encrypt,
    sign,
)
from protocol import (
    FLAG_DATA,
    FLAG_FIN,
    FLAG_NEW,
    RESP_STREAM_MAGIC,
    Frame,
    pack_frames,
)
from server import build_app

PSK = base64.b64encode(bytes(range(32))).decode()
POLL_PATH = "/poll"
PAYLOAD_SIZE = 1_500_000  # много кадров: ~25 по 60 КБ


def make_payload(size: int) -> bytes:
    """Детерминированные, но не сжимаемые однообразно данные."""
    seed = hashlib.sha256(b"payload").digest()
    out = bytearray()
    block = seed
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out.extend(block)
    return bytes(out[:size])


async def start_target_server(data: bytes):
    """TCP-сервер, который отдаёт data и закрывает соединение."""

    async def handle(reader, writer):
        try:
            writer.write(data)
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


async def start_vpn_server():
    cfg = {
        "security": {"psk": PSK, "hmac_window_seconds": 60},
        "server": {
            "max_chunk_bytes": 1_000_000,
            "max_frames_per_poll": 16,
            "poll_path": POLL_PATH,
            "idle_timeout_seconds": 300,
        },
        "users": {},
    }
    app = build_app(cfg)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, port


class DownloadResult:
    def __init__(self):
        self.data = bytearray()
        self.fin = False
        self.polls = 0
        self.aborted = 0
        self.out_of_order = 0


async def download(port: int, target_port: int, payload_size: int, *, reliable: bool,
                   abort_plan=None, timeout: float = 30.0) -> DownloadResult:
    """Минимальный клиент протокола: NEW -> poll-цикл -> приём DATA.

    reliable=True: X-Proto: 3 + X-Ack, порядок строго по seq.
    reliable=False: X-Proto: 2, как старый клиент: пишем всё подряд.

    abort_plan(poll_index, bytes_read) -> bool: оборвать ответ после
    очередного чанка (имитация потерянного/обрезанного poll-ответа).
    """
    enc_key = derive_key(PSK)
    hmac_key = derive_hmac_key(PSK)
    client_id = os.urandom(16)
    sid = os.urandom(16)
    proto = "3" if reliable else "2"

    result = DownloadResult()
    ack_seq = 0
    expected = 0
    target = ("127.0.0.1", target_port)

    async with aiohttp.ClientSession() as session:
        deadline = time.monotonic() + timeout
        last_progress = time.monotonic()
        last_len = -1
        pending_new = Frame(sid, 1, FLAG_NEW,
                            struct.pack("!B", len(target[0])) + target[0].encode()
                            + struct.pack("!H", target[1]))
        while time.monotonic() < deadline and not result.fin:
            frames = [pending_new] if pending_new is not None else []
            batch = pack_frames(frames)
            blob = encrypt(enc_key, batch)
            body = b64u_encode(blob)
            ts = str(int(time.time()))
            mac_data = client_id + b"" + ts.encode() + blob
            headers = {
                "X-Cid": b64u_encode(client_id),
                "X-Mac": sign(hmac_key, mac_data),
                "X-Proto": proto,
            }
            if reliable:
                headers["X-Ack"] = f"{sid.hex()}={ack_seq}"

            url = f"http://127.0.0.1:{port}{POLL_PATH}?t={ts}"
            result.polls += 1
            resp = await session.post(url, data=body, headers=headers)
            if resp.status != 200:
                raise AssertionError(f"poll HTTP {resp.status}")
            if reliable and resp.headers.get("X-Proto") != "3":
                raise AssertionError("server did not enable reliable mode")
            if not reliable and resp.headers.get("X-Proto") == "3":
                raise AssertionError("legacy poll unexpectedly got reliable mode")
            # NEW применён сервером; повторять его нельзя — это откроет
            # вторую сессию и сбросит seq.
            pending_new = None

            buf = bytearray()
            abort_this = False
            async for chunk in resp.content.iter_any():
                buf.extend(chunk)
                if abort_plan is not None and abort_plan(result.polls, len(buf)):
                    abort_this = True
                    break
            resp.close()

            got_data = False
            if bytes(buf[:2]) == RESP_STREAM_MAGIC:
                pos = 2
                while pos + 2 <= len(buf):
                    rec_len = struct.unpack_from("!H", buf, pos)[0]
                    if pos + 2 + rec_len > len(buf):
                        break  # обрезанный рекорд — сервер повторит
                    record = bytes(buf[pos + 2:pos + 2 + rec_len])
                    pos += 2 + rec_len
                    try:
                        plain = decrypt(enc_key, record)
                    except Exception:
                        continue
                    off = 0
                    while off < len(plain):
                        frame, off = Frame.decode(plain, off)
                        if frame.session_id != sid:
                            continue
                        if frame.flags & FLAG_DATA:
                            if reliable:
                                if frame.seq == expected + 1:
                                    result.data.extend(frame.payload)
                                    expected = frame.seq
                                    got_data = True
                                elif frame.seq <= expected:
                                    pass  # дубликат после ретрансмита
                                else:
                                    result.out_of_order += 1
                            else:
                                result.data.extend(frame.payload)
                                expected = frame.seq
                                got_data = True
                        elif frame.flags & FLAG_FIN:
                            if not reliable or frame.seq == expected + 1:
                                expected = frame.seq
                                result.fin = True
            if abort_this:
                result.aborted += 1
            ack_seq = expected
            if result.fin:
                break
            if len(result.data) != last_len:
                last_len = len(result.data)
                last_progress = time.monotonic()
            elif time.monotonic() - last_progress > 3.0:
                break  # нет прогресса (legacy после потери) — не ждём весь таймаут
            await asyncio.sleep(0.05)
    return result


class ReliableDeliveryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.runner, self.port = await start_vpn_server()

    async def asyncTearDown(self):
        await self.runner.cleanup()

    async def test_reliable_survives_lost_and_truncated_polls(self):
        payload = make_payload(PAYLOAD_SIZE)

        def plan(poll_index, bytes_read):
            # Каждый 3-й ответ теряем целиком, каждый 5-й — рвём на ~30 КБ.
            if poll_index % 3 == 0:
                return True
            if poll_index % 5 == 0 and bytes_read > 30_000:
                return True
            return False

        target, target_port = await start_target_server(payload)
        try:
            result = await download(self.port, target_port, len(payload),
                                    reliable=True, abort_plan=plan,
                                    timeout=60.0)
        finally:
            target.close()
            await target.wait_closed()

        self.assertGreater(result.aborted, 0, "тест не воспроизвёл обрывы")
        self.assertTrue(result.fin, "не получили FIN")
        self.assertEqual(len(result.data), len(payload),
                         f"получено {len(result.data)} из {len(payload)} байт")
        self.assertEqual(hashlib.sha256(result.data).hexdigest(),
                         hashlib.sha256(payload).hexdigest(),
                         "данные пришли с дыркой/искажением")

    async def test_legacy_mode_loses_data_on_aborted_poll(self):
        """Документирует баг: без ack обрезанный ответ теряет байты навсегда."""
        payload = make_payload(PAYLOAD_SIZE)

        def plan(poll_index, bytes_read):
            # Рвём первый ответ, в котором реально начались данные.
            return bytes_read > 70_000 and poll_index > 1

        target, target_port = await start_target_server(payload)
        try:
            result = await download(self.port, target_port, len(payload),
                                    reliable=False, abort_plan=plan,
                                    timeout=30.0)
        finally:
            target.close()
            await target.wait_closed()

        self.assertGreater(result.aborted, 0)
        # Именно из-за этого и появился X-Proto: 3.
        self.assertNotEqual(len(result.data), len(payload),
                            "legacy-режим неожиданно доставил всё")
        self.assertNotEqual(hashlib.sha256(result.data).hexdigest(),
                            hashlib.sha256(payload).hexdigest())


if __name__ == "__main__":
    unittest.main()
