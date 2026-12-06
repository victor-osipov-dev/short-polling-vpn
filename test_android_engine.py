"""Тесты надёжной доставки в Android-движке (X-Proto: 3).

Проверяется ровно то, что ломалось на больших загрузках: кадры должны
писаться в локальный поток строго по seq, дубликаты после ретрансмита
игнорироваться, а X-Ack — отражать последний непрерывно принятый кадр.

Запуск: python -m unittest test_android_engine -v
"""

import asyncio
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "android-vpn-proxy", "app", "src", "main", "python"))

import proxy_engine as engine  # noqa: E402


class FakeWriter:
    def __init__(self):
        self.chunks = []
        self.closed = False

    def write(self, data):
        self.chunks.append(bytes(data))

    async def drain(self):
        pass

    def close(self):
        self.closed = True

    @property
    def data(self):
        return b"".join(self.chunks)


def make_tunnel():
    tunnel = engine.ClientTunnel.__new__(engine.ClientTunnel)
    tunnel.lock = asyncio.Lock()
    tunnel.sessions = {}
    tunnel.server_base = "https://entry"
    tunnel._last_activity = 0
    tunnel._dns_pending = {}
    return tunnel


def add_session(tunnel, sid, base="https://entry"):
    session = engine.ClientSession(sid, FakeWriter())
    session.server_base = base
    tunnel.sessions[sid] = session
    return session


class ReliableDispatchTest(unittest.IsolatedAsyncioTestCase):
    async def test_only_contiguous_frames_are_written(self):
        tunnel = make_tunnel()
        sid = b"\x01" * 16
        session = add_session(tunnel, sid)

        # seq=2 при expected=0 — разрыв, писать нельзя (сервер повторит).
        await tunnel._dispatch_single_frame(engine.Frame(sid, 2, engine.FLAG_DATA, b"BB"), True)
        self.assertEqual(session.writer.data, b"")

        await tunnel._dispatch_single_frame(engine.Frame(sid, 1, engine.FLAG_DATA, b"AA"), True)
        self.assertEqual(session.writer.data, b"AA")
        self.assertEqual(session.expected, 1)

        # Дошёл отложенный: теперь 2 идёт следом.
        await tunnel._dispatch_single_frame(engine.Frame(sid, 2, engine.FLAG_DATA, b"BB"), True)
        self.assertEqual(session.writer.data, b"AABB")
        self.assertEqual(session.expected, 2)

    async def test_duplicate_after_retransmit_is_ignored(self):
        tunnel = make_tunnel()
        sid = b"\x02" * 16
        session = add_session(tunnel, sid)

        await tunnel._dispatch_single_frame(engine.Frame(sid, 1, engine.FLAG_DATA, b"X"), True)
        await tunnel._dispatch_single_frame(engine.Frame(sid, 1, engine.FLAG_DATA, b"X"), True)

        self.assertEqual(session.writer.data, b"X")
        self.assertEqual(session.expected, 1)

    async def test_fin_obeys_order(self):
        tunnel = make_tunnel()
        sid = b"\x03" * 16
        session = add_session(tunnel, sid)

        await tunnel._dispatch_single_frame(engine.Frame(sid, 1, engine.FLAG_DATA, b"data"), True)
        await tunnel._dispatch_single_frame(engine.Frame(sid, 3, engine.FLAG_FIN, b""), True)
        self.assertFalse(session.writer.closed)

        await tunnel._dispatch_single_frame(engine.Frame(sid, 2, engine.FLAG_FIN, b""), True)
        self.assertTrue(session.writer.closed)
        self.assertEqual(session.expected, 2)

    async def test_ack_header_per_entry_url(self):
        tunnel = make_tunnel()
        sid_a = b"\x0a" * 16
        sid_b = b"\x0b" * 16
        sid_c = b"\x0c" * 16
        session_a = add_session(tunnel, sid_a)
        session_b = add_session(tunnel, sid_b)
        add_session(tunnel, sid_c, base="https://other")
        session_a.expected = 5
        session_b.expected = 0

        header = await tunnel._ack_header("https://entry")
        parts = set(header.split(","))
        self.assertEqual(parts, {f"{sid_a.hex()}=5", f"{sid_b.hex()}=0"})

    async def test_legacy_mode_writes_everything(self):
        tunnel = make_tunnel()
        sid = b"\x04" * 16
        session = add_session(tunnel, sid)

        await tunnel._dispatch_single_frame(engine.Frame(sid, 7, engine.FLAG_DATA, b"a"), False)
        await tunnel._dispatch_single_frame(engine.Frame(sid, 3, engine.FLAG_DATA, b"b"), False)
        self.assertEqual(session.writer.data, b"ab")


if __name__ == "__main__":
    unittest.main()
