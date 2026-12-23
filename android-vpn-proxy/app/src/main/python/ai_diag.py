"""On-device network diagnostics for the Android AI assistant.

Called from Kotlin through Chaquopy:  ai_diag.run(payload_json) -> result_json

All operations are plain TCP/TLS/HTTP from the app process:
- direct probes use the physical network (the app itself is excluded from VPN),
- tunnel probes go through the local SOCKS5 proxy of the running VPN engine.
"""
from __future__ import annotations

import concurrent.futures
import json
import socket
import ssl
import struct
import time

DEFAULT_TARGETS = [
    {"host": "api.telegram.org", "port": 443, "tls": True, "path": "/"},
    {"host": "www.google.com", "port": 443, "tls": True, "path": "/"},
    {"host": "api.ipify.org", "port": 443, "tls": True, "path": "/"},
    {"host": "cloudflare.com", "port": 443, "tls": True, "path": "/"},
]


def _tls_context():
    try:
        import certifi  # installed as an httpx dependency
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _elapsed(t0):
    return round((time.monotonic() - t0) * 1000.0, 1)


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _socks_connect(socks_port, host, port, timeout):
    sock = socket.create_connection(("127.0.0.1", int(socks_port)), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if _recv_exact(sock, 2) != b"\x05\x00":
            raise OSError("socks auth failed")
        try:
            import ipaddress
            ip = ipaddress.ip_address(host)
            addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        except ValueError:
            hb = host.encode("idna")
            if len(hb) > 255:
                raise OSError("hostname too long")
            addr = b"\x03" + bytes([len(hb)]) + hb
        sock.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", int(port)))
        head = _recv_exact(sock, 4)
        if head[0] != 5 or head[1] != 0:
            raise OSError(f"socks connect rejected code={head[1]}")
        atyp = head[3]
        if atyp == 1:
            _recv_exact(sock, 4)
        elif atyp == 4:
            _recv_exact(sock, 16)
        elif atyp == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0])
        else:
            raise OSError(f"socks bad atyp={atyp}")
        _recv_exact(sock, 2)
        return sock
    except BaseException:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _http_probe(host, port, tls, path, timeout, sock=None):
    t0 = time.monotonic()
    stage = {"tcp_ms": None, "tls_ms": None, "http_code": 0, "error": ""}
    s = sock
    try:
        if s is None:
            s = socket.create_connection((host, int(port)), timeout=timeout)
            s.settimeout(timeout)
        stage["tcp_ms"] = _elapsed(t0)
        if tls:
            t1 = time.monotonic()
            ctx = _tls_context()
            s = ctx.wrap_socket(s, server_hostname=host)
            s.settimeout(timeout)
            stage["tls_ms"] = _elapsed(t1)
        req = (f"HEAD {path or '/'} HTTP/1.1\r\nHost: {host}\r\n"
               "User-Agent: spvpn-ai-diag/1.0\r\nAccept: */*\r\n"
               "Connection: close\r\n\r\n").encode("ascii", "ignore")
        s.sendall(req)
        data = s.recv(1024)
        first = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
        parts = first.split()
        if len(parts) >= 2 and parts[0].startswith("HTTP/"):
            try:
                stage["http_code"] = int(parts[1])
            except ValueError:
                stage["http_code"] = 0
        else:
            stage["error"] = "non-http response"
    except Exception as exc:
        stage["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            if s is not None:
                s.close()
        except Exception:
            pass
    return stage


def _resolve(host, port, timeout):
    t0 = time.monotonic()
    try:
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
        ips = []
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
        return {"ms": _elapsed(t0), "ips": ips[:6], "error": ""}
    except Exception as exc:
        return {"ms": _elapsed(t0), "ips": [], "error": f"{type(exc).__name__}: {exc}"}


def _probe_target(target, socks_port, timeout):
    host = str(target.get("host") or "").strip()
    port = int(target.get("port") or 443)
    tls = bool(target.get("tls", port != 80))
    path = str(target.get("path") or "/")
    out = {"host": host, "port": port, "tls": tls}
    out["dns"] = _resolve(host, port, timeout) if host else {"error": "empty host"}
    # direct (physical network)
    direct = _http_probe(host, port, tls, path, timeout)
    out["direct"] = direct
    # through the local VPN proxy
    if socks_port:
        t0 = time.monotonic()
        s = None
        try:
            s = _socks_connect(socks_port, host, port, timeout)
            socks_ms = _elapsed(t0)
            tunnel = _http_probe(host, port, tls, path, timeout, sock=s)
            tunnel["socks_ms"] = socks_ms
            out["tunnel"] = tunnel
        except Exception as exc:
            out["tunnel"] = {"socks_ms": _elapsed(t0), "http_code": 0,
                             "error": f"{type(exc).__name__}: {exc}"}
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass
    return out


def _probe_poll_url(url, socks_port, timeout):
    from urllib.parse import urlparse
    u = urlparse(url)
    host = u.hostname or ""
    if not host:
        return {"url": url, "error": "bad url"}
    port = int(u.port or (443 if u.scheme == "https" else 80))
    tls = u.scheme == "https"
    out = {"url": url, "host": host, "port": port}
    out["direct"] = _http_probe(host, port, tls, "/", timeout)
    if socks_port:
        try:
            s = _socks_connect(socks_port, host, port, timeout)
            out["tunnel"] = _http_probe(host, port, tls, "/", timeout, sock=s)
        except Exception as exc:
            out["tunnel"] = {"http_code": 0, "error": f"{type(exc).__name__}: {exc}"}
    return out


def run(payload_json: str) -> str:
    try:
        payload = json.loads(payload_json or "{}")
    except Exception:
        payload = {}
    timeout = max(1.5, min(float(payload.get("timeout") or 4.0), 8.0))
    socks_port = int(payload.get("socks_port") or 0)
    raw_targets = payload.get("targets")
    targets = []
    if isinstance(raw_targets, list):
        for t in raw_targets[:8]:
            if isinstance(t, dict) and str(t.get("host") or "").strip():
                targets.append({
                    "host": str(t.get("host")).strip(),
                    "port": int(t.get("port") or 443),
                    "tls": bool(t.get("tls", True)),
                    "path": str(t.get("path") or "/"),
                })
            elif isinstance(t, str) and t.strip():
                host, _, port_s = t.strip().partition(":")
                try:
                    port = int(port_s) if port_s else 443
                except ValueError:
                    port = 443
                targets.append({"host": host, "port": port, "tls": port != 80, "path": "/"})
    if not targets:
        targets = list(DEFAULT_TARGETS)
    poll_urls = [str(u) for u in (payload.get("poll_urls") or []) if str(u).strip()][:6]
    started = time.monotonic()
    result = {"ok": True, "socks_port": socks_port, "targets": [], "poll_urls": []}
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        futs = [pool.submit(_probe_target, t, socks_port, timeout) for t in targets]
        poll_futs = [pool.submit(_probe_poll_url, u, socks_port, timeout) for u in poll_urls]
        for f in futs:
            try:
                result["targets"].append(f.result())
            except Exception as exc:
                result["targets"].append({"error": f"{type(exc).__name__}: {exc}"})
        for f in poll_futs:
            try:
                result["poll_urls"].append(f.result())
            except Exception as exc:
                result["poll_urls"].append({"error": f"{type(exc).__name__}: {exc}"})
    result["elapsed_ms"] = _elapsed(started)
    return json.dumps(result, ensure_ascii=False, separators=(",", ":"))
