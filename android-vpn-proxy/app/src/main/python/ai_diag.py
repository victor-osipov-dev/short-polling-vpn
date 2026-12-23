"""On-device network diagnostics for the Android AI assistant.

Called from Kotlin through Chaquopy:  ai_diag.run(payload_json) -> result_json

All operations are plain TCP/TLS/HTTP from the app process:
- direct probes use the physical network (the app itself is excluded from VPN),
- tunnel probes go through the local SOCKS5 proxy of the running VPN engine.
"""
from __future__ import annotations

import concurrent.futures
import json
import random
import socket
import ssl
import struct
import time
from urllib.parse import quote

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


def _http_get(host, port, path, tls, socks_port, timeout, extra_headers=None,
              max_bytes=65536, idle_timeout=1.5, return_body=False, connect_host=None):
    t0 = time.monotonic()
    stage = {
        "socks_ms": None, "tcp_ms": None, "tls_ms": None,
        "first_byte_ms": None, "bytes_received": 0, "body_bytes": 0,
        "http_code": 0, "content_length": None, "completed": False,
        "stalled": False, "error": "",
    }
    s = None
    try:
        if socks_port:
            t = time.monotonic()
            s = _socks_connect(socks_port, host, port, timeout)
            stage["socks_ms"] = _elapsed(t)
        else:
            t = time.monotonic()
            s = socket.create_connection((connect_host or host, int(port)), timeout=timeout)
            s.settimeout(timeout)
            stage["tcp_ms"] = _elapsed(t)
        if tls:
            t = time.monotonic()
            ctx = _tls_context()
            s = ctx.wrap_socket(s, server_hostname=host)
            s.settimeout(timeout)
            stage["tls_ms"] = _elapsed(t)
        hdrs = {
            "Host": host,
            "User-Agent": "spvpn-ai-diag/1.0",
            "Accept": "*/*",
            "Connection": "close",
        }
        if extra_headers:
            hdrs.update(extra_headers)
        req = "GET " + (path or "/") + " HTTP/1.1\r\n"
        req += "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        s.sendall(req.encode("ascii", "ignore"))
        t_req = time.monotonic()
        buf = bytearray()
        header_end = -1
        content_length = None
        while len(buf) < max_bytes:
            elapsed = time.monotonic() - t0
            remain = timeout - elapsed
            if remain <= 0:
                if stage["first_byte_ms"] is not None:
                    stage["stalled"] = True
                else:
                    stage["error"] = "timeout"
                break
            read_timeout = min(idle_timeout, remain) if stage["first_byte_ms"] is not None else min(timeout, remain)
            s.settimeout(max(0.2, read_timeout))
            try:
                chunk = s.recv(min(16384, max_bytes - len(buf)))
            except socket.timeout:
                if stage["first_byte_ms"] is not None:
                    stage["stalled"] = True
                else:
                    stage["error"] = "timeout"
                break
            if not chunk:
                break
            if stage["first_byte_ms"] is None:
                stage["first_byte_ms"] = _elapsed(t_req)
            buf.extend(chunk)
            if header_end < 0:
                idx = buf.find(b"\r\n\r\n")
                if idx >= 0:
                    header_end = idx + 4
                    head = bytes(buf[:idx]).decode("latin1", "replace").split("\r\n")
                    parts = head[0].split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        stage["http_code"] = int(parts[1])
                    for line in head[1:]:
                        if ":" in line:
                            k, v = line.split(":", 1)
                            if k.strip().lower() == "content-length":
                                try:
                                    content_length = int(v.strip())
                                except ValueError:
                                    pass
            if content_length is not None and len(buf) >= header_end + content_length and header_end >= 0:
                break
        raw = bytes(buf)
        stage["bytes_received"] = len(raw)
        if header_end >= 0:
            body = raw[header_end:]
            stage["body_bytes"] = len(body)
        else:
            body = raw
            stage["body_bytes"] = len(raw)
            stage["stalled"] = False
            if not stage["error"]:
                stage["error"] = "no http headers"
        stage["content_length"] = content_length
        if content_length is not None:
            if stage["body_bytes"] >= content_length:
                stage["completed"] = True
        elif len(raw) >= max_bytes:
            stage["completed"] = True
        elif stage["http_code"] > 0 and not stage["stalled"] and not stage["error"]:
            stage["completed"] = True
        if return_body:
            stage["_body"] = body
    except socket.timeout:
        stage["error"] = stage["error"] or "timeout"
    except ConnectionResetError:
        stage["error"] = "reset"
    except ssl.SSLError as exc:
        stage["error"] = "tls: " + str(exc)[:120]
    except Exception as exc:
        stage["error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
    finally:
        try:
            if s is not None:
                s.close()
        except Exception:
            pass
    stage["elapsed_ms"] = _elapsed(t0)
    return stage


# ── DNS wire helpers ─────────────────────────────────────────────────────────

def _dns_name(name):
    out = bytearray()
    for label in name.rstrip(".").split("."):
        b = label.encode("idna")
        if not b or len(b) > 63:
            raise ValueError("bad label")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _dns_query(name, qtype=1):
    qid = random.randint(0, 65535)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return qid, header + _dns_name(name) + struct.pack("!HH", qtype, 1)


def _dns_read_name(data, off):
    labels = []
    jumped = False
    orig = off
    seen = 0
    while off < len(data) and seen < 32:
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if (ln & 0xC0) == 0xC0:
            if off + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                orig = off + 2
            jumped = True
            off = ptr
            seen += 1
            continue
        off += 1
        labels.append(data[off:off + ln].decode("latin1", "replace"))
        off += ln
        seen += 1
    return ".".join(labels), (orig if jumped else off)


def _parse_dns(data):
    if len(data) < 12:
        return {"error": "short packet"}
    qid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", data, 0)
    off = 12
    try:
        for _ in range(qd):
            _, off = _dns_read_name(data, off)
            off += 4
        answers = []
        for _ in range(min(an, 16)):
            _, off = _dns_read_name(data, off)
            if off + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", data, off)
            off += 10
            rdata_off = off
            rdata = data[off:off + rdlen]
            off += rdlen
            if rtype == 1 and rdlen == 4:
                val = socket.inet_ntoa(rdata)
            elif rtype == 28 and rdlen == 16:
                val = socket.inet_ntop(socket.AF_INET6, rdata)
            elif rtype == 5:
                val, _ = _dns_read_name(data, rdata_off)
            else:
                val = rdata.hex()[:32]
            answers.append({"type": rtype, "ttl": ttl, "value": val})
    except Exception as exc:
        return {"id": qid, "error": f"parse: {exc}"}
    return {
        "id": qid, "flags": flags, "rcode": flags & 0xF,
        "answers": answers, "nxdomain": (flags & 0xF) == 3,
    }


def _dns_udp(server, name, qtype=1, timeout=2.5, port=53):
    t0 = time.monotonic()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        qid, q = _dns_query(name, qtype)
        s.sendto(q, (server, port))
        data, addr = s.recvfrom(4096)
        res = _parse_dns(data)
        res["ms"] = _elapsed(t0)
        res["id_match"] = res.get("id") == qid
        res["from"] = addr[0]
        return res
    except socket.timeout:
        return {"error": "timeout", "ms": _elapsed(t0)}
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"[:120], "ms": _elapsed(t0)}
    finally:
        s.close()


def _dns_tcp(server, name, qtype=1, timeout=2.5, port=53):
    t0 = time.monotonic()
    s = None
    try:
        qid, q = _dns_query(name, qtype)
        s = socket.create_connection((server, port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(struct.pack("!H", len(q)) + q)
        ln = struct.unpack("!H", _recv_exact(s, 2))[0]
        data = _recv_exact(s, ln)
        res = _parse_dns(data)
        res["ms"] = _elapsed(t0)
        res["id_match"] = res.get("id") == qid
        return res
    except socket.timeout:
        return {"error": "timeout", "ms": _elapsed(t0)}
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"[:120], "ms": _elapsed(t0)}
    finally:
        try:
            if s is not None:
                s.close()
        except Exception:
            pass


def _socks_udp_dns(socks_port, server_ip, name, timeout=4.0):
    t0 = time.monotonic()
    ctrl = None
    udp = None
    try:
        qid, q = _dns_query(name)
        ctrl = socket.create_connection(("127.0.0.1", int(socks_port)), timeout=timeout)
        ctrl.settimeout(timeout)
        ctrl.sendall(b"\x05\x01\x00")
        if _recv_exact(ctrl, 2) != b"\x05\x00":
            raise OSError("socks auth failed")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        head = _recv_exact(ctrl, 4)
        if head[0] != 5 or head[1] != 0:
            raise OSError(f"socks udp associate rejected code={head[1]}")
        atyp = head[3]
        if atyp == 1:
            relay_ip = socket.inet_ntoa(_recv_exact(ctrl, 4))
        elif atyp == 4:
            relay_ip = socket.inet_ntop(socket.AF_INET6, _recv_exact(ctrl, 16))
        elif atyp == 3:
            ln = _recv_exact(ctrl, 1)[0]
            relay_ip = _recv_exact(ctrl, ln).decode("latin1")
        else:
            raise OSError("bad relay atyp")
        relay_port = struct.unpack("!H", _recv_exact(ctrl, 2))[0]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        pkt = b"\x00\x00\x00\x01" + socket.inet_aton(server_ip) + struct.pack("!H", 53) + q
        udp.sendto(pkt, ("127.0.0.1", relay_port))
        data, _ = udp.recvfrom(4096)
        if len(data) < 10:
            raise OSError("short socks udp reply")
        typ = data[3]
        off = 4
        if typ == 1:
            off += 4
        elif typ == 4:
            off += 16
        elif typ == 3:
            off += 1 + data[off]
        else:
            raise OSError("bad resp atyp")
        off += 2
        res = _parse_dns(data[off:])
        res["ms"] = _elapsed(t0)
        res["id_match"] = res.get("id") == qid
        return res
    except socket.timeout:
        return {"error": "timeout", "ms": _elapsed(t0)}
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"[:120], "ms": _elapsed(t0)}
    finally:
        for sock in (udp, ctrl):
            try:
                if sock is not None:
                    sock.close()
            except Exception:
                pass


def _doh_query(domain, socks_port, timeout=4.0):
    endpoints = [
        ("cloudflare-dns.com", f"/dns-query?name={quote(domain)}&type=A"),
        ("dns.google", f"/resolve?name={quote(domain)}&type=A"),
    ]
    errors = []
    for host, path in endpoints:
        r = _http_get(host, 443, path, True, socks_port, timeout,
                      extra_headers={"Accept": "application/dns-json"},
                      max_bytes=65536, idle_timeout=1.5, return_body=True)
        body = r.pop("_body", b"")
        if r.get("http_code") == 200 and body:
            try:
                j = json.loads(body.decode("utf-8", "replace"))
                answers = j.get("Answer") or []
                ips = [str(a.get("data")) for a in answers if a.get("type") == 1]
                return {
                    "ok": True, "source": host, "rcode": j.get("Status"),
                    "ips": ips, "ms": r.get("elapsed_ms"),
                }
            except Exception as exc:
                errors.append(f"{host}: bad json {exc}")
        else:
            errors.append(f"{host}: {r.get('error') or ('http ' + str(r.get('http_code')))}")
    return {"ok": False, "error": "; ".join(errors)[:200]}


def _ips_for_host(host, sock_port, timeout):
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ips = []
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
        if ips:
            return ips, "system"
    except Exception:
        pass
    doh = _doh_query(host, sock_port, timeout)
    if doh.get("ok"):
        ips = [ip for ip in doh.get("ips", []) if ip]
        if ips:
            return ips, "doh"
    return [], "none"


def _sni_handshake(host_ip, port, sni, socks_port, timeout):
    t0 = time.monotonic()
    s = None
    try:
        if socks_port:
            s = _socks_connect(socks_port, host_ip, port, timeout)
        else:
            s = socket.create_connection((host_ip, port), timeout=timeout)
            s.settimeout(timeout)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ss = ctx.wrap_socket(s, server_hostname=sni if sni else None)
        ss.settimeout(timeout)
        try:
            ss.do_handshake()
            state = "ok"
        except ssl.SSLError as exc:
            state = "tls_error"
        except socket.timeout:
            state = "timeout"
        except ConnectionResetError:
            state = "reset"
        except Exception as exc:
            state = "error:" + type(exc).__name__
        try:
            ss.close()
        except Exception:
            pass
        return {"state": state, "ms": _elapsed(t0)}
    except socket.timeout:
        return {"state": "timeout", "ms": _elapsed(t0)}
    except ConnectionResetError:
        return {"state": "reset", "ms": _elapsed(t0)}
    except ssl.SSLError:
        # wrap_socket() may perform the handshake immediately (Python 3.11).
        # A TLS alert proves the peer/path answered; it is not a silent freeze.
        return {"state": "tls_error", "ms": _elapsed(t0)}
    except Exception as exc:
        return {"state": "error:" + type(exc).__name__, "ms": _elapsed(t0)}
    finally:
        try:
            if s is not None:
                s.close()
        except Exception:
            pass


def _freeze_probe(host, port, path, socks_port, timeout):
    connect_host = None
    if not socks_port:
        # If direct DNS is poisoned/NODATA, still try the real IP learned via
        # DoH (through VPN if available) so the transfer test can run.
        ips, _source = _ips_for_host(host, socks_port, min(timeout, 2.5))
        connect_host = next((x for x in ips if ":" not in x), None)
    return _http_get(host, port, path, True, socks_port, timeout,
                     max_bytes=80000, idle_timeout=1.5, connect_host=connect_host)



def _quic_probe(ip, port, socks_port, timeout):
    """Send a QUIC long-header packet with an unsupported version.

    RFC 9000: a QUIC server that receives an unsupported version may reply with
    a Version Negotiation packet. Any reply proves UDP/port passes the path;
    timeout/reset/refused indicates UDP filtering or blocking.
    """
    t0 = time.monotonic()
    ctrl = None
    udp = None
    try:
        dcid = bytes(random.getrandbits(8) for _ in range(8))
        # Long header (1), fixed bit (1), Initial type (00), reserved 00 -> 0xC0.
        # Version 0x0a0a0a0a is reserved/unsupported and triggers VN.
        pkt = bytes([0xC0]) + b"\x0a\x0a\x0a\x0a" + bytes([len(dcid)]) + dcid
        pkt += b"\x00"  # zero-length SCID
        pkt += b"\x00" * max(0, 1200 - len(pkt))
        if socks_port:
            ctrl = socket.create_connection(("127.0.0.1", int(socks_port)), timeout=timeout)
            ctrl.settimeout(timeout)
            ctrl.sendall(b"\x05\x01\x00")
            if _recv_exact(ctrl, 2) != b"\x05\x00":
                raise OSError("socks auth failed")
            ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            head = _recv_exact(ctrl, 4)
            if head[0] != 5 or head[1] != 0:
                raise OSError(f"socks udp associate rejected code={head[1]}")
            atyp = head[3]
            if atyp == 1:
                relay_ip = socket.inet_ntoa(_recv_exact(ctrl, 4))
            elif atyp == 4:
                relay_ip = socket.inet_ntop(socket.AF_INET6, _recv_exact(ctrl, 16))
            elif atyp == 3:
                ln = _recv_exact(ctrl, 1)[0]
                relay_ip = _recv_exact(ctrl, ln).decode("latin1")
            else:
                raise OSError("bad relay atyp")
            relay_port = struct.unpack("!H", _recv_exact(ctrl, 2))[0]
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.settimeout(timeout)
            payload = b"\x00\x00\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", int(port)) + pkt
            udp.sendto(payload, ("127.0.0.1", relay_port))
            data, _ = udp.recvfrom(4096)
            if len(data) < 10:
                raise OSError("short socks udp reply")
            rtyp = data[3]
            off = 4
            if rtyp == 1:
                off += 4
            elif rtyp == 4:
                off += 16
            elif rtyp == 3:
                off += 1 + data[off]
            else:
                raise OSError("bad response atyp")
            off += 2
            reply = data[off:]
        else:
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.settimeout(timeout)
            udp.connect((ip, int(port)))
            udp.send(pkt)
            reply, _addr = udp.recvfrom(4096)
        if len(reply) < 6:
            return {"state": "short_reply", "bytes": len(reply), "ms": _elapsed(t0)}
        version = struct.unpack_from("!I", reply, 1)[0]
        if version == 0:
            return {"state": "ok_version_negotiation", "bytes": len(reply), "ms": _elapsed(t0)}
        return {"state": "ok_udp_reply", "bytes": len(reply), "ms": _elapsed(t0)}
    except socket.timeout:
        return {"state": "timeout", "ms": _elapsed(t0)}
    except ConnectionRefusedError:
        return {"state": "refused_or_icmp_unreachable", "ms": _elapsed(t0)}
    except ConnectionResetError:
        return {"state": "reset", "ms": _elapsed(t0)}
    except OSError as exc:
        msg = str(exc)[:100]
        if "timed out" in msg.lower():
            return {"state": "timeout", "ms": _elapsed(t0)}
        return {"state": "error:" + msg, "ms": _elapsed(t0)}
    finally:
        for sock in (udp, ctrl):
            try:
                if sock is not None:
                    sock.close()
            except Exception:
                pass


def _freeze_verdict(r):
    if not isinstance(r, dict):
        return "error"
    if r.get("completed"):
        return "complete"
    body = int(r.get("body_bytes") or 0)
    err = str(r.get("error") or "")
    if err == "reset":
        kind = "reset"
    elif err.startswith("tls:"):
        return "tls_error"
    elif r.get("stalled"):
        kind = "stalled"
    elif err == "timeout":
        kind = "timeout"
    elif err:
        kind = "error"
    else:
        kind = "incomplete"
    if body > 0:
        kb = round(body / 1024.0, 1)
        hint = ""
        if 12288 <= body <= 20480:
            hint = "_near_16KB"
        elif 28672 <= body <= 36864:
            hint = "_near_32KB"
        return f"{kind}_after_{kb}KB{hint}"
    return kind

DEFAULT_DNS_DOMAINS = ["api.telegram.org", "rutracker.org", "youtube.com", "www.google.com"]
DEFAULT_FREEZE_TARGETS = [
    {"host": "speed.cloudflare.com", "port": 443, "path": "/__down?bytes=65536"},
    {"host": "ash-speed.hetzner.com", "port": 443, "path": "/1MB.bin"},
    {"host": "proof.ovh.net", "port": 443, "path": "/files/1Mb.dat"},
    {"host": "www.google.com", "port": 443, "path": "/"},
]
DEFAULT_SNI_HOSTS = ["example.com", "ash-speed.hetzner.com", "proof.ovh.net"]
DEFAULT_QUIC_HOSTS = ["www.google.com", "cloudflare.com", "youtube.com"]



def _dns_verdict(item):
    baseline = item.get("baseline_ips") or []
    system_ips = [ip for ip in item.get("system", {}).get("ips", []) if ":" not in ip]
    direct_ips = set(system_ips)
    rcodes = set()
    udp_errors = 0
    udp_items = item.get("udp") or {}
    for res in udp_items.values():
        if res.get("error"):
            udp_errors += 1
        else:
            rcodes.add(res.get("rcode"))
            for a in res.get("answers", []):
                if a.get("type") == 1:
                    direct_ips.add(a["value"])
    item["direct_ips"] = sorted(direct_ips)
    flags = []
    if baseline:
        base_source = item.get("baseline_source", "")
        if "doh" in base_source:
            if not direct_ips:
                if 3 in rcodes or item.get("system", {}).get("error"):
                    flags.append("blocked_or_nxdomain")
                elif udp_errors == len(udp_items) and udp_items:
                    flags.append("dns_udp_timeout")
                else:
                    flags.append("no_direct_answer")
            elif set(direct_ips) != set(baseline):
                private_like = all(
                    ip.startswith(("0.", "10.", "127.", "192.168.", "169.254.", "100.64.", "198.18."))
                    for ip in direct_ips
                )
                flags.append("sinkhole_private_ip" if private_like else "different_ips")
        else:
            flags.append("baseline_weak")
    if udp_items and udp_errors == len(udp_items):
        tcp = item.get("tcp53") or {}
        if any(isinstance(v, dict) and not v.get("error") for v in tcp.values()):
            flags.append("udp53_blocked_tcp53_ok")
    if (not item.get("doh_direct", {}).get("ok")) and item.get("doh_tunnel", {}).get("ok"):
        flags.append("doh_direct_blocked_tunnel_ok")
    if item.get("tunnel_udp") and item.get("tunnel_udp", {}).get("error"):
        flags.append("tunnel_dns_error")
    item["verdict"] = ",".join(flags) if flags else "ok"
    return item


def _normalize_freeze_targets(raw):
    from urllib.parse import urlparse
    out = []
    for t in (raw or [])[:4]:
        if isinstance(t, dict):
            host = str(t.get("host") or "").strip()
            if not host:
                continue
            out.append({
                "host": host,
                "port": int(t.get("port") or 443),
                "path": str(t.get("path") or "/"),
            })
            continue
        if not isinstance(t, str) or not t.strip():
            continue
        value = t.strip()
        if "://" in value:
            u = urlparse(value)
            host = u.hostname or ""
            port = int(u.port or (443 if u.scheme == "https" else 80))
            path = u.path or "/"
            if u.query:
                path += "?" + u.query
        else:
            path = "/"
            if "/" in value:
                hostport, rest = value.split("/", 1)
                path = "/" + rest
            else:
                hostport = value
            if ":" in hostport:
                host, port_s = hostport.rsplit(":", 1)
                try:
                    port = int(port_s)
                except ValueError:
                    host, port = hostport, 443
            else:
                host, port = hostport, 443
        host = host.strip().strip("/")
        if host:
            out.append({"host": host, "port": port, "path": path})
    return out


def run_deep(payload):
    timeout = max(1.5, min(float(payload.get("timeout") or 4.0), 8.0))
    socks_port = int(payload.get("socks_port") or 0)
    domains = payload.get("dns_domains")
    if not isinstance(domains, list) or not domains:
        domains = DEFAULT_DNS_DOMAINS
    domains = [str(d).strip() for d in domains if str(d).strip()][:6]
    freeze_targets = _normalize_freeze_targets(payload.get("freeze_targets")) or list(DEFAULT_FREEZE_TARGETS)
    sni_hosts = payload.get("sni_hosts")
    if not isinstance(sni_hosts, list) or not sni_hosts:
        sni_hosts = DEFAULT_SNI_HOSTS
    sni_hosts = [str(h).strip() for h in sni_hosts if str(h).strip()][:3]
    quic_hosts = payload.get("quic_hosts")
    if not isinstance(quic_hosts, list) or not quic_hosts:
        quic_hosts = DEFAULT_QUIC_HOSTS
    quic_hosts = [str(h).strip() for h in quic_hosts if str(h).strip()][:3]
    started = time.monotonic()
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=24)
    try:
        dns_jobs = {}
        for domain in domains:
            jobs = {
                "system": pool.submit(_resolve, domain, 443, timeout),
                "udp": {r: pool.submit(_dns_udp, r, domain, 1, min(2.2, timeout))
                        for r in ("1.1.1.1", "8.8.8.8", "77.88.8.8")},
                "tcp53": {r: pool.submit(_dns_tcp, r, domain, 1, min(2.2, timeout))
                          for r in ("8.8.8.8", "1.1.1.1")},
                "doh_direct": pool.submit(_doh_query, domain, 0, min(timeout, 3.5)),
            }
            if socks_port:
                jobs["tunnel_udp"] = pool.submit(_socks_udp_dns, socks_port, "1.1.1.1", domain, min(timeout, 4.0))
                jobs["doh_tunnel"] = pool.submit(_doh_query, domain, socks_port, min(timeout, 3.5))
            dns_jobs[domain] = jobs

        freeze_jobs = []
        for target in freeze_targets:
            pair = {
                "target": target,
                "direct": pool.submit(_freeze_probe, target["host"], target["port"],
                                      target["path"], 0, min(timeout, 4.0)),
            }
            if socks_port:
                pair["tunnel"] = pool.submit(_freeze_probe, target["host"], target["port"],
                                             target["path"], socks_port, min(timeout, 4.0))
            freeze_jobs.append(pair)

        sni_resolve = {host: pool.submit(_ips_for_host, host, socks_port, min(timeout, 3.0))
                       for host in sni_hosts}
        quic_resolve = {host: pool.submit(_ips_for_host, host, socks_port, min(timeout, 3.0))
                        for host in quic_hosts}
        for host, fut in quic_resolve.items():
            try:
                ips, source = fut.result()
            except Exception as exc:
                ips, source = [], f"error:{type(exc).__name__}"
            ip = next((x for x in ips if ":" not in x), None)
            quic_resolve[host] = (ip, source, ips)

        # Resolve SNI hosts first (fast); then launch all handshake variants in parallel.
        resolved_hosts = []
        result = {}
        for host, fut in sni_resolve.items():
            try:
                ips, source = fut.result()
            except Exception as exc:
                ips, source = [], f"error:{type(exc).__name__}"
            ip = next((x for x in ips if ":" not in x), None)
            resolved_hosts.append((host, ip, source, ips))

        handshakes = []
        for host, ip, source, ips in resolved_hosts:
            if not ip:
                continue
            seen = set()
            for sni in (host, "google.com", "example.com", None):
                key = "" if sni is None else sni
                if key in seen:
                    continue
                seen.add(key)
                direct_f = pool.submit(_sni_handshake, ip, 443, sni, 0, min(timeout, 3.5))
                tunnel_f = pool.submit(_sni_handshake, ip, 443, sni, socks_port, min(timeout, 3.5)) if socks_port else None
                handshakes.append((host, sni, direct_f, tunnel_f))

        quic_jobs = []
        for host in quic_hosts:
            ip, source, ips = quic_resolve[host]
            if not ip:
                quic_jobs.append((host, None, source, ips, None, None))
                continue
            q_direct = pool.submit(_quic_probe, ip, 443, 0, min(timeout, 3.0))
            q_tunnel = pool.submit(_quic_probe, ip, 443, socks_port, min(timeout, 3.0)) if socks_port else None
            quic_jobs.append((host, ip, source, ips, q_direct, q_tunnel))

        dns_out = {}
        for domain, jobs in dns_jobs.items():
            item = {
                "domain": domain,
                "system": jobs["system"].result(),
                "udp": {r: f.result() for r, f in jobs["udp"].items()},
                "tcp53": {r: f.result() for r, f in jobs["tcp53"].items()},
                "doh_direct": jobs["doh_direct"].result(),
            }
            if "tunnel_udp" in jobs:
                item["tunnel_udp"] = jobs["tunnel_udp"].result()
            if "doh_tunnel" in jobs:
                item["doh_tunnel"] = jobs["doh_tunnel"].result()
            baseline = []
            base_source = ""
            for src in ("doh_tunnel", "doh_direct"):
                res = item.get(src) or {}
                if res.get("ok") and res.get("ips"):
                    baseline = res["ips"]
                    base_source = src
                    break
            if not baseline:
                counts = {}
                for res in item["udp"].values():
                    if not res.get("error") and res.get("rcode") == 0:
                        for a in res.get("answers", []):
                            if a.get("type") == 1:
                                counts[a["value"]] = counts.get(a["value"], 0) + 1
                if counts:
                    baseline = [max(counts, key=counts.get)]
                    base_source = "udp_majority"
            item["baseline_ips"] = baseline
            item["baseline_source"] = base_source
            dns_out[domain] = _dns_verdict(item)
        result["dns"] = dns_out

        freeze_out = []
        for pair in freeze_jobs:
            target = pair["target"]
            row = {"host": target["host"], "port": target["port"], "path": target["path"]}
            row["direct"] = pair["direct"].result()
            row["direct"]["verdict"] = _freeze_verdict(row["direct"])
            if "tunnel" in pair:
                row["tunnel"] = pair["tunnel"].result()
                row["tunnel"]["verdict"] = _freeze_verdict(row["tunnel"])
            freeze_out.append(row)
        result["freeze"] = freeze_out

        by_host = {h: {"host": h, "ip": ip, "ip_source": source, "ips": ips, "variants": []}
                   for h, ip, source, ips in resolved_hosts}
        grouped = {}
        for host, sni, direct_f, tunnel_f in handshakes:
            grouped.setdefault(host, []).append((sni, direct_f, tunnel_f))
        for host, entries in grouped.items():
            for sni, direct_f, tunnel_f in entries:
                row = {"sni": sni if sni else "<none>", "direct": direct_f.result()}
                if tunnel_f is not None:
                    row["tunnel"] = tunnel_f.result()
                by_host[host]["variants"].append(row)
        result["sni"] = list(by_host.values())

        quic_out = []
        for host, ip, source, ips, q_direct, q_tunnel in quic_jobs:
            row = {"host": host, "ip": ip, "ip_source": source, "ips": ips}
            if ip and q_direct is not None:
                row["direct"] = q_direct.result()
                if q_tunnel is not None:
                    row["tunnel"] = q_tunnel.result()
            else:
                row["error"] = "no ipv4"
            quic_out.append(row)
        result["quic"] = quic_out
    finally:
        pool.shutdown(wait=False)
    result["elapsed_ms"] = _elapsed(started)
    return result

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
    if payload.get("deep"):
        try:
            result["deep"] = run_deep(payload)
        except Exception as exc:
            result["deep"] = {"error": f"{type(exc).__name__}: {exc}"}
    result["elapsed_ms"] = _elapsed(started)
    return json.dumps(result, ensure_ascii=False, separators=(",", ":"))
