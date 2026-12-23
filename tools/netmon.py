#!/usr/bin/env python3
"""Continuous network/egress monitor for the short-polling VPN server.

Runs every minute from cron, probes direct internet, DNS resolvers and every
configured egress proxy, classifies failures (timeout, refused, TLS, HTTP 5xx,
bad content-type, etc.) and appends one JSON object per run to
/var/log/spvpn-netmon.jsonl.
"""
from __future__ import annotations

import concurrent.futures
import datetime
import json
import os
import re
import socket
import struct
import subprocess
import time

CONFIG = "/opt/short-polling-vpn/config.yaml"
LOG_JSONL = "/var/log/spvpn-netmon.jsonl"
LOG_TEXT = "/var/log/spvpn-netmon.log"
TIMEOUT = 5

exit_labels = {
    0: "ok",
    5: "proxy_dns_fail",
    6: "dns_fail",
    7: "connect_refused",
    18: "partial",
    28: "timeout",
    35: "tls_fail",
    52: "empty_reply",
    56: "recv_error",
    60: "cert_fail",
    97: "socks_fail",
}


def read_config():
    try:
        import yaml
        with open(CONFIG, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


def curl_probe(proxy: str | None, url: str, timeout: float = TIMEOUT):
    args = ["curl", "-sS", "--max-time", str(timeout), "-o", "/dev/null",
            "-w", "%{http_code}|%{time_total}|%{remote_ip}|%{content_type}"]
    if proxy:
        args += ["--socks5-hostname", proxy]
    else:
        args += ["--noproxy", "*"]
    args.append(url)
    started = time.monotonic()
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout + 3)
        code = p.returncode
        parts = (p.stdout or "").strip().split("|")
        http_code = int(parts[0]) if parts and parts[0].isdigit() else 0
        total = float(parts[1]) if len(parts) > 1 and parts[1] else round(time.monotonic() - started, 3)
        remote_ip = parts[2] if len(parts) > 2 else ""
        ctype = parts[3] if len(parts) > 3 else ""
        status = exit_labels.get(code, f"curl_{code}")
        if code == 0:
            if http_code >= 500:
                status = f"http_{http_code}"
            elif http_code == 0:
                status = "empty_reply"
            elif ctype.startswith("text/html") and "octet-stream" not in ctype:
                status = f"html_{http_code}"
            else:
                status = f"ok_{http_code}"
        return {"status": status, "http": http_code, "t": round(total, 3),
                "ip": remote_ip, "exit": code, "err": (p.stderr or "").strip()[:120]}
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "http": 0, "t": timeout, "ip": "", "exit": 28, "err": "subprocess timeout"}
    except Exception as exc:
        return {"status": "err", "http": 0, "t": round(time.monotonic() - started, 3),
                "ip": "", "exit": -1, "err": f"{type(exc).__name__}: {exc}"[:120]}


def dns_probe(server: str, port: int = 53):
    qname = b"\x06google\x03com\x00"
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"
    started = time.monotonic()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(query, (server, port))
        data, _ = s.recvfrom(2048)
        dt = round(time.monotonic() - started, 3)
        if len(data) < 12:
            return {"status": "dns_short", "t": dt}
        rcode = data[3] & 0x0F
        ancount = struct.unpack("!H", data[6:8])[0]
        return {"status": "ok" if rcode == 0 and ancount > 0 else f"dns_rcode_{rcode}",
                "t": dt, "answers": ancount}
    except socket.timeout:
        return {"status": "dns_timeout", "t": 3.0}
    except Exception as exc:
        return {"status": f"dns_{type(exc).__name__}", "t": round(time.monotonic() - started, 3)}
    finally:
        s.close()


def service_states():
    out = {}
    for name in ("short-polling-vpn", "spvpn-fi-egress", "xray"):
        try:
            p = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=3)
            out[name] = p.stdout.strip() or "unknown"
        except Exception:
            out[name] = "?"
    return out


def main():
    cfg = read_config()
    egress = {}
    raw_egress = ((cfg.get("server") or {}).get("egress_proxies") or {})
    for k, v in raw_egress.items():
        if k and v:
            egress[str(k)] = str(v)
    # Also include main Xray inbounds that can serve as fallback egress.
    egress.setdefault("fi-main-xray", "user:12345@127.0.0.1:1083")
    egress.setdefault("nl-main-xray", "user:12345@127.0.0.1:1087")

    targets = {
        "google": "https://www.google.com",
        "telegram": "https://api.telegram.org",
        "youtube": "https://www.youtube.com",
        "cloudflare": "https://cloudflare.com",
        "ipify": "https://api.ipify.org",
    }
    direct_targets = {
        "google": "https://www.google.com",
        "telegram": "https://api.telegram.org",
        "telegram_ip": "https://149.154.167.220",
        "youtube": "https://www.youtube.com",
        "cloudflare": "https://cloudflare.com",
    }
    resolvers = [("1.1.1.1", 53), ("8.8.8.8", 53), ("77.88.8.8", 53)]

    jobs = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        for name, url in direct_targets.items():
            jobs[("direct", name)] = pool.submit(curl_probe, None, url)
        for r in resolvers:
            jobs[("dns", r[0])] = pool.submit(dns_probe, r[0], r[1])
        for pname, proxy in egress.items():
            for tname in ("google", "telegram", "ipify"):
                jobs[("egress", f"{pname}:{tname}")] = pool.submit(curl_probe, proxy, targets[tname])
        results = {}
        for key, fut in jobs.items():
            category, name = key
            try:
                results.setdefault(category, {})[name] = fut.result()
            except Exception as exc:
                results.setdefault(category, {})[name] = {"status": f"err_{type(exc).__name__}", "t": 0}

    try:
        load1, load5, load15 = os.getloadavg()
    except Exception:
        load1 = load5 = load15 = 0.0

    record = {
        "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "services": service_states(),
        "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
        **results,
    }

    line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    try:
        if os.path.exists(LOG_JSONL) and os.path.getsize(LOG_JSONL) > 2 * 1024 * 1024:
            os.replace(LOG_JSONL, LOG_JSONL + ".1")
    except Exception:
        pass
    with open(LOG_JSONL, "a", encoding="utf-8") as f:
        f.write(line + "\n")

    summary_parts = []
    for label, value in record["direct"].items():
        summary_parts.append(f"d:{label}={value.get('status')}/{value.get('t')}")
    for label, value in record["dns"].items():
        summary_parts.append(f"dns:{label}={value.get('status')}/{value.get('t')}")
    for label, value in record["egress"].items():
        summary_parts.append(f"e:{label}={value.get('status')}/{value.get('t')}")
    text = f"{record['ts']} " + " ".join(summary_parts)
    with open(LOG_TEXT, "a", encoding="utf-8") as f:
        f.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
