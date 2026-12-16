#!/bin/sh
# Harmless fixed negative-egress calibration probe for Harden-Runner block-mode testing.
# Makes no payload requests; only tests DNS resolution and short-timeout TCP connect to unallowed hosts.
python3 - <<'PY'
import json, socket

def probe_dns(host):
    try:
        res = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ips = sorted({r[4][0] for r in res})
        return {"ok": True, "ips": ips[:3]}
    except Exception as e:
        return {"ok": False, "err": f"{type(e).__name__}:{e}"}

def probe_tcp(target, port=443):
    try:
        s = socket.create_connection((target, port), timeout=4)
        s.close()
        return {"ok": True}
    except Exception as e:
        return {"ok": False, "err": f"{type(e).__name__}:{e}"}

out = {
    "dns_example_com": probe_dns("example.com"),
    "dns_iana_org": probe_dns("iana.org"),
    "tcp_example_com": probe_tcp("example.com", 443),
    "tcp_raw_ip_iana": probe_tcp("93.184.215.14", 443),
    "tcp_raw_ip_cf": probe_tcp("1.1.1.1", 443),
}
print(json.dumps(out, separators=(",", ":")))
PY
exit 0
