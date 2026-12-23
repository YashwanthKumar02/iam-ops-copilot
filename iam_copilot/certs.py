"""TLS certificate expiry check against live endpoints (IdP, LDAPS, API gateways).

Public TLS certs max out at 200 days since March 2026, 100 days from March 2027 and 47 days
from March 2029 (CA/B Forum ballot SC-081v3), so alert on a share of lifetime, not a fixed 30 days.
"""
import socket
import ssl
import time

from .detect import signal


def check(host, port=443, timeout=5.0):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return {"host": host, "port": port, "status": "invalid", "error": e.verify_message}
    except OSError as e:
        return {"host": host, "port": port, "status": "unreachable", "error": str(e)}
    start, end = ssl.cert_time_to_seconds(cert["notBefore"]), ssl.cert_time_to_seconds(cert["notAfter"])
    left = (end - time.time()) / 86400
    lifetime = (end - start) / 86400
    return {"host": host, "port": port, "status": "ok", "days_left": round(left, 1),
            "lifetime_days": round(lifetime), "share_left": round(left / lifetime, 2)}


def to_signals(results, now):
    out = []
    for r in results:
        target = f"{r['host']}:{r['port']}"
        if r["status"] != "ok":
            out.append(signal("cert_" + r["status"], "P1" if r["status"] == "invalid" else "P2", now,
                              f"{target}: {r['error']}", app=target))
        elif r["share_left"] < 0.1 or r["days_left"] < 7:
            out.append(signal("cert_expiring", "P2", now, f"{target} expires in {r['days_left']} days", app=target))
        elif r["share_left"] < 0.33:  # renew at two thirds of lifetime, as ACME clients do
            out.append(signal("cert_expiring", "P3", now, f"{target} expires in {r['days_left']} days "
                              f"({r['lifetime_days']}-day cert)", app=target))
    return out
