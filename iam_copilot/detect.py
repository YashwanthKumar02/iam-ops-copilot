"""Detectors. Each returns a list of signals: plain dicts with the same keys.

Anomaly scoring is a robust z-score (median and MAD over the last 24 h of
5-minute buckets), so one bad hour in the baseline doesn't hide the next one.
"""
import statistics

BUCKET = 300
RECENT = 3600


def signal(kind, priority, start, detail, app=None, account=None, end=None, value=None):
    return {"kind": kind, "priority": priority, "app": app, "account": account,
            "start": start, "end": end or start, "value": value, "detail": detail}


def spikes(db, now, outcome, kind, min_count, z_min=6.0):
    rows = db.execute(
        "SELECT app, ts / ? AS b, SUM(outcome = ?) AS n FROM auth_events "
        "WHERE ts >= ? AND ts < ? GROUP BY app, b", (BUCKET, outcome, now - 86400, now)).fetchall()
    by_app = {}
    for r in rows:
        by_app.setdefault(r["app"], {})[r["b"]] = r["n"]
    out = []
    recent_from = (now - RECENT) // BUCKET
    for app, buckets in by_app.items():
        base = [n for b, n in buckets.items() if b < recent_from]
        if len(base) < 12:
            continue  # not enough history to call anything abnormal
        med = statistics.median(base)
        mad = statistics.median(abs(n - med) for n in base) * 1.4826 or 1.0
        hot = sorted(b for b, n in buckets.items() if b >= recent_from and n >= min_count and (n - med) / mad >= z_min)
        if hot:
            peak = max(buckets[b] for b in hot)
            out.append(signal(kind, "P2", hot[0] * BUCKET, f"{outcome} count peaked at {peak} per 5 min "
                              f"(baseline median {med:g}, robust z {(peak - med) / mad:.1f})",
                              app=app, end=(hot[-1] + 1) * BUCKET, value=peak))
    return out


def new_ip_service_logins(db, now):
    rows = db.execute(
        "SELECT e.account, e.app, e.src_ip, MIN(e.ts) AS first FROM auth_events e "
        "WHERE e.account_type = 'service' AND e.ts >= ? AND e.outcome = 'success' AND NOT EXISTS ("
        "  SELECT 1 FROM auth_events p WHERE p.account = e.account AND p.src_ip = e.src_ip AND p.ts < ?) "
        "GROUP BY e.account, e.app, e.src_ip", (now - RECENT, now - RECENT)).fetchall()
    return [signal("service_account_new_ip", "P1", r["first"],
                   f"{r['account']} authenticated to {r['app']} from {r['src_ip']}, never seen for this account",
                   app=r["app"], account=r["account"], value=r["src_ip"]) for r in rows]


def stale_credentials(db, now, max_age_days=90):
    rows = db.execute("SELECT * FROM service_accounts WHERE last_rotated < ?", (now - max_age_days * 86400,))
    return [signal("stale_credential", "P4", now,
                   f"{r['name']} (owner {r['owner']}) last rotated {(now - r['last_rotated']) // 86400} days ago; "
                   f"vault managed: {'yes' if r['vault_managed'] else 'no'}",
                   account=r["name"], value=(now - r["last_rotated"]) // 86400) for r in rows]


def run_all(db, now):
    return (spikes(db, now, "failure", "auth_failure_spike", min_count=20)
            + spikes(db, now, "locked", "lockout_surge", min_count=3)
            + new_ip_service_logins(db, now)
            + stale_credentials(db, now))
