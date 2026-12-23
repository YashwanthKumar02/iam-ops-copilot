"""Synthetic 24 h of IAM auth logs with three injected problems.

Injected in the last hour before `now`:
  1. password spray on sso-portal from 203.0.113.0/24 (failure spike + lockouts)
  2. svc-hr-sync logs into ldap from an IP it has never used
  3. svc-backup's credential was last rotated 200 days ago
"""
import random

APPS = ["sso-portal", "ldap", "iga-provisioning", "pam-vault"]
SERVICE = {"svc-backup": "10.0.9.10", "svc-hr-sync": "10.0.9.11", "svc-ci-deploy": "10.0.9.12"}
DAY = 86400


def generate(db, now, seed=7):
    rnd = random.Random(seed)
    rows = []
    for minute in range(now - DAY, now, 60):
        for app in APPS:
            for _ in range(rnd.randint(5, 15)):
                user = f"user{rnd.randint(1, 200):03d}"
                failed = rnd.random() < 0.03
                rows.append((minute + rnd.randint(0, 59), app, user, "human",
                             f"10.0.{rnd.randint(1, 8)}.{rnd.randint(1, 254)}",
                             "failure" if failed else "success", "bad_password" if failed else None))
        if minute % 900 == 0:  # service accounts bind every 15 min from their fixed host
            for name, ip in SERVICE.items():
                rows.append((minute, "ldap", name, "service", ip, "success", None))

    spray = now - 40 * 60
    for t in range(spray, spray + 10 * 60):
        if rnd.random() < 0.8:  # roughly 48 failures a minute
            user = f"user{rnd.randint(1, 200):03d}"
            rows.append((t, "sso-portal", user, "human", f"203.0.113.{rnd.randint(1, 254)}", "failure", "bad_password"))
        if rnd.random() < 0.05:
            rows.append((t, "sso-portal", f"user{rnd.randint(1, 200):03d}", "human",
                         f"203.0.113.{rnd.randint(1, 254)}", "locked", "lockout_threshold"))
    rows.append((now - 35 * 60, "ldap", "svc-hr-sync", "service", "198.51.100.23", "success", None))

    db.executemany("INSERT INTO auth_events VALUES (?,?,?,?,?,?,?)", rows)
    db.executemany("INSERT OR REPLACE INTO service_accounts VALUES (?,?,?,?)", [
        ("svc-backup", "infra-team", now - 200 * DAY, 0),
        ("svc-hr-sync", "hr-it", now - 20 * DAY, 1),
        ("svc-ci-deploy", "platform", now - 45 * DAY, 1),
    ])
    db.commit()
    return len(rows)
