"""SQLite storage: auth events, service-account inventory, incidents."""
import json
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_events(
  ts INTEGER NOT NULL, app TEXT NOT NULL, account TEXT NOT NULL,
  account_type TEXT NOT NULL CHECK (account_type IN ('human', 'service')),
  src_ip TEXT NOT NULL, outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'locked')),
  reason TEXT);
CREATE INDEX IF NOT EXISTS ix_events_app_ts ON auth_events(app, ts);
CREATE INDEX IF NOT EXISTS ix_events_account ON auth_events(account, ts);
CREATE TABLE IF NOT EXISTS service_accounts(
  name TEXT PRIMARY KEY, owner TEXT NOT NULL, last_rotated INTEGER NOT NULL, vault_managed INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS incidents(
  key TEXT PRIMARY KEY, opened INTEGER NOT NULL, title TEXT NOT NULL, priority TEXT NOT NULL,
  signals TEXT NOT NULL, triage TEXT NOT NULL, ticket TEXT NOT NULL);
"""


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def save_incident(db, inc, triage, ticket):
    db.execute(
        "INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?,?)",
        (inc["key"], inc["start"], inc["title"], inc["priority"],
         json.dumps(inc["signals"]), json.dumps(triage), json.dumps(ticket)))
    db.commit()


def list_incidents(db):
    rows = db.execute("SELECT * FROM incidents ORDER BY opened DESC").fetchall()
    return [{**dict(r), **{k: json.loads(r[k]) for k in ("signals", "triage", "ticket")}} for r in rows]
