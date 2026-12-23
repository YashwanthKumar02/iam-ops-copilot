"""python -m iam_copilot demo | certs HOST[:PORT]... | serve"""
import argparse
import json
import time
from pathlib import Path

from . import certs, pipeline, simulate, store


def main():
    ap = argparse.ArgumentParser(prog="iam_copilot")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="simulate 24 h of auth logs, detect, triage, file tickets")
    d.add_argument("--db", default="demo.db")
    d.add_argument("--check-cert", action="append", default=[], metavar="HOST[:PORT]")
    c = sub.add_parser("certs", help="check TLS expiry of live endpoints")
    c.add_argument("targets", nargs="+", metavar="HOST[:PORT]")
    s = sub.add_parser("serve", help="webhook receiver on 127.0.0.1")
    s.add_argument("--db", default="demo.db")
    s.add_argument("--port", type=int, default=8090)
    a = ap.parse_args()

    def check(targets):
        return [certs.check(h, int(p or 443)) for h, _, p in (t.partition(":") for t in targets)]

    if a.cmd == "certs":
        print(json.dumps(check(a.targets), indent=1))
    elif a.cmd == "serve":
        store.connect(a.db)
        from .server import serve
        serve(a.db, a.port)
    else:
        Path(a.db).unlink(missing_ok=True)
        db = store.connect(a.db)
        now = int(time.time()) // 60 * 60
        print(f"simulated {simulate.generate(db, now)} auth events")
        for inc in pipeline.run(db, now, certs.to_signals(check(a.check_cert), now)):
            t = inc["triage"]
            print(f"\n[{inc['priority']}] {inc['title']}  ({len(inc['signals'])} signal(s))")
            print(f"  {t['summary']}")
            for step in t["next_steps"][:4]:
                print(f"   - {step}")
            print(f"  runbooks: {', '.join(t['runbook_refs'])} | triage: {t['source']} | ticket: {inc['ticket']}")


if __name__ == "__main__":
    main()
