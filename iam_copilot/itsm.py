"""ITSM hand-off: ServiceNow Table API incident, or a JSON file in outbox/ when no instance is set.

Set SN_INSTANCE (https://<name>.service-now.com), SN_USER, SN_PASSWORD to post for real.
correlation_id makes it idempotent: an incident already filed is not filed again.
"""
import base64
import json
import os
import urllib.parse
import urllib.request
from pathlib import Path

IMPACT_URGENCY = {"P1": ("1", "1"), "P2": ("1", "2"), "P3": ("2", "2"), "P4": ("3", "3")}


def payload(incident, note):
    impact, urgency = IMPACT_URGENCY[incident["priority"]]
    steps = "\n".join(f"  {n}. {s}" for n, s in enumerate(note["next_steps"], 1))
    return {
        "short_description": f"[{incident['priority']}] {incident['title']}"[:160],
        "description": (f"{note['summary']}\n\nLikely cause: {note['likely_cause']}\nBlast radius: {note['blast_radius']}"
                        f"\n\nNext steps:\n{steps}\n\nRunbooks: {', '.join(note['runbook_refs']) or 'none'}"
                        f"\nTriage source: {note.get('source', '?')} (confidence {note['confidence']})"),
        "impact": impact, "urgency": urgency, "category": "IAM",
        "assignment_group": os.environ.get("SN_ASSIGNMENT_GROUP", "IAM Operations"),
        "correlation_id": f"iam-copilot-{incident['key']}",
    }


def _request(method, url, body=None):
    auth = base64.b64encode(f"{os.environ['SN_USER']}:{os.environ['SN_PASSWORD']}".encode()).decode()
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": f"Basic {auth}", "Accept": "application/json",
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)["result"]


def send(body, outbox="outbox"):
    instance = os.environ.get("SN_INSTANCE")
    if not instance:
        path = Path(outbox) / f"{body['correlation_id']}.json"
        if path.exists():
            return {"mode": "outbox", "path": str(path), "created": False}
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(body, indent=2), encoding="utf-8")
        return {"mode": "outbox", "path": str(path), "created": True}
    base = f"{instance.rstrip('/')}/api/now/table/incident"
    q = urllib.parse.urlencode({"sysparm_query": f"correlation_id={body['correlation_id']}", "sysparm_limit": 1})
    existing = _request("GET", f"{base}?{q}")
    if existing:
        return {"mode": "servicenow", "number": existing[0]["number"], "created": False}
    made = _request("POST", base, body)
    return {"mode": "servicenow", "number": made["number"], "sys_id": made["sys_id"], "created": True}
