import json
import threading
import urllib.error
import urllib.request

import pytest

from iam_copilot import certs, detect, pipeline, simulate, store, triage
from iam_copilot.correlate import correlate
from iam_copilot.runbooks import Index
from iam_copilot.server import ThreadingHTTPServer, make_handler

NOW = 1_800_000_000 // 60 * 60


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setenv("IAM_COPILOT_OFFLINE", "1")
    monkeypatch.delenv("SN_INSTANCE", raising=False)


@pytest.fixture
def db(tmp_path):
    db = store.connect(tmp_path / "t.db")
    simulate.generate(db, NOW)
    return db


def test_detectors_find_exactly_the_injected_problems(db):
    sigs = detect.run_all(db, NOW)
    found = {(s["kind"], s["app"] if s["kind"] != "stale_credential" else s["account"]) for s in sigs}
    assert found == {("auth_failure_spike", "sso-portal"), ("lockout_surge", "sso-portal"),
                     ("service_account_new_ip", "ldap"), ("stale_credential", "svc-backup")}
    spike = next(s for s in sigs if s["kind"] == "auth_failure_spike")
    assert NOW - 45 * 60 <= spike["start"] <= NOW - 35 * 60


def test_correlation_merges_spray_signals_into_one_incident(db):
    incs = correlate(detect.run_all(db, NOW))
    assert len(incs) == 3
    spray = next(i for i in incs if "sso-portal" in i["entities"])
    assert {s["kind"] for s in spray["signals"]} == {"auth_failure_spike", "lockout_surge"}
    assert next(i for i in incs if "svc-hr-sync" in i["entities"])["priority"] == "P1"
    assert [i["key"] for i in incs] == [i["key"] for i in correlate(detect.run_all(db, NOW))]


def test_retrieval_ranks_the_matching_runbook_first():
    idx = Index()
    assert idx.search("password spray lockout sso-portal")[0]["id"].startswith("password-spray")
    assert idx.search("service account new ip never seen")[0]["id"].startswith("service-account-anomaly")
    assert idx.search("certificate expires renew")[0]["id"].startswith("certificate-expiry")
    assert idx.search("stale_credential on svc-backup last rotated 200 days ago")[0]["id"].startswith("credential-hygiene")


def test_made_up_runbook_refs_are_dropped():
    note = {"runbook_refs": ["password-spray#triage-steps", "invented#x"], "confidence": "high"}
    out = triage.checked(note, [{"id": "password-spray#triage-steps"}])
    assert out["runbook_refs"] == ["password-spray#triage-steps"]
    assert out["confidence"] == "low" and out["dropped_refs"] == ["invented#x"]


def test_pipeline_files_one_ticket_per_incident_and_is_idempotent(db, tmp_path):
    first = pipeline.run(db, NOW, outbox=tmp_path / "out")
    assert all(i["ticket"]["created"] for i in first)
    assert all(i["triage"]["next_steps"] for i in first)
    body = json.loads(open(first[0]["ticket"]["path"]).read())
    assert body["correlation_id"].startswith("iam-copilot-") and body["impact"] in "123"
    again = pipeline.run(db, NOW, outbox=tmp_path / "out")
    assert not any(i["ticket"]["created"] for i in again)
    assert len(store.list_incidents(db)) == 3


def test_cert_thresholds_follow_lifetime_share():
    rs = [{"host": "a", "port": 443, "status": "ok", "days_left": 60, "lifetime_days": 200, "share_left": 0.3},
          {"host": "b", "port": 443, "status": "ok", "days_left": 150, "lifetime_days": 200, "share_left": 0.75},
          {"host": "c", "port": 443, "status": "ok", "days_left": 4, "lifetime_days": 47, "share_left": 0.09},
          {"host": "d", "port": 636, "status": "invalid", "error": "certificate has expired"}]
    assert [(s["app"], s["priority"]) for s in certs.to_signals(rs, NOW)] == [("a:443", "P3"), ("c:443", "P2"), ("d:636", "P1")]


def test_webhook_requires_token_and_files_ticket(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBHOOK_TOKEN", "s3cret")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(str(tmp_path / "w.db"), str(tmp_path / "out")))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_port}/webhook/dynatrace"
    problem = {"ProblemID": "P-42", "ProblemTitle": "Synthetic login monitor failing", "State": "OPEN",
               "ImpactedEntity": "sso-portal", "ProblemSeverity": "AVAILABILITY"}

    def post(body, token):
        req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "X-Webhook-Token": token})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    try:
        assert post(problem, "wrong")[0] == 401
        assert post({"State": "OPEN"}, "s3cret")[0] == 400
        assert post({**problem, "State": "RESOLVED"}, "s3cret")[1] == {"ignored": "state RESOLVED"}
        code, out = post(problem, "s3cret")
        assert code == 200 and out["ticket"]["created"]
        assert out["triage"]["runbook_refs"][0].startswith("monitoring-problem")
    finally:
        httpd.shutdown()
