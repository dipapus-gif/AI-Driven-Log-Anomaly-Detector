"""Agent, response, ingestion, tailer and platform API tests. No network, no real LLM."""

import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import agent  # noqa: E402
import api  # noqa: E402
import auth  # noqa: E402
import intel  # noqa: E402
import netguard  # noqa: E402
import respond  # noqa: E402
import soc  # noqa: E402
import store  # noqa: E402
import tailer  # noqa: E402


# ---- helpers ---------------------------------------------------------------

@pytest.fixture()
def app(database, tmp_path, monkeypatch):
    monkeypatch.setenv("AUTH_SECRET", "x" * 48)
    for name in ("AUTH_DISABLED", "SIGNUP_ENABLED", "VERCEL", "ANTHROPIC_API_KEY",
                 "ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY", "RESPONSE_WEBHOOK_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(api, "MODEL_DIR", tmp_path)
    monkeypatch.setattr(api, "_models", type(api._models)())
    auth.reset_rate_limits()
    return api.app


def signup(app, name):
    c = TestClient(app)
    assert c.post("/api/signup", json={"username": name, "password": "correct horse battery"}).status_code == 200
    return c


@pytest.fixture()
def alice(app):
    return signup(app, "alice")


class ScriptedLLM:
    """Plays back a fixed list of replies, like the Messages API would."""
    model = "scripted"

    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def create(self, system, messages, tools, force_tool=None):
        self.calls.append({"force_tool": force_tool, "n": len(messages)})
        return "tool_use", self.replies.pop(0)


def tool(name, **inp):
    return [{"type": "tool_use", "id": f"t{name}", "name": name, "input": inp}]


# ---- netguard --------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://example.com/hook", "https://127.0.0.1/x", "https://169.254.169.254/latest",
    "https://10.0.0.5/x", "https://example.com:8443/x", "https://user:pw@example.com/x",
    "https://localhost/x", "https://db.internal/x", "ftp://example.com/x",
])
def test_webhook_urls_that_must_be_refused(url):
    assert netguard.check_webhook_url(url)


def test_public_https_webhook_url_is_accepted():
    assert netguard.check_webhook_url("https://hooks.example.com/services/abc") is None


def test_hostname_resolving_to_private_address_is_refused():
    resolver = lambda host, port, type=None: [(2, 1, 6, "", ("10.1.2.3", 443))]  # noqa: E731
    with pytest.raises(netguard.WebhookError):
        netguard.post_json("https://rebind.example.com/x", {}, resolver=resolver)


# ---- agent -----------------------------------------------------------------

def make_incident(**over):
    base = {"id": 1, "src_ip": "203.0.113.50", "risk_score": 88.0, "title": "x", "status": "new",
            "window_start": 1_000_000.0, "window_end": 1_000_900.0,
            "evidence": {"meta": {"user": "bob"}, "features": {"failed_logins": 40, "fail_ratio": 1.0,
                                                               "event_count": 40, "distinct_ports": 1},
                         "explanation": [], "threshold": 60}}
    base.update(over)
    return base


def test_normalize_drops_actions_aimed_at_unrelated_hosts():
    case = agent.Case(1, make_incident(), store.DEFAULT_CONFIG, events=[])
    raw = {"verdict": "true_positive", "confidence": 0.9, "severity": "high", "title": "t", "summary": "s",
           "root_cause": "r", "recommended_actions": [
               {"kind": "block_ip", "target": "203.0.113.50", "reason": "attacker"},
               {"kind": "isolate_host", "target": "198.51.100.99", "reason": "injected by a log line"}]}
    out = agent.normalize_verdict(case, raw)
    assert [a["target"] for a in out["recommended_actions"]] == ["203.0.113.50"]


def test_guardrail_refuses_dismissal_without_job_match_or_confidence():
    case = agent.Case(1, make_incident(risk_score=70), store.DEFAULT_CONFIG, events=[])
    v = {"verdict": "false_positive", "confidence": 0.6, "severity": "low", "guardrail_notes": [],
         "recommended_actions": []}
    assert agent.apply_guardrails(case, v, {}, [])["verdict"] == "needs_review"


def test_guardrail_never_dismisses_when_intel_says_malicious():
    case = agent.Case(1, make_incident(risk_score=60), store.DEFAULT_CONFIG, events=[])
    v = {"verdict": "false_positive", "confidence": 0.99, "severity": "low", "guardrail_notes": [],
         "recommended_actions": []}
    out = agent.apply_guardrails(case, v, {"203.0.113.50": {"reputation": "malicious"}}, [])
    assert out["verdict"] == "needs_review"


def test_llm_loop_calls_tools_then_submits_verdict(database):
    case = agent.Case(1, make_incident(), store.DEFAULT_CONFIG, events=[])
    llm = ScriptedLLM([
        tool("lookup_ip_reputation", ip="203.0.113.50"),
        tool("submit_verdict", verdict="true_positive", confidence=0.95, severity="high", title="Brute force",
             summary="s", root_cause="r",
             recommended_actions=[{"kind": "block_ip", "target": "203.0.113.50", "reason": "bad"}]),
    ])
    out = agent.investigate(case, intel.IntelClient(environ={}), llm)
    assert out["mode"] == "llm" and out["verdict"]["verdict"] == "true_positive"
    assert [t["type"] for t in out["trace"]].count("tool") >= 1


def test_llm_failure_falls_back_to_rules(database):
    class Broken:
        def create(self, *a, **k):
            raise RuntimeError("boom")

    case = agent.Case(1, make_incident(), store.DEFAULT_CONFIG, events=[])
    out = agent.investigate(case, intel.IntelClient(environ={}), Broken())
    assert out["mode"] == "rules" and out["verdict"]["verdict"] in ("true_positive", "needs_review")
    assert any("rules investigator" in t.get("text", "") for t in out["trace"])


def test_llm_that_never_submits_is_forced_on_the_last_step(database):
    case = agent.Case(1, make_incident(), store.DEFAULT_CONFIG, events=[])
    replies = [tool("get_window_events")] * (agent.MAX_STEPS - 1) + [
        tool("submit_verdict", verdict="needs_review", confidence=0.5, severity="medium", title="t",
             summary="s", root_cause="r", recommended_actions=[])]
    llm = ScriptedLLM(replies)
    agent.investigate(case, intel.IntelClient(environ={}), llm)
    assert llm.calls[-1]["force_tool"] == "submit_verdict" and llm.calls[0]["force_tool"] is None


# ---- intel -----------------------------------------------------------------

def test_private_ips_are_never_sent_to_external_services():
    seen = []
    client = intel.IntelClient(http=lambda *a, **k: seen.append(a) or {}, environ={"ABUSEIPDB_API_KEY": "k"})
    assert client.check_ip("10.0.0.7")["scope"] == "internal"
    assert seen == []


# ---- end to end through the HTTP API --------------------------------------

def test_platform_requires_login(app):
    c = TestClient(app)
    assert c.get("/api/platform/overview").status_code == 401
    assert c.get("/api/platform/incidents").status_code == 401


def test_demo_detects_attacks_and_gates_isolation(alice):
    since = alice.post("/api/platform/demo").json()["since"]
    first = alice.post(f"/api/platform/run?since={since}").json()
    while first.get("remaining"):
        first = alice.post(f"/api/platform/run?since={since}").json()
    incidents = alice.get("/api/platform/incidents").json()["incidents"]
    assert any(i["status"] == "confirmed" for i in incidents)
    actions = alice.get("/api/platform/actions").json()["actions"]
    isolating = [a for a in actions if a["kind"] == "isolate_host"]
    assert all(a["status"] in ("pending_approval", "recommended", "refused") for a in isolating)
    pending = [a for a in actions if a["status"] == "pending_approval"]
    if pending:
        r = alice.post(f"/api/platform/actions/{pending[0]['id']}/approve").json()
        assert r["status"] == "executed" and r["detail"]["connector"] == "built-in blocklist"
        assert alice.post(f"/api/platform/actions/{pending[0]['id']}/approve").status_code == 409
    report = alice.get(f"/api/platform/incidents/{incidents[0]['id']}/report.md")
    assert report.status_code == 200 and "Incident" in report.text


def test_demo_requires_confirmation_to_replace_data(alice):
    alice.post("/api/platform/demo")
    assert alice.post("/api/platform/demo").status_code == 409
    assert alice.post("/api/platform/demo?reset=true").status_code == 200


def test_accounts_cannot_see_each_other(app):
    a, b = signup(app, "alice"), signup(app, "bobby")
    since = a.post("/api/platform/demo").json()["since"]
    a.post(f"/api/platform/run?since={since}")
    iid = a.get("/api/platform/incidents").json()["incidents"][0]["id"]
    assert b.get("/api/platform/incidents").json()["incidents"] == []
    assert b.get(f"/api/platform/incidents/{iid}").status_code == 404
    assert b.post(f"/api/platform/incidents/{iid}/status", json={"status": "resolved"}).status_code == 404
    assert b.get("/api/platform/events/recent").json()["total"] == 0


def test_protected_host_is_never_isolated(alice):
    since = alice.post("/api/platform/demo").json()["since"]
    cfg = alice.get("/api/platform/config").json()
    cfg["protected_hosts"] = ["203.0.113.0/24", "198.51.100.0/24"]
    assert alice.put("/api/platform/config", json=cfg).status_code == 200
    alice.post(f"/api/platform/run?since={since}")
    actions = alice.get("/api/platform/actions").json()["actions"]
    assert not [a for a in actions if a["kind"] in ("isolate_host", "block_ip") and a["status"] == "executed"]


def test_config_rejects_private_webhook(alice):
    cfg = alice.get("/api/platform/config").json()
    cfg["alert_webhook"] = "https://169.254.169.254/latest"
    assert alice.put("/api/platform/config", json=cfg).status_code == 400


# ---- ingest ---------------------------------------------------------------

def test_ingest_needs_a_valid_token_and_is_per_account(app):
    a, b = signup(app, "alice"), signup(app, "bobby")
    anon = TestClient(app)
    line = json.dumps({"ts": time.time(), "src_ip": "10.0.0.5", "user": "alice", "event": "login_ok"})
    assert anon.post("/api/ingest", content=line).status_code == 401
    assert anon.post("/api/ingest", content=line, headers={"Authorization": "Bearer nope"}).status_code == 401
    token = a.post("/api/platform/tokens", json={"label": "t"}).json()["token"]
    h = {"Authorization": f"Bearer {token}"}
    r = anon.post("/api/ingest", content=line, headers=h)
    assert r.status_code == 200 and r.json()["accepted"] == 1
    assert a.get("/api/platform/events/recent").json()["total"] == 1
    assert b.get("/api/platform/events/recent").json()["total"] == 0
    tid = a.get("/api/platform/tokens").json()["tokens"][0]["id"]
    assert "token" not in a.get("/api/platform/tokens").json()["tokens"][0]
    assert a.delete(f"/api/platform/tokens/{tid}").status_code == 200
    assert anon.post("/api/ingest", content=line, headers=h).status_code == 401


def test_ingest_size_cap_and_rate_limit(alice, monkeypatch):
    token = alice.post("/api/platform/tokens", json={}).json()["token"]
    h = {"Authorization": f"Bearer {token}"}
    anon = TestClient(api.app)
    with monkeypatch.context() as m:
        m.setattr(soc, "MAX_INGEST_BYTES", 100)
        assert anon.post("/api/ingest", content=b"x" * 500, headers=h).status_code == 413
    import platform_api
    monkeypatch.setattr(platform_api, "INGEST_LIMIT", 2)
    codes = [anon.post("/api/ingest", content=b"", headers=h).status_code for _ in range(4)]
    assert 429 in codes


# ---- tailer ---------------------------------------------------------------

def test_follower_handles_partial_lines_rotation_and_truncation(tmp_path):
    p = tmp_path / "a.log"
    p.write_text("old\n")
    f = tailer.FileFollower(str(p))
    assert f.read_lines() == []                       # starts at the end
    with open(p, "a") as fh:
        fh.write("one\ntw")
    assert f.read_lines() == ["one"]                  # partial line is held back
    with open(p, "a") as fh:
        fh.write("o\n")
    assert f.read_lines() == ["two"]
    p.rename(tmp_path / "a.log.1")
    p.write_text("fresh\n")
    assert f.read_lines() == ["fresh"]                # rotation
    p.write_text("")
    f.read_lines()
    p.write_text("again\n")
    assert f.read_lines() == ["again"]                # truncation


def test_tailer_ships_lines_and_retries(tmp_path):
    got = []

    class H(BaseHTTPRequestHandler):
        fail = [1]

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if self.fail:
                self.fail.pop()
                self.send_response(503)
                self.end_headers()
                return
            got.append((self.headers["Authorization"], body.decode()))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    p = tmp_path / "x.log"
    p.write_text("a\nb\n")
    url = f"http://127.0.0.1:{srv.server_port}/api/ingest"
    src = tailer.FileFollower(str(p), from_start=True).read_lines
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) >= 3:          # retry delay, interval wait, then (after the successful retry) interval wait
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        tailer.run([src], url, "tok", sleep=sleep, log=lambda m: None)
    srv.shutdown()
    assert got == [("Bearer tok", "a\nb")]


def test_tailer_stops_on_bad_token():
    import urllib.error

    def opener(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 401, "no", {}, None)

    with pytest.raises(tailer.FatalError):
        tailer.send_batch("http://x/api/ingest", "bad", ["a"], opener=opener)


def test_tailer_refuses_plain_http_to_remote_hosts():
    with pytest.raises(SystemExit):
        tailer.main(["--url", "http://example.com/api/ingest", "-"])


# ---- real-world path: generator -> ingest -> train -> detect ---------------

def test_generated_logs_flow_through_ingest_train_and_detect(alice):
    import random
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
    import log_generator as gen

    now = time.time()
    rng = random.Random(7)
    token = alice.post("/api/platform/tokens", json={}).json()["token"]
    h = {"Authorization": f"Bearer {token}"}
    anon = TestClient(api.app)

    def send(events):
        body = "\n".join(json.dumps(e) for e in events)
        r = anon.post("/api/ingest?auto=false", content=body, headers=h)
        assert r.status_code == 200, r.text
        return r.json()

    for i in range(0, 4):                      # history in a few batches, like a shipper would
        part = gen.history(48, rng, now)
        send(part[i::4])
    assert alice.post("/api/platform/train").status_code == 200
    kinds = ["brute", "exfil", "beacon", "scan"]
    for k in kinds:
        send(gen.attack(k, rng, now))
    run = alice.post(f"/api/platform/run?since={now - 3 * 3600}").json()
    while run.get("remaining"):
        run = alice.post(f"/api/platform/run?since={now - 3 * 3600}").json()
    incidents = alice.get("/api/platform/incidents").json()["incidents"]
    sources = {i["src_ip"] for i in incidents if i["status"] in ("confirmed", "needs_review")}
    assert {"203.0.113.77", "198.51.100.200"} <= sources, (sources, run)
    stats = alice.get("/api/platform/stats").json()
    assert stats["buckets"] and sum(stats["severity"].values()) >= 2
    assert stats["top_sources"][0]["max_risk"] > 0


def test_stats_are_per_account(app):
    a, b = signup(app, "alice"), signup(app, "bobby")
    a.post("/api/platform/demo")
    assert sum(b.get("/api/platform/stats").json()["severity"].values()) == 0
    assert any(x["events"] for x in a.get("/api/platform/stats").json()["buckets"])


# ---- dashboard stats and the scenario kit ----------------------------------

def test_stats_reflect_incidents_and_are_per_account(app):
    a, b = signup(app, "alice"), signup(app, "bobby")
    since = a.post("/api/platform/demo").json()["since"]
    a.post(f"/api/platform/run?since={since}")
    st = a.get("/api/platform/stats").json()
    assert len(st["buckets"]) == 24 and sum(x["events"] for x in st["buckets"]) > 0
    assert st["top_sources"] and st["mitre"] and st["severity"]
    empty = b.get("/api/platform/stats").json()
    assert empty["top_sources"] == [] and sum(x["events"] for x in empty["buckets"]) == 0
    assert TestClient(app).get("/api/platform/stats").status_code == 401


def test_scenario_lines_are_parsed_by_the_server():
    import random
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import scenario
    import features
    random.seed(1)
    lines = scenario.normal(96, time.time())
    assert len(lines) > 500
    parsed = [features.parse_line(x, time.time()) for x in lines]
    assert all(parsed) and {p["action"] for p in parsed} >= {"success", "failure"}
    bad = features.parse_line(scenario.line(time.time(), "h", False, "root", scenario.ATTACKER, invalid=True), time.time())
    assert bad["src_ip"] == scenario.ATTACKER and bad["action"] == "failure"


def test_growing_attack_is_reinvestigated_with_the_full_picture(database):
    """The first batch of a brute force is only a few lines; the verdict must improve as it grows."""
    acct = 1
    now = time.time()
    since = now - now % 900
    soc.load_demo(acct)                       # gives the account a baseline and settings
    base = {"src_ip": "203.0.113.77", "dst_ip": None, "dst_port": 22, "proto": "tcp", "bytes": None,
            "username": "root", "host": "bastion", "action": "failure", "event_type": "auth", "message": "Failed password"}

    def burst(n, offset):
        return [{**base, "ts": since + offset + i} for i in range(n)]

    store.insert_events(acct, burst(6, 0))
    soc.process(acct, since, llm=None)
    first = store.list_incidents(acct)
    mine = [i for i in first if i["src_ip"] == "203.0.113.77"]
    if not mine:
        pytest.skip("six failures were not unusual enough for this model; growth rule not exercised")
    iid = mine[0]["id"]
    assert store.get_incident(acct, iid)["status"] in ("confirmed", "needs_review", "new")

    store.insert_events(acct, burst(60, 10))
    soc.process(acct, since, llm=None)
    final = store.get_incident(acct, iid)
    assert final["evidence"]["meta"]["n_events"] >= 60
    assert "brute" in (final["report"]["title"] + " ".join(final["report"]["mitre"])).lower()


# ---- containment that really executes ---------------------------------------

def test_builtin_connector_executes_and_feeds_the_blocklist(alice, monkeypatch):
    monkeypatch.delenv("CONTAINMENT_DRY_RUN", raising=False)
    account_id = store.list_blocks.__globals__["db"].run("SELECT id FROM users WHERE username = ?", ("alice",), fetch="one")["id"]
    connector = respond.connector_from_env(environ={}, account_id=account_id, who="alice")
    assert connector.name == "built-in blocklist"
    first = connector.execute("block_ip", "203.0.113.9", {"id": 1})
    assert first["ok"] and not first["dry_run"] and "blocked" in first["message"]
    assert "already on the list" in connector.execute("block_ip", "203.0.113.9", {"id": 1})["message"]
    connector.execute("isolate_host", "web-01", {"id": 1})

    token = alice.post("/api/platform/tokens", json={}).json()["token"]
    anon = TestClient(api.app)
    assert anon.get("/api/blocklist").status_code == 401
    feed = anon.get("/api/blocklist", headers={"Authorization": f"Bearer {token}"})
    assert feed.status_code == 200 and feed.text == "203.0.113.9\n"
    hosts = anon.get("/api/blocklist?kind=hosts", headers={"Authorization": f"Bearer {token}"})
    assert hosts.text == "web-01\n"

    entries = alice.get("/api/platform/blocklist").json()["entries"]
    assert {e["target"] for e in entries} == {"203.0.113.9", "web-01"}
    assert alice.delete(f"/api/platform/blocklist/{entries[0]['id']}").json() == {"removed": True}
    assert alice.delete("/api/platform/blocklist/999999").status_code == 404


def test_blocklist_is_per_account(app):
    a, b = signup(app, "alice"), signup(app, "bob")
    ids = {n: store.list_blocks.__globals__["db"].run("SELECT id FROM users WHERE username = ?", (n,), fetch="one")["id"] for n in ("alice", "bob")}
    respond.BuiltinConnector(ids["alice"]).execute("block_ip", "198.51.100.7", {"id": 1})
    assert a.get("/api/platform/blocklist").json()["entries"] != []
    assert b.get("/api/platform/blocklist").json()["entries"] == []


def test_dry_run_switch_and_webhook_take_priority(monkeypatch):
    assert respond.connector_from_env(environ={"CONTAINMENT_DRY_RUN": "1"}, account_id=1).name == "dry-run"
    hooked = respond.connector_from_env(environ={"RESPONSE_WEBHOOK_URL": "https://fw.example.com/hook"}, account_id=1)
    assert hooked.name == "webhook"


def test_slack_test_message(alice, monkeypatch):
    assert alice.post("/api/platform/alert/test").status_code == 409          # nothing saved yet
    sent = []
    monkeypatch.setattr(netguard, "post_json", lambda url, payload, headers=None, **kw: sent.append((url, payload)) or 200)
    monkeypatch.setattr(netguard, "check_webhook_url", lambda url: None)
    cfg = alice.get("/api/platform/config").json()
    cfg["alert_webhook"] = "https://hooks.slack.com/services/T000/B000/XXXX"
    assert alice.put("/api/platform/config", json=cfg).status_code == 200
    assert alice.post("/api/platform/alert/test").json()["sent"] is True
    assert sent and sent[0][0].startswith("https://hooks.slack.com/") and "Test alert" in sent[0][1]["text"]
    monkeypatch.setattr(netguard, "post_json", lambda *a, **k: 404)
    assert alice.post("/api/platform/alert/test").status_code == 502
