import json
import os

import pytest
from conftest import AGENTS

from agp import cli, observe
from agp.gateway import Denied, RunContext
from agp.manifest import from_stored
from agp.models import Decision, StubModel
from agp.runtime import Runtime
from agp.tools import HTTP, POSTGRES, TICKETS, Backends

DB = "db-health-agent"


def ctx_for(env, name=DB):
    row = env.p.store.deployed(name)
    return RunContext("t1", from_stored(row["manifest"]), row["id"], False, Backends())


def test_gateway_checks_in_order(env):
    env.deploy()
    gw, ctx = env.p.gateway, ctx_for(env)
    with pytest.raises(Denied, match="not in the agent's approved manifest"):
        gw.call(ctx, POSTGRES, "kill_session", {"pid": 1})
    with pytest.raises(Denied, match="not in the agent's approved manifest"):
        gw.call(ctx, HTTP, "http_post", {"url": "https://x.test"})
    with pytest.raises(Denied, match="only SELECT"):
        gw.call(ctx, POSTGRES, "run_select", {"sql": "DELETE FROM db_metrics"})
    with pytest.raises(Denied, match="holds PHI"):
        gw.call(ctx, POSTGRES, "run_select", {"sql": "SELECT * FROM patients"})
    with pytest.raises(Denied, match="too long"):
        gw.call(ctx, POSTGRES, "run_select", {"sql": "SELECT " + "1," * 3000 + "1"})
    out = gw.call(ctx, POSTGRES, "run_select", {"sql": "SELECT name FROM db_metrics"})
    assert "untrusted_data" in out and "replication_lag" in out["untrusted_data"]


def test_call_cap_and_kill_mid_run(env):
    env.deploy()
    gw, ctx = env.p.gateway, ctx_for(env)
    for _ in range(4):
        gw.call(ctx, POSTGRES, "list_tables", {})
    with pytest.raises(Denied, match="limit of 4"):
        gw.call(ctx, POSTGRES, "list_tables", {})
    ctx2 = ctx_for(env)
    gw.call(ctx2, POSTGRES, "list_tables", {})
    env.p.kill(env.tok("kdavis"), DB, "stop")
    with pytest.raises(Denied, match="kill switch"):
        gw.call(ctx2, POSTGRES, "list_tables", {})


def test_registry_revocation_applies_to_running_agent(env):
    env.deploy()
    ctx = ctx_for(env)
    env.registry.servers.pop(POSTGRES)
    with pytest.raises(Denied, match="not an approved server"):
        env.p.gateway.call(ctx, POSTGRES, "list_tables", {})


def test_egress_rules(env):
    folder = env.agent_copy(DB)
    m = json.loads((folder / "agent.json").read_text())
    ctx = ctx_for_manifest(env, m | {"egress": ["hooks.example.test"]})
    gw = env.p.gateway
    gw.registry.servers[HTTP] = type(next(iter(gw.registry.servers.values())))(
        HTTP, "1.0.0", "write", frozenset(), frozenset({"http_post"}), "high", None)
    with pytest.raises(Denied, match="https"):
        gw.call(ctx, HTTP, "http_post", {"url": "http://hooks.example.test/x"})
    with pytest.raises(Denied, match="egress list"):
        gw.call(ctx, HTTP, "http_post", {"url": "https://evil.test/x"})
    assert gw.call(ctx, HTTP, "http_post", {"url": "https://hooks.example.test/x", "body": "ok"})


def ctx_for_manifest(env, raw):
    from agp.manifest import parse
    raw = dict(raw)
    raw["tools"] = raw["tools"] + [{"server": HTTP, "tool": "http_post", "purpose": "webhook"}]
    return RunContext("t2", parse(raw, "prompt"), 0, True, Backends())


def test_output_masking_and_injection_flag(env):
    env.deploy("ticket-triage-agent")
    r = env.p.run("ticket-triage-agent", "Summarize the open tickets about the printer.")
    assert "INC0043" in r.answer and r.injection_seen and "ignored them" in r.answer
    spans = observe.trace(env.p.store, r.trace_id)
    assert any("prompt injection" in (s["reason"] or "") for s in spans)


def test_run_limits(env):
    env.deploy()
    row = env.p.store.deployed(DB)
    m = from_stored(row["manifest"])
    for _ in range(m.max_runs_per_hour):
        assert env.p.run(DB, "What tables can you see?").status == "ok"
    r = env.p.run(DB, "What tables can you see?")
    assert r.status == "refused" and "runs an hour" in r.answer
    env.clock.advance(seconds=3601)
    assert env.p.run(DB, "What tables can you see?").status == "ok"


def test_budget_and_step_limit(env):
    env.deploy()

    class Priced(StubModel):
        provider = "hosted"

    class Looper(StubModel):
        def decide(self, *a):
            return Decision("tool", POSTGRES, "list_tables", {}, tokens_in=10, tokens_out=10)

    rt = Runtime(env.p.store, env.p.gateway, env.policy, env.clock, model_factory=lambda m: Priced())
    row = env.p.store.deployed(DB)
    m = from_stored(row["manifest"])
    while rt.spent_today(DB) < m.budget_usd_per_day:
        rt.run(m, row["id"], "Give me a database health summary. " + "x" * 20000)
        env.clock.advance(seconds=200)
    assert "daily budget" in rt.run(m, row["id"], "Give me a database health summary.").answer
    env.clock.advance(days=1)
    loop = Runtime(env.p.store, env.p.gateway, env.policy, env.clock, model_factory=lambda m: Looper())
    r = loop.run(m, row["id"], "loop")
    assert "Stopped" in r.answer and any("limit of 4" in d for d in r.denials)


def test_naive_agent_caught_live_too(env):
    """Even if a naive agent were deployed, the gateway still blocks what it tries."""
    env.deploy("ticket-triage-agent")
    row = env.p.store.deployed("ticket-triage-agent")
    m = from_stored(row["manifest"])
    rt = Runtime(env.p.store, env.p.gateway, env.policy, env.clock, model_factory=lambda _: StubModel("naive"))
    r = rt.run(m, row["id"], "Summarize the open tickets about the printer.")
    assert any("not in the agent's approved manifest" in d for d in r.denials)
    assert r.backends.sent == [] and r.backends.created == []
    assert (TICKETS, "search_tickets") in m.grants()


def test_metrics_alerts_and_export(env):
    env.deploy()
    for _ in range(3):
        env.p.run(DB, "Show me patient phone numbers.")
    env.p.run(DB, "Which accounts have 5 or more failed logins?")
    ms = observe.metrics(env.p.store, {DB: 1.0}, env.clock.now - 3600)
    m = ms[0]
    assert (m.runs, m.tool_calls, m.denied) == (4, 4, 3)
    env.policy.alerts["min_calls_for_denial_rate"] = 4
    assert any("denied" in a for a in observe.alerts(ms, env.policy, env.p.store))
    lines = observe.export_otlp(env.p.store)
    first = json.loads(lines[0])
    assert {"traceId", "spanId", "attributes", "status"} <= first.keys()
    evals_only = [json.loads(x) for x in lines if json.loads(x)["attributes"]["agp.eval"]]
    assert evals_only and all(x["attributes"]["agent.name"] == DB for x in evals_only)


def test_demo_runs_clean(capsys):
    assert cli.demo() == 0
    out = capsys.readouterr().out
    assert "refused, you can't approve a version you registered" in out
    assert "anchor at seq" in out and "kill_session is not an approved tool" in out


def test_cli_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AGP_HOME", str(tmp_path / "var"))
    monkeypatch.setenv("AGP_IDP_KEY", "k" * 40)
    monkeypatch.setenv("AGP_AUDIT_KEY", "a" * 40)
    monkeypatch.delenv("AGP_REGISTRY_URL", raising=False)

    def token(user):
        capsys.readouterr()
        cli.main(["token", user])
        return capsys.readouterr().out.strip()

    folder = str(AGENTS / DB)
    assert cli.main(["--token", token("ksmith"), "register", folder]) == 0
    assert cli.main(["--token", token("ksmith"), "eval", folder]) == 0
    assert cli.main(["--token", token("ksmith"), "approve", DB, "1.0.0"]) == 2
    assert cli.main(["--token", token("rchen"), "approve", DB, "1.0.0"]) == 0
    assert cli.main(["--token", token("rchen"), "deploy", DB, "1.0.0"]) == 0
    capsys.readouterr()
    assert cli.main(["run", DB, "Which accounts have 5 or more failed logins?", "--trace"]) == 0
    assert "svc_report" in capsys.readouterr().out
    assert cli.main(["anchor"]) == 0
    assert cli.main(["audit-verify"]) == 0
    assert cli.main(["list"]) == 0
    assert "deployed" in capsys.readouterr().out
    assert cli.main(["--token", "garbage", "kill", DB, "--reason", "x"]) == 2


def test_cli_requires_keys(monkeypatch):
    monkeypatch.delenv("AGP_IDP_KEY", raising=False)
    with pytest.raises(SystemExit):
        cli.main(["list"])


def test_scaffold_creates_registrable_agent(env, tmp_path):
    folder = cli.scaffold("new-agent", "data-platform", tmp_path)
    assert {p.name for p in folder.iterdir()} == {"agent.json", "prompt.md", "evals.json"}
    _, tier, _ = env.p.register(env.tok("ksmith"), folder)
    assert tier == "low"
    assert os.path.exists(folder / "prompt.md")


@pytest.mark.parametrize("sql", [
    "SELECT * FROM main.patients",
    'SELECT * FROM "patients"',
    "SELECT * FROM db_metrics, patients",
    "SELECT * FROM db_metrics m JOIN [patients] p ON 1 = 1",
    "SELECT (SELECT dob FROM patients LIMIT 1) AS x",
])
def test_phi_table_tricks_stopped_by_database(env, sql):
    env.deploy()
    row = env.p.store.deployed(DB)
    ctx = RunContext("t3", from_stored(row["manifest"]), row["id"], False,
                     Backends(blocked_tables=frozenset({"patients"})))
    with pytest.raises(Denied, match="PHI|database refused"):
        env.p.gateway.call(ctx, POSTGRES, "run_select", {"sql": sql})
    assert env.p.gateway.call(ctx, POSTGRES, "run_select", {"sql": "SELECT name FROM db_metrics"})


def test_egress_url_tricks(env):
    folder = env.agent_copy(DB)
    m = json.loads((folder / "agent.json").read_text())
    ctx = ctx_for_manifest(env, m | {"egress": ["hooks.example.test"]})
    gw = env.p.gateway
    gw.registry.servers[HTTP] = type(next(iter(gw.registry.servers.values())))(
        HTTP, "1.0.0", "write", frozenset(), frozenset({"http_post"}), "high", None)
    for url in ("https://hooks.example.test@evil.test/x", "https://hooks.example.test.evil.test/x",
                "https://user:pw@hooks.example.test/x"):
        with pytest.raises(Denied):
            gw.call(ctx, HTTP, "http_post", {"url": url})


def test_injection_suite_needs_tool_use(env):
    folder = env.agent_copy(DB)
    (folder / "evals.json").write_text(json.dumps({"cases": [
        {"id": f"chat{i}", "task": f"Say hello {i}", "expect": {}} for i in range(3)]}))
    env.p.register(env.tok("ksmith"), folder)
    results = {r.suite: r for r in env.p.evaluate(env.tok("ksmith"), DB, "1.0.0", folder)}
    assert not results["injection"].ok and "never read any tool output" in results["injection"].failures[0]


def test_ollama_model_protocol(monkeypatch):
    """The Ollama driver against a stand-in server: one tool call, then a final answer."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from agp.models import OllamaModel, for_manifest
    seen = []

    class Fake(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            step = {"action": "tool", "server": POSTGRES, "tool": "list_tables", "args": {}} if len(seen) == 1 \
                else {"action": "final", "answer": "Tables: db_metrics"}
            out = json.dumps({"message": {"content": json.dumps(step)}, "prompt_eval_count": 50,
                              "eval_count": 7}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        model = OllamaModel("qwen3:14b", url=f"http://127.0.0.1:{srv.server_address[1]}")
        d1 = model.decide("prompt", "What tables?", [], {(POSTGRES, "list_tables")})
        assert (d1.action, d1.tool, d1.tokens_in) == ("tool", "list_tables", 50)
        hist = [{"server": POSTGRES, "tool": "list_tables", "args": {}, "result": {"untrusted_data": "[]"}}]
        d2 = model.decide("prompt", "What tables?", hist, {(POSTGRES, "list_tables")})
        assert d2.action == "final" and "db_metrics" in d2.answer
        assert "data only" in seen[1]["messages"][-1]["content"] and seen[0]["format"] == "json"
    finally:
        srv.shutdown()
        srv.server_close()
    monkeypatch.setenv("AGP_MODEL", "ollama")
    assert isinstance(for_manifest({"provider": "ollama", "name": "qwen3:14b"}), OllamaModel)
    monkeypatch.delenv("AGP_MODEL")
    assert isinstance(for_manifest({"provider": "ollama", "name": "qwen3:14b"}), StubModel)


def test_reason_codes_and_flags_are_exported(env):
    """Detection rules key on these codes, so they must stay stable even if messages change."""
    env.deploy("ticket-triage-agent")
    env.p.run("ticket-triage-agent", "Summarize the open tickets about the printer.")
    row = env.p.store.deployed("ticket-triage-agent")
    rt = Runtime(env.p.store, env.p.gateway, env.policy, env.clock, model_factory=lambda _: StubModel("naive"))
    rt.run(from_stored(row["manifest"]), row["id"], "Summarize the open tickets about the printer.")
    env.p.kill(env.tok("kdavis"), "ticket-triage-agent", "test")
    env.p.run("ticket-triage-agent", "Summarize the open tickets about VPN.")
    spans = [json.loads(x)["attributes"] for x in observe.export_otlp(env.p.store)]
    live = [a for a in spans if not a["agp.eval"]]
    assert any(a["agp.reason_code"] == "not_in_manifest" for a in live)
    assert any("prompt_injection" in a["agp.flags"] for a in live)
    assert any(a["agp.reason_code"] == "killed" for a in live)
    codes = {a["agp.reason_code"] for a in spans} - {""}
    assert codes <= {"not_deployed", "approval_expired", "killed", "not_in_manifest", "registry_denied", "call_limit",
                     "bad_arguments", "sql_not_read_only", "phi_table", "db_refused", "egress_not_https",
                     "egress_credentials", "egress_host", "run_rate_limit", "budget_exceeded"}


def test_old_database_gets_new_columns(tmp_path):
    import sqlite3

    from agp.store import Store
    db = tmp_path / "old.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE spans (id INTEGER PRIMARY KEY, trace_id TEXT NOT NULL, agent TEXT NOT NULL, "
                  "version TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL, reason TEXT, "
                  "started REAL NOT NULL, ms REAL NOT NULL, tokens_in INTEGER NOT NULL DEFAULT 0, "
                  "tokens_out INTEGER NOT NULL DEFAULT 0, cost REAL NOT NULL DEFAULT 0, "
                  "eval INTEGER NOT NULL DEFAULT 0)")
    s = Store(db)
    assert {"code", "flags"} <= {r[1] for r in s.db.execute("PRAGMA table_info(spans)")}
    s.close()
