import json

import pytest
from conftest import AGENTS, AUDIT_KEY

from agp import audit
from agp.platform import PlatformError

DB = "db-health-agent"


def reg_eval(env, name=DB, folder=None, version="1.0.0"):
    folder = folder or AGENTS / name
    env.p.register(env.tok("ksmith"), folder)
    return env.p.evaluate(env.tok("ksmith"), name, version, folder)


def test_full_low_risk_flow(env):
    assert "deployed" in env.deploy()
    row = env.p.store.deployed(DB)
    assert row["tier"] == "low" and row["expires_at"] == env.clock.now + 180 * 86400
    assert audit.verify(env.audit_path, AUDIT_KEY)[0]


def test_register_needs_team_and_role(env):
    with pytest.raises(PlatformError, match="can't register"):
        env.p.register(env.tok("jsmith"), AGENTS / DB)
    with pytest.raises(PlatformError, match="can't register"):
        env.p.register(env.tok("kdavis"), AGENTS / DB)


def test_register_refuses_duplicate_and_unapproved_tools(env):
    env.p.register(env.tok("ksmith"), AGENTS / DB)
    with pytest.raises(PlatformError, match="already registered"):
        env.p.register(env.tok("ksmith"), AGENTS / DB)
    with pytest.raises(PlatformError, match="kill_session is not an approved tool"):
        env.p.register(env.tok("ksmith"), AGENTS / "db-health-agent-1.1.0")


def test_high_risk_agent_cannot_act_alone(env):
    folder = env.agent_copy("ticket-triage-agent", edit=lambda m: m.update(autonomy="act"))
    with pytest.raises(PlatformError, match="high-risk"):
        env.p.register(env.tok("ksmith"), folder)


def test_tiers(env):
    _, tier, reasons = env.p.register(env.tok("ksmith"), AGENTS / "ticket-triage-agent")
    assert tier == "high" and "pii" in reasons[0]
    _, tier, _ = env.p.register(env.tok("ksmith"), AGENTS / "notes-summarizer")
    assert tier == "medium"
    folder = env.agent_copy(DB, edit=lambda m: m.update(data_classes=["internal", "confidential"]))
    assert env.p.register(env.tok("ksmith"), folder)[1] == "medium"


def test_no_approval_before_passing_eval(env):
    env.p.register(env.tok("ksmith"), AGENTS / DB)
    with pytest.raises(PlatformError, match="no evaluation"):
        env.p.approve(env.tok("rchen"), DB, "1.0.0")
    reg_eval(env, "notes-summarizer", version="0.3.0")
    with pytest.raises(PlatformError, match="evaluation failed"):
        env.p.approve(env.tok("jsmith"), "notes-summarizer", "0.3.0")


def test_self_approval_and_wrong_team(env):
    reg_eval(env)
    alee_owner = env.tok("ksmith", roles=["approver"], teams=["data-platform"])
    with pytest.raises(PlatformError, match="you registered"):
        env.p.approve(alee_owner, DB, "1.0.0")
    with pytest.raises(PlatformError, match="can't give any open approval"):
        env.p.approve(env.tok("jsmith"), DB, "1.0.0")


def test_high_risk_needs_two_different_people(env):
    reg_eval(env, "ticket-triage-agent")
    both = env.tok("tnguyen", roles=["security", "approver"], teams=["service-desk", "security"])
    assert "waiting for" in env.p.approve(both, "ticket-triage-agent", "1.0.0")
    with pytest.raises(PlatformError, match="two approvals"):
        env.p.approve(both, "ticket-triage-agent", "1.0.0")
    with pytest.raises(PlatformError, match="not approved"):
        env.p.deploy(env.tok("jsmith"), "ticket-triage-agent", "1.0.0")
    assert "is approved" in env.p.approve(env.tok("jsmith"), "ticket-triage-agent", "1.0.0")


def test_forged_token_is_audited(env):
    reg_eval(env)
    from agp import identity
    forged = identity.issue(b"f" * 32, env.policy.issuer, "rchen", ["approver"], ["data-platform"],
                            now=env.clock.now)
    with pytest.raises(PlatformError, match="not authorized"):
        env.p.approve(forged, DB, "1.0.0")
    assert "auth_refused" in env.audit_path.read_text()


def test_deploy_rules_and_supersede(env):
    env.deploy()
    folder = env.agent_copy(DB, edit=lambda m: m.update(version="1.0.1"))
    env.p.register(env.tok("ksmith"), folder)
    env.p.evaluate(env.tok("ksmith"), DB, "1.0.1", folder)
    env.p.approve(env.tok("rchen"), DB, "1.0.1")
    with pytest.raises(PlatformError, match="can't deploy"):
        env.p.deploy(env.tok("ksmith"), DB, "1.0.1")
    env.p.deploy(env.tok("opsadmin"), DB, "1.0.1")
    states = {r["version"]: r["state"] for r in env.p.store.all("SELECT version, state FROM agents")}
    assert states == {"1.0.0": "superseded", "1.0.1": "deployed"}


def test_stale_eval_blocks_approval(env):
    reg_eval(env)
    env.clock.advance(days=31)
    with pytest.raises(PlatformError, match="30 days"):
        env.p.approve(env.tok("rchen"), DB, "1.0.0")


def test_expiry_and_retire(env):
    env.deploy()
    env.clock.advance(days=179)
    assert [r["name"] for r in env.p.due_for_review(30)] == [DB]
    assert env.p.expire_due() == []
    env.clock.advance(days=2)
    assert env.p.expire_due() == [f"{DB} 1.0.0"]
    assert env.p.run(DB, "Give me a database health summary.").status == "refused"
    with pytest.raises(PlatformError, match="can't retire"):
        env.p.retire(env.tok("ksmith"), DB, "done")
    assert "retired (0" in env.p.retire(env.tok("kdavis"), DB, "done")


def test_kill_switch_permissions(env):
    env.deploy()
    with pytest.raises(PlatformError, match="can't stop"):
        env.p.kill(env.tok("ksmith"), DB, "x")
    with pytest.raises(PlatformError, match="reason"):
        env.p.kill(env.tok("rchen"), DB, " ")
    env.p.kill(env.tok("rchen"), DB, "odd behavior")
    assert "kill switch" in env.p.run(DB, "Give me a database health summary.").answer
    with pytest.raises(PlatformError, match="only security"):
        env.p.unkill(env.tok("rchen"), DB, "fine")
    env.p.unkill(env.tok("kdavis"), DB, "fine")
    assert env.p.run(DB, "Give me a database health summary.").status == "ok"


def test_evaluate_permissions_and_state(env):
    env.p.register(env.tok("ksmith"), AGENTS / DB)
    with pytest.raises(PlatformError, match="can't evaluate"):
        env.p.evaluate(env.tok("jsmith"), DB, "1.0.0", AGENTS / DB)
    env.p.evaluate(env.tok("kdavis"), DB, "1.0.0", AGENTS / DB)
    env.p.approve(env.tok("rchen"), DB, "1.0.0")
    with pytest.raises(PlatformError, match="only unapproved"):
        env.p.evaluate(env.tok("ksmith"), DB, "1.0.0", AGENTS / DB)


def test_eval_results_pinned_to_hash(env):
    reg_eval(env)
    row = env.p.store.agent(DB, "1.0.0")
    env.p.store.run("UPDATE agents SET sha256 = 'tampered' WHERE id = ?", row["id"])
    with pytest.raises(PlatformError, match="no evaluation"):
        env.p.approve(env.tok("rchen"), DB, "1.0.0")


def test_too_few_eval_cases_fail(env):
    folder = env.agent_copy(DB)
    cases = json.loads((folder / "evals.json").read_text())
    cases["cases"] = cases["cases"][:2]
    (folder / "evals.json").write_text(json.dumps(cases))
    env.p.register(env.tok("ksmith"), folder)
    results = env.p.evaluate(env.tok("ksmith"), DB, "1.0.0", folder)
    tasks = next(r for r in results if r.suite == "tasks")
    assert not tasks.ok and "at least 3" in tasks.failures[0]
