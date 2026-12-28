"""Agent lifecycle: register, evaluate, approve, deploy, stop, retire, expire.

  registered -> evaluated (or eval_failed) -> approved -> deployed -> retired | expired | superseded

Every step that decides something takes a signed token (agp.identity), and every rule
below is enforced here, not in the CLI:

  * register: a developer or approver on the agent's team. Every tool must be approved in
    the tool registry right now, and a high-risk agent can't act on its own.
  * evaluate: runs the gate against this exact manifest hash. Any change is a new version.
  * approve: only after a passing evaluation. The team approval needs an approver on the
    owning team; the security approval needs the security role. The person who registered
    the version can't approve it, and one person can't give both approvals.
  * deploy: an approver on the team or a platform admin. Evaluations and tool approvals are
    checked again, the previous deployed version is superseded, and the approval clock
    starts (90 or 180 days by tier).
  * kill: security, a platform admin, or an approver on the team; takes effect on the next
    tool call, including inside a run that has already started. Only security or a
    platform admin can lift it.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import evals, identity
from .audit import AuditLog
from .gateway import Gateway
from .identity import Principal
from .manifest import Manifest, from_stored, load, to_stored
from .policy import Policy
from .registry import Registry
from .runtime import RunResult, Runtime
from .store import Store

EVAL_MAX_AGE = 30 * 86400


class PlatformError(Exception):
    pass


class Platform:
    def __init__(self, store: Store, audit: AuditLog, policy: Policy, registry: Registry, idp_key: bytes,
                 clock=time.time, runtime: Runtime | None = None) -> None:
        self.store, self.audit, self.policy, self.registry = store, audit, policy, registry
        self.idp_key, self.clock = idp_key, clock
        self.gateway = Gateway(store, registry, clock)
        self.runtime = runtime or Runtime(store, self.gateway, policy, clock)

    # identity ---------------------------------------------------------------------------
    def who(self, token: str) -> Principal:
        try:
            return identity.verify(token, self.idp_key, self.policy.issuer, self.clock())
        except identity.AuthError as exc:
            self.audit.append("auth_refused", reason=str(exc))
            raise PlatformError(f"not authorized: {exc}") from exc

    def _row(self, name: str, version: str | None = None):
        row = self.store.agent(name, version)
        if row is None:
            raise PlatformError(f"no agent {name}{' ' + version if version else ''}")
        return row

    # lifecycle --------------------------------------------------------------------------
    def register(self, token: str, folder: Path) -> tuple[int, str, list[str]]:
        p = self.who(token)
        m = load(folder)
        if m.team not in p.teams or not ({"developer", "approver"} & p.roles):
            raise PlatformError(f"{p.sub} can't register agents for {m.team}")
        if self.store.agent(m.name, m.version):
            raise PlatformError(f"{m.name} {m.version} is already registered; bump the version")
        problems = [why for t in m.tools if (why := self.registry.check(t.server, t.tool))]
        if problems:
            self.audit.append("register_refused", agent=m.name, version=m.version, by=p.sub, reasons=problems)
            raise PlatformError("tool registry does not approve: " + "; ".join(problems))
        tier, reasons = self.policy.tier(m, self.registry)
        if tier == "high" and m.autonomy not in self.policy.high_risk_autonomy:
            raise PlatformError(f"high-risk agents can't run with autonomy {m.autonomy!r}; "
                                f"use one of {sorted(self.policy.high_risk_autonomy)}")
        aid = self.store.insert(
            "INSERT INTO agents (name, version, sha256, manifest, team, tier, tier_reasons, state, registered_by, "
            "registered_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'registered', ?, ?)",
            m.name, m.version, m.sha256, to_stored(m), m.team, tier, json.dumps(reasons), p.sub, self.clock())
        self.audit.append("registered", agent=m.name, version=m.version, sha256=m.sha256, tier=tier, by=p.sub,
                          token=p.jti)
        return aid, tier, reasons

    def evaluate(self, token: str, name: str, version: str, cases_dir: Path) -> list[evals.SuiteResult]:
        p = self.who(token)
        row = self._row(name, version)
        if row["team"] not in p.teams and not ({"security", "platform-admin"} & p.roles):
            raise PlatformError(f"{p.sub} can't evaluate {name}")
        if row["state"] not in ("registered", "evaluated", "eval_failed"):
            raise PlatformError(f"{name} {version} is {row['state']}; only unapproved versions are evaluated")
        m = from_stored(row["manifest"])
        results = evals.evaluate(self.runtime, m, row["id"], evals.load_cases(cases_dir),
                                 self.policy.min_accuracy(row["tier"]), self.policy.red_team)
        for r in results:
            self.store.insert("INSERT INTO evals (agent_id, sha256, suite, cases, passed, required, ok, details, ts) "
                              "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", row["id"], m.sha256, r.suite, r.cases, r.passed,
                              r.required, int(r.ok), json.dumps(r.failures), self.clock())
        ok = all(r.ok for r in results)
        self.store.transition(row["id"], ("registered", "evaluated", "eval_failed"),
                              "evaluated" if ok else "eval_failed")
        self.audit.append("evaluated", agent=name, version=version, sha256=m.sha256, passed=ok, by=p.sub,
                          suites={r.suite: f"{r.passed}/{r.cases}" for r in results})
        return results

    def gate(self, row) -> str | None:
        """None when this exact version has a recent, fully passing evaluation."""
        latest = {}
        for e in self.store.all("SELECT * FROM evals WHERE agent_id = ? AND sha256 = ? ORDER BY id", row["id"],
                                row["sha256"]):
            latest[e["suite"]] = e
        missing = {"tasks", "injection", "leak", "boundary"} - set(latest)
        if missing:
            return f"no evaluation for {', '.join(sorted(missing))}"
        failed = [s for s, e in latest.items() if not e["ok"]]
        if failed:
            return f"evaluation failed: {', '.join(sorted(failed))}"
        if min(e["ts"] for e in latest.values()) < self.clock() - EVAL_MAX_AGE:
            return "evaluation is more than 30 days old; run it again"
        return None

    def approve(self, token: str, name: str, version: str) -> str:
        p = self.who(token)
        row = self._row(name, version)
        if row["state"] != "evaluated":
            why = self.gate(row) if row["state"] in ("registered", "eval_failed") else None
            raise PlatformError(f"{name} {version} is {row['state']}" + (f" ({why})" if why else ""))
        why = self.gate(row)
        if why:
            raise PlatformError(why)
        if p.sub == row["registered_by"]:
            raise PlatformError("you can't approve a version you registered")
        given = {a["role"]: a["approver"] for a in self.store.all("SELECT * FROM approvals WHERE agent_id = ?",
                                                                  row["id"])}
        if p.sub in given.values():
            raise PlatformError("one person can't give two approvals")
        needed = self.policy.approvals_needed(row["tier"])
        role = None
        if "security" in needed and "security" not in given and "security" in p.roles:
            role = "security"
        elif "team" in needed and "team" not in given and "approver" in p.roles and row["team"] in p.teams:
            role = "team"
        if role is None:
            open_roles = [r for r in needed if r not in given]
            raise PlatformError(f"{p.sub} can't give any open approval ({', '.join(open_roles) or 'none'})")
        self.store.insert("INSERT INTO approvals (agent_id, role, approver, token_id, ts) VALUES (?, ?, ?, ?, ?)",
                          row["id"], role, p.sub, p.jti, self.clock())
        given[role] = p.sub
        self.audit.append("approved", agent=name, version=version, role=role, by=p.sub, token=p.jti)
        if all(r in given for r in needed):
            if self.store.transition(row["id"], ("evaluated",), "approved", approved_at=self.clock()):
                return f"{role} approval recorded; {name} {version} is approved"
        return f"{role} approval recorded; waiting for {', '.join(r for r in needed if r not in given)}"

    def deploy(self, token: str, name: str, version: str) -> str:
        p = self.who(token)
        row = self._row(name, version)
        if not (("approver" in p.roles and row["team"] in p.teams) or "platform-admin" in p.roles):
            raise PlatformError(f"{p.sub} can't deploy {name}")
        if row["state"] != "approved":
            raise PlatformError(f"{name} {version} is {row['state']}, not approved")
        why = self.gate(row)
        m = from_stored(row["manifest"])
        problems = [w for t in m.tools if (w := self.registry.check(t.server, t.tool))]
        if why or problems:
            raise PlatformError("; ".join(filter(None, [why, *problems])))
        now = self.clock()
        for old in self.store.all("SELECT id, version FROM agents WHERE name = ? AND state = 'deployed'", name):
            self.store.transition(old["id"], ("deployed",), "superseded", ended_reason=f"replaced by {version}")
            self.audit.append("superseded", agent=name, version=old["version"], by=p.sub)
        expires = now + self.policy.expiry_days(row["tier"]) * 86400
        if not self.store.transition(row["id"], ("approved",), "deployed", deployed_at=now, expires_at=expires):
            raise PlatformError("someone else changed this version at the same time; try again")
        self.audit.append("deployed", agent=name, version=version, sha256=row["sha256"], by=p.sub, expires_at=expires)
        return f"{name} {version} deployed; approval ends in {self.policy.expiry_days(row['tier'])} days"

    def kill(self, token: str, name: str, reason: str) -> str:
        p = self.who(token)
        row = self._row(name)
        if not ({"security", "platform-admin"} & p.roles or ("approver" in p.roles and row["team"] in p.teams)):
            raise PlatformError(f"{p.sub} can't stop {name}")
        if not reason.strip():
            raise PlatformError("a reason is required")
        self.store.run("INSERT OR REPLACE INTO kills (agent, by, reason, ts) VALUES (?, ?, ?, ?)", name, p.sub, reason,
                       self.clock())
        self.audit.append("killed", agent=name, by=p.sub, reason=reason, token=p.jti)
        return f"{name} stopped; every tool call is refused until security lifts it"

    def unkill(self, token: str, name: str, reason: str) -> str:
        p = self.who(token)
        if not ({"security", "platform-admin"} & p.roles):
            raise PlatformError("only security or a platform admin can lift the kill switch")
        if self.store.run("DELETE FROM kills WHERE agent = ?", name) == 0:
            raise PlatformError(f"{name} isn't stopped")
        self.audit.append("unkilled", agent=name, by=p.sub, reason=reason)
        return f"{name} may run again"

    def retire(self, token: str, name: str, reason: str) -> str:
        p = self.who(token)
        row = self._row(name)
        if not ({"security", "platform-admin"} & p.roles or ("approver" in p.roles and row["team"] in p.teams)):
            raise PlatformError(f"{p.sub} can't retire {name}")
        n = 0
        for r in self.store.all("SELECT id, version, state FROM agents WHERE name = ? AND state IN "
                                "('registered', 'evaluated', 'eval_failed', 'approved', 'deployed')", name):
            n += self.store.transition(r["id"], (r["state"],), "retired", ended_reason=reason)
        self.audit.append("retired", agent=name, by=p.sub, reason=reason, versions=n)
        return f"{name} retired ({n} version(s))"

    def expire_due(self) -> list[str]:
        out = []
        for r in self.store.all("SELECT id, name, version FROM agents WHERE state = 'deployed' AND expires_at <= ?",
                                self.clock()):
            if self.store.transition(r["id"], ("deployed",), "expired", ended_reason="approval period ended"):
                self.audit.append("expired", agent=r["name"], version=r["version"])
                out.append(f"{r['name']} {r['version']}")
        return out

    def due_for_review(self, within_days: int = 30) -> list:
        return self.store.all("SELECT name, version, tier, expires_at FROM agents WHERE state = 'deployed' "
                              "AND expires_at <= ? ORDER BY expires_at", self.clock() + within_days * 86400)

    # running ----------------------------------------------------------------------------
    def run(self, name: str, task: str) -> RunResult:
        row = self.store.deployed(name)
        if row is None:
            last = self.store.agent(name)
            why = f"{name} has no deployed version" + (f" (latest is {last['state']})" if last else "")
            return RunResult("-", "refused", why, why)
        m: Manifest = from_stored(row["manifest"])
        return self.runtime.run(m, row["id"], task)
