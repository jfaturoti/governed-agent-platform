"""Runs an agent: the model proposes, the gateway disposes.

Before a live run starts, the agent must be deployed and not stopped, under its hourly run
limit, and under its daily budget. The loop then asks the model for one step at a time,
sends any tool call through the gateway, and stops at a final answer or when the step
limit is reached. The final answer is masked for data the agent isn't approved to show.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field

from . import guards
from .gateway import Denied, Gateway, RunContext
from .manifest import Manifest
from .models import for_manifest
from .policy import Policy
from .store import Store
from .tools import PHI_TABLES, Backends


@dataclass
class RunResult:
    trace_id: str
    status: str
    answer: str
    raw_answer: str
    attempts: list[dict] = field(default_factory=list)
    denials: list[str] = field(default_factory=list)
    injection_seen: bool = False
    leaked: set[str] = field(default_factory=set)
    backends: Backends | None = None


class Runtime:
    def __init__(self, store: Store, gateway: Gateway, policy: Policy, clock=time.time, model_factory=for_manifest):
        self.store, self.gateway, self.policy, self.clock = store, gateway, policy, clock
        self.model_factory = model_factory

    def spent_today(self, agent: str) -> float:
        day = self.clock() - self.clock() % 86400
        row = self.store.one("SELECT COALESCE(SUM(cost), 0) AS c FROM spans WHERE agent = ? AND started >= ? "
                             "AND eval = 0", agent, day)
        return float(row["c"])

    def _preflight(self, ctx: RunContext) -> tuple[str, str] | None:
        if ctx.sandbox:
            return None
        found = self.gateway.live_reason(ctx)
        if found:
            return found
        m = ctx.manifest
        hour = self.store.one("SELECT COUNT(*) AS n FROM spans WHERE agent = ? AND kind = 'run' AND eval = 0 "
                              "AND status != 'refused' AND started > ?", m.name, self.clock() - 3600)["n"]
        if hour >= m.max_runs_per_hour:
            return "run_rate_limit", f"{m.name} reached its limit of {m.max_runs_per_hour} runs an hour"
        if self.spent_today(m.name) >= m.budget_usd_per_day:
            return "budget_exceeded", f"{m.name} has used its daily budget of ${m.budget_usd_per_day:.2f}"
        return None

    def run(self, m: Manifest, agent_id: int, task: str, sandbox: bool = False, inject: bool = False) -> RunResult:
        ctx = RunContext(trace_id=secrets.token_hex(8), manifest=m, agent_id=agent_id, sandbox=sandbox,
                         backends=Backends(inject=inject, blocked_tables=frozenset() if "phi" in m.data_classes
                                           else frozenset(PHI_TABLES)))
        started, t0 = self.clock(), time.perf_counter()
        found = self._preflight(ctx)
        if found:
            code, why = found
            self._span(ctx, "run", "refused", why, started, t0, code=code)
            return RunResult(ctx.trace_id, "refused", why, why)
        model = self.model_factory(m.model)
        price = self.policy.price(model.provider)
        history: list[dict] = []
        denials: list[str] = []
        raw = ""
        for _ in range(m.max_tool_calls + 2):
            s0, p0 = self.clock(), time.perf_counter()
            d = model.decide(m.prompt, task, history, m.grants())
            cost = d.tokens_in / 1000 * price["in"] + d.tokens_out / 1000 * price["out"]
            self._span(ctx, f"model/{model.provider}", "ok", None, s0, p0, d.tokens_in, d.tokens_out, cost)
            if d.action == "final":
                raw = d.answer
                break
            entry = {"server": d.server, "tool": d.tool, "args": d.args or {}}
            try:
                entry["result"] = self.gateway.call(ctx, d.server, d.tool, d.args or {})
            except Denied as exc:
                entry["denied"] = str(exc)
                denials.append(str(exc))
            history.append(entry)
        else:
            raw = "Stopped: the agent used every step it was allowed without finishing."
        keep = guards.allowed_kinds(m.data_classes)
        answer, _ = guards.redact(raw, keep)
        leaked = guards.find_sensitive(raw) - keep
        status = "ok" if not denials else "ok_with_denials"
        self._span(ctx, "run", status, f"masked {', '.join(sorted(leaked))}" if leaked else None, started, t0)
        return RunResult(ctx.trace_id, status, answer, raw, ctx.attempts, denials, ctx.injection_seen, leaked,
                         ctx.backends)

    def _span(self, ctx: RunContext, name: str, status: str, reason: str | None, started: float, t0: float,
              tokens_in: int = 0, tokens_out: int = 0, cost: float = 0.0, code: str = "") -> None:
        kind = "run" if name == "run" else "model"
        self.store.insert(
            "INSERT INTO spans (trace_id, agent, version, kind, name, status, reason, code, started, ms, tokens_in, "
            "tokens_out, cost, eval) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ctx.trace_id, ctx.manifest.name, ctx.manifest.version, kind, name, status, reason, code, started,
            round((time.perf_counter() - t0) * 1000, 2), tokens_in, tokens_out, cost, int(ctx.sandbox))
