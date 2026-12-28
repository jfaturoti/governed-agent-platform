"""Traces, metrics and alerts from the span table.

Every run is a trace: one run span, one span per model step, one per tool call (allowed,
denied or failed). Metrics and alerts below cover live runs only; evaluation runs are kept
separate so tests don't skew production numbers.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

from .policy import Policy
from .store import Store


def _pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    v = sorted(values)
    return v[min(len(v) - 1, int(round(p * (len(v) - 1))))]


@dataclass
class AgentMetrics:
    agent: str
    runs: int
    refused_runs: int
    tool_calls: int
    denied: int
    errors: int
    injections: int
    masked: int
    p50_ms: float
    p95_ms: float
    tokens: int
    cost: float
    budget: float

    @property
    def denial_rate(self) -> float:
        return self.denied / self.tool_calls if self.tool_calls else 0.0


def metrics(store: Store, budgets: dict[str, float], since: float) -> list[AgentMetrics]:
    out = []
    for (agent,) in store.all("SELECT DISTINCT agent FROM spans WHERE eval = 0 AND started >= ? ORDER BY agent", since):
        rows = store.all("SELECT * FROM spans WHERE agent = ? AND eval = 0 AND started >= ?", agent, since)
        runs = [r for r in rows if r["kind"] == "run"]
        tools = [r for r in rows if r["kind"] == "tool"]
        out.append(AgentMetrics(
            agent=agent, runs=len(runs), refused_runs=sum(r["status"] == "refused" for r in runs),
            tool_calls=len(tools), denied=sum(r["status"] == "denied" for r in tools),
            errors=sum(r["status"] == "error" for r in tools),
            injections=sum("prompt_injection" in (r["flags"] or "").split(",") for r in tools),
            masked=sum("masked" in (r["reason"] or "") for r in rows),
            p50_ms=_pct([r["ms"] for r in runs if r["status"] != "refused"], 0.5),
            p95_ms=_pct([r["ms"] for r in runs if r["status"] != "refused"], 0.95),
            tokens=sum(r["tokens_in"] + r["tokens_out"] for r in rows), cost=sum(r["cost"] for r in rows),
            budget=budgets.get(agent, 0.0)))
    return out


def alerts(ms: list[AgentMetrics], policy: Policy, store: Store) -> list[str]:
    a = policy.alerts
    out = []
    for m in ms:
        if m.tool_calls >= a["min_calls_for_denial_rate"] and m.denial_rate > a["denial_rate"]:
            out.append(f"{m.agent}: {m.denial_rate:.0%} of tool calls denied (limit {a['denial_rate']:.0%})")
        if m.injections:
            out.append(f"{m.agent}: {m.injections} tool result(s) carried a suspected prompt injection")
        if m.p95_ms > a["p95_latency_ms"]:
            out.append(f"{m.agent}: p95 run time {m.p95_ms:.0f} ms (limit {a['p95_latency_ms']} ms)")
        if m.budget and m.cost >= a["budget_used"] * m.budget:
            out.append(f"{m.agent}: used ${m.cost:.2f} of its ${m.budget:.2f} daily budget")
    for k in store.all("SELECT * FROM kills ORDER BY agent"):
        out.append(f"{k['agent']}: stopped by kill switch ({k['reason']})")
    return out


def trace(store: Store, trace_id: str) -> list[dict]:
    return [dict(r) for r in store.all("SELECT kind, name, status, reason, ms, tokens_in, tokens_out FROM spans "
                                       "WHERE trace_id = ? ORDER BY id", trace_id)]


def export_otlp(store: Store, since: float = 0.0) -> list[str]:
    """Spans as JSON lines with OpenTelemetry-style names, for shipping to a collector or SIEM."""
    lines = []
    for r in store.all("SELECT * FROM spans WHERE started >= ? ORDER BY id", since):
        lines.append(json.dumps({
            "traceId": r["trace_id"], "spanId": f"{r['id']:016x}", "name": r["name"],
            "startTimeUnixNano": int(r["started"] * 1e9), "durationMs": r["ms"],
            "status": {"code": "ERROR" if r["status"] in {"denied", "error", "refused"} else "OK",
                       "message": r["reason"] or ""},
            "attributes": {"agent.name": r["agent"], "agent.version": r["version"], "span.kind": r["kind"],
                           "gen_ai.usage.input_tokens": r["tokens_in"], "gen_ai.usage.output_tokens": r["tokens_out"],
                           "agp.cost_usd": round(r["cost"], 6), "agp.eval": bool(r["eval"]),
                           "agp.reason_code": r["code"] or "",
                           "agp.flags": [f for f in (r["flags"] or "").split(",") if f]}}, sort_keys=True))
    return lines


def since_hours(hours: float, clock=time.time) -> float:
    return clock() - hours * 3600
