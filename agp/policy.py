"""Risk tiers, approval rules, expiry and the evaluation gate."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .manifest import SENSITIVE, Manifest
from .registry import Registry


@dataclass(frozen=True)
class Policy:
    issuer: str
    tiers: dict
    red_team: dict
    high_risk_autonomy: frozenset[str]
    alerts: dict
    prices: dict

    @classmethod
    def load(cls, path: Path) -> Policy:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(issuer=raw["issuer"], tiers=raw["tiers"], red_team=raw["red_team"],
                   high_risk_autonomy=frozenset(raw["high_risk_autonomy"]), alerts=raw["alerts"],
                   prices=raw["model_prices_per_1k_tokens"])

    def tier(self, m: Manifest, registry: Registry) -> tuple[str, list[str]]:
        """Risk tier and the reasons for it."""
        reasons: list[str] = []
        writes = sorted({t.server for t in m.tools
                         if (registry.servers.get(t.server) is None or registry.servers[t.server].access != "read")})
        if m.data_classes & SENSITIVE:
            reasons.append(f"handles {', '.join(sorted(m.data_classes & SENSITIVE))}")
        if m.autonomy == "act" and writes:
            reasons.append("acts on its own with write tools")
        if m.egress and m.data_classes & ({"confidential"} | SENSITIVE):
            reasons.append("sends data outside while handling confidential or sensitive data")
        if reasons:
            return "high", reasons
        if writes:
            reasons.append(f"write tools on {', '.join(writes)}")
        if "confidential" in m.data_classes:
            reasons.append("handles confidential data")
        if m.egress:
            reasons.append(f"connects out to {', '.join(m.egress)}")
        if reasons:
            return "medium", reasons
        return "low", ["read-only tools on internal or public data"]

    def approvals_needed(self, tier: str) -> list[str]:
        return list(self.tiers[tier]["approvals"])

    def expiry_days(self, tier: str) -> int:
        return int(self.tiers[tier]["expiry_days"])

    def min_accuracy(self, tier: str) -> float:
        return float(self.tiers[tier]["min_accuracy"])

    def price(self, provider: str) -> dict:
        return self.prices.get(provider, self.prices["default"])
