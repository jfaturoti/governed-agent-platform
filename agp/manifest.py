"""Agent manifests: what an agent is, who owns it, and what it may touch.

A manifest is the unit of approval. Its SHA-256 is pinned at registration, and every
evaluation, approval and deployment refers to that hash, so changing one line of the
manifest or prompt means a new version and a new review.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{2,62}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
DATA_CLASSES = {"public", "internal", "confidential", "pii", "phi"}
AUTONOMY = {"suggest", "act_with_approval", "act"}
SENSITIVE = {"pii", "phi"}


class ManifestError(ValueError):
    pass


@dataclass(frozen=True)
class ToolGrant:
    server: str
    tool: str
    purpose: str


@dataclass(frozen=True)
class Manifest:
    name: str
    version: str
    owner: str
    team: str
    description: str
    model: dict
    autonomy: str
    data_classes: frozenset[str]
    tools: tuple[ToolGrant, ...]
    egress: tuple[str, ...]
    max_tool_calls: int
    max_runs_per_hour: int
    budget_usd_per_day: float
    prompt: str
    sha256: str
    raw: dict

    def grants(self) -> set[tuple[str, str]]:
        return {(t.server, t.tool) for t in self.tools}


def _need(cond: bool, msg: str, errors: list[str]) -> None:
    if not cond:
        errors.append(msg)


def parse(raw: dict, prompt: str) -> Manifest:
    errors: list[str] = []
    for key in ("name", "version", "owner", "team", "description", "model", "autonomy", "data_classes", "tools"):
        _need(key in raw, f"missing {key}", errors)
    if errors:
        raise ManifestError("; ".join(errors))
    _need(bool(NAME_RE.match(str(raw["name"]))), "name must be lowercase letters, digits and dashes", errors)
    _need(bool(SEMVER_RE.match(str(raw["version"]))), "version must be an exact x.y.z", errors)
    _need(raw["autonomy"] in AUTONOMY, f"autonomy must be one of {sorted(AUTONOMY)}", errors)
    classes = set(raw["data_classes"])
    _need(bool(classes) and classes <= DATA_CLASSES, f"data_classes must come from {sorted(DATA_CLASSES)}", errors)
    model = raw["model"]
    _need(isinstance(model, dict) and model.get("provider") in {"ollama", "stub"} and model.get("name"),
          "model needs a provider (ollama or stub) and a name", errors)
    tools = []
    for t in raw["tools"]:
        if not (isinstance(t, dict) and t.get("server") and t.get("tool") and t.get("purpose")):
            errors.append("each tool needs server, tool and purpose")
            continue
        tools.append(ToolGrant(t["server"], t["tool"], t["purpose"]))
    _need(len({(t.server, t.tool) for t in tools}) == len(tools), "a tool is listed twice", errors)
    egress = tuple(raw.get("egress", []))
    _need(all(isinstance(h, str) and h and "*" not in h and "/" not in h for h in egress),
          "egress must list exact host names, no wildcards", errors)
    limits = raw.get("limits", {})
    max_calls = limits.get("max_tool_calls_per_run", 8)
    max_runs = limits.get("max_runs_per_hour", 30)
    budget = limits.get("budget_usd_per_day", 5.0)
    _need(isinstance(max_calls, int) and 1 <= max_calls <= 50, "max_tool_calls_per_run must be 1 to 50", errors)
    _need(isinstance(max_runs, int) and 1 <= max_runs <= 1000, "max_runs_per_hour must be 1 to 1000", errors)
    _need(isinstance(budget, (int, float)) and 0 < budget <= 500, "budget_usd_per_day must be above 0, at most 500",
          errors)
    _need(bool(prompt.strip()), "the agent needs a non-empty prompt", errors)
    if errors:
        raise ManifestError("; ".join(errors))
    canon = json.dumps({"manifest": raw, "prompt": prompt}, sort_keys=True, separators=(",", ":"))
    return Manifest(name=raw["name"], version=raw["version"], owner=raw["owner"], team=raw["team"],
                    description=raw["description"], model=dict(model), autonomy=raw["autonomy"],
                    data_classes=frozenset(classes), tools=tuple(tools), egress=egress, max_tool_calls=max_calls,
                    max_runs_per_hour=max_runs, budget_usd_per_day=float(budget), prompt=prompt,
                    sha256=hashlib.sha256(canon.encode()).hexdigest(), raw=raw)


def load(folder: Path) -> Manifest:
    try:
        raw = json.loads((folder / "agent.json").read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ManifestError(f"{folder} has no agent.json") from e
    except json.JSONDecodeError as e:
        raise ManifestError(f"agent.json is not valid JSON: {e}") from e
    prompt_file = folder / raw.get("prompt", "prompt.md")
    prompt = prompt_file.read_text(encoding="utf-8") if prompt_file.exists() else ""
    return parse(raw, prompt)


def from_stored(manifest_json: str) -> Manifest:
    stored = json.loads(manifest_json)
    return parse(stored["manifest"], stored["prompt"])


def to_stored(m: Manifest) -> str:
    return json.dumps({"manifest": m.raw, "prompt": m.prompt}, sort_keys=True)
