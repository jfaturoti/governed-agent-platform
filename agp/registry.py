"""Which MCP tools are approved, read from mcp-tool-registry.

Tool approvals live in a separate system on purpose: the team that approves an MCP server
is not the team that approves an agent. This module reads the registry's API
(GET /v0.1/servers, in the official MCP Registry shape) from AGP_REGISTRY_URL, or a saved
response (snapshots/registry-servers.json) when the registry isn't reachable.

Platform-side tools that don't come from an MCP server (agp.tools.BUILTIN) are never in
the registry, so they are never approved through it.
"""

from __future__ import annotations

import calendar
import json
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

META_KEY = "io.github.jfaturoti.mcp-tool-registry/governance"


@dataclass(frozen=True)
class ApprovedServer:
    name: str
    version: str
    access: str
    data_classes: frozenset[str]
    tools: frozenset[str]
    tier: str
    expires_at: float | None


def _parse_time(text: str | None) -> float | None:
    if not text:
        return None
    return float(calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ")))


def parse(body: dict) -> dict[str, ApprovedServer]:
    out: dict[str, ApprovedServer] = {}
    for item in body.get("servers", []):
        server, meta = item.get("server", {}), item.get("_meta", {}).get(META_KEY)
        if not meta or meta.get("status") != "approved":
            continue
        out[server["name"]] = ApprovedServer(
            name=server["name"], version=server["version"], access=meta.get("access", "write"),
            data_classes=frozenset(meta.get("dataClasses", [])), tools=frozenset(meta.get("allowedTools", [])),
            tier=meta.get("tier", "high"), expires_at=_parse_time(meta.get("expiresAt")))
    return out


class Registry:
    def __init__(self, servers: dict[str, ApprovedServer], source: str, clock=time.time) -> None:
        self.servers, self.source, self.clock = servers, source, clock

    @classmethod
    def from_file(cls, path: Path, clock=time.time) -> Registry:
        return cls(parse(json.loads(path.read_text(encoding="utf-8"))), f"file:{path.name}", clock)

    @classmethod
    def from_url(cls, base: str, clock=time.time, timeout: float = 10.0) -> Registry:
        if not base.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValueError("registry URL must be https (or localhost for testing)")
        servers: dict[str, ApprovedServer] = {}
        cursor = None
        for _ in range(100):
            query = {"limit": "100", **({"cursor": cursor} if cursor else {})}
            url = f"{base.rstrip('/')}/v0.1/servers?{urllib.parse.urlencode(query)}"
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                body = json.load(resp)
            servers.update(parse(body))
            cursor = body.get("metadata", {}).get("nextCursor")
            if not cursor:
                break
        return cls(servers, f"api:{base}", clock)

    def check(self, server: str, tool: str) -> str | None:
        """None when the tool is approved right now, otherwise the reason it isn't."""
        s = self.servers.get(server)
        if s is None:
            return f"{server} is not an approved server in the tool registry"
        if s.expires_at is not None and s.expires_at <= self.clock():
            return f"{server}'s registry approval has expired"
        if tool not in s.tools:
            return f"{tool} is not an approved tool on {server}"
        return None
