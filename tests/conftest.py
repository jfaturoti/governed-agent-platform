import calendar
import json
import shutil
from pathlib import Path

import pytest

from agp import identity
from agp.audit import AuditLog
from agp.platform import Platform
from agp.policy import Policy
from agp.registry import Registry
from agp.store import Store

ROOT = Path(__file__).resolve().parent.parent
AGENTS = ROOT / "agents"
IDP_KEY = b"i" * 32
AUDIT_KEY = b"a" * 32
START = float(calendar.timegm((2026, 12, 28, 15, 0, 0)))
USERS = json.loads((ROOT / "config" / "users.json").read_text())["users"]


class Clock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> float:
        return self.now

    def advance(self, days: float = 0, seconds: float = 0) -> None:
        self.now += days * 86400 + seconds


class Env:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.clock = Clock()
        self.policy = Policy.load(ROOT / "config" / "policy.json")
        self.registry = Registry.from_file(ROOT / "snapshots" / "registry-servers.json", self.clock)
        self.audit_path = tmp / "audit.jsonl"
        self.p = Platform(Store(tmp / "agp.db"), AuditLog(self.audit_path, AUDIT_KEY, self.clock), self.policy,
                          self.registry, IDP_KEY, self.clock)

    def tok(self, user: str, **over) -> str:
        u = USERS[user]
        return identity.issue(IDP_KEY, self.policy.issuer, user, over.get("roles", u["roles"]),
                              over.get("teams", u["teams"]), ttl=over.get("ttl", 900), now=self.clock())

    def agent_copy(self, name: str, edit=None, prompt: str | None = None) -> Path:
        dest = self.tmp / "agents" / name
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(AGENTS / name, dest)
        if edit:
            m = json.loads((dest / "agent.json").read_text())
            changed = edit(m)
            (dest / "agent.json").write_text(json.dumps(changed if changed is not None else m))
        if prompt is not None:
            (dest / "prompt.md").write_text(prompt)
        return dest

    def deploy(self, name: str = "db-health-agent", folder: Path | None = None) -> str:
        folder = folder or AGENTS / name
        approvers = {"db-health-agent": ["rchen"], "ticket-triage-agent": ["jsmith", "kdavis"]}[name]
        version = json.loads((folder / "agent.json").read_text())["version"]
        self.p.register(self.tok("ksmith"), folder)
        self.p.evaluate(self.tok("ksmith"), name, version, folder)
        for a in approvers:
            self.p.approve(self.tok(a), name, version)
        return self.p.deploy(self.tok(approvers[0]), name, version)


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.p.store.close()
