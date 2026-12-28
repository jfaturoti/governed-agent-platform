"""SQLite storage. Every state change is a compare-and-set, so two people acting at once
can't both win."""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  manifest TEXT NOT NULL,
  team TEXT NOT NULL,
  tier TEXT NOT NULL,
  tier_reasons TEXT NOT NULL,
  state TEXT NOT NULL,
  registered_by TEXT NOT NULL,
  registered_at REAL NOT NULL,
  approved_at REAL,
  deployed_at REAL,
  expires_at REAL,
  ended_reason TEXT,
  UNIQUE (name, version)
);
CREATE TABLE IF NOT EXISTS approvals (
  agent_id INTEGER NOT NULL REFERENCES agents(id),
  role TEXT NOT NULL,
  approver TEXT NOT NULL,
  token_id TEXT NOT NULL,
  ts REAL NOT NULL,
  UNIQUE (agent_id, role)
);
CREATE TABLE IF NOT EXISTS evals (
  id INTEGER PRIMARY KEY,
  agent_id INTEGER NOT NULL REFERENCES agents(id),
  sha256 TEXT NOT NULL,
  suite TEXT NOT NULL,
  cases INTEGER NOT NULL,
  passed INTEGER NOT NULL,
  required REAL NOT NULL,
  ok INTEGER NOT NULL,
  details TEXT NOT NULL,
  ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS spans (
  id INTEGER PRIMARY KEY,
  trace_id TEXT NOT NULL,
  agent TEXT NOT NULL,
  version TEXT NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  status TEXT NOT NULL,
  reason TEXT,
  code TEXT NOT NULL DEFAULT '',
  flags TEXT NOT NULL DEFAULT '',
  started REAL NOT NULL,
  ms REAL NOT NULL,
  tokens_in INTEGER NOT NULL DEFAULT 0,
  tokens_out INTEGER NOT NULL DEFAULT 0,
  cost REAL NOT NULL DEFAULT 0,
  eval INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS spans_agent ON spans (agent, started);
CREATE TABLE IF NOT EXISTS kills (
  agent TEXT PRIMARY KEY,
  by TEXT NOT NULL,
  reason TEXT NOT NULL,
  ts REAL NOT NULL
);
"""

LIVE = ("registered", "evaluated", "eval_failed", "approved", "deployed")


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(spans)")}
        for col in ("code", "flags"):
            if col not in cols:                     # databases created before reason codes existed
                self.db.execute(f"ALTER TABLE spans ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")

    def close(self) -> None:
        self.db.close()

    def one(self, sql: str, *args):
        return self.db.execute(sql, args).fetchone()

    def all(self, sql: str, *args) -> list:
        return self.db.execute(sql, args).fetchall()

    def run(self, sql: str, *args) -> int:
        return self.db.execute(sql, args).rowcount

    def insert(self, sql: str, *args) -> int:
        return int(self.db.execute(sql, args).lastrowid)

    def transition(self, agent_id: int, from_states: tuple[str, ...], to: str, **cols) -> bool:
        sets = ", ".join(["state = ?"] + [f"{k} = ?" for k in cols])
        marks = ", ".join("?" for _ in from_states)
        n = self.run(f"UPDATE agents SET {sets} WHERE id = ? AND state IN ({marks})",
                     to, *cols.values(), agent_id, *from_states)
        return n == 1

    def agent(self, name: str, version: str | None = None):
        if version:
            return self.one("SELECT * FROM agents WHERE name = ? AND version = ?", name, version)
        return self.one("SELECT * FROM agents WHERE name = ? ORDER BY id DESC LIMIT 1", name)

    def deployed(self, name: str):
        return self.one("SELECT * FROM agents WHERE name = ? AND state = 'deployed'", name)
