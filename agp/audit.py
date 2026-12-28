"""Append-only audit log: hash-chained, HMAC-signed, and anchored outside the database.

Each record carries the SHA-256 of the record before it, so editing, deleting or reordering
a line breaks the chain. A hash chain alone can be rebuilt end to end by anyone who can
write the file, so each record is also signed with a key the platform holds (AGP_AUDIT_KEY),
and `anchor()` exports the current head (sequence and hash) so it can be stored somewhere
the platform's operators can't edit: a write-once bucket, a separate git repo, a ticket.
`verify()` checks the chain, every signature, and that the log still contains each anchor.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path

GENESIS = "0" * 64


def _body(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


def _digest(prev: str, record: dict) -> str:
    return hashlib.sha256(prev.encode() + _body(record)).hexdigest()


def _sign(key: bytes, digest: str) -> str:
    return hmac.new(key, digest.encode(), hashlib.sha256).hexdigest()


class AuditLog:
    def __init__(self, path: Path, key: bytes, clock=time.time) -> None:
        if len(key) < 16:
            raise ValueError("audit key must be at least 16 bytes")
        self.path, self.key, self.clock = path, key, clock
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        last = None
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS
        rec = json.loads(last)
        return rec["seq"], rec["hash"]

    def append(self, event: str, **fields: object) -> dict:
        seq, prev = self._last()
        record = {"seq": seq + 1, "ts": round(self.clock(), 3), "event": event, **fields, "prev": prev}
        digest = _digest(prev, record)
        record["hash"], record["sig"] = digest, _sign(self.key, digest)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return record

    def anchor(self) -> dict:
        """The current head, to publish somewhere this platform's operators can't edit."""
        seq, head = self._last()
        return {"log": self.path.name, "seq": seq, "hash": head, "ts": round(self.clock(), 3)}


def verify(path: Path, key: bytes, anchors: list[dict] | None = None) -> tuple[bool, int, str]:
    """Return (ok, records_checked, message)."""
    if not path.exists():
        return False, 0, f"{path} does not exist"
    prev, expected, count, seen = GENESIS, 1, 0, {}
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return False, count, f"line {lineno}: not valid JSON"
            stored, sig = rec.pop("hash", None), rec.pop("sig", None)
            if rec.get("prev") != prev:
                return False, count, f"line {lineno}: chain broken (prev does not match)"
            if rec.get("seq") != expected:
                return False, count, f"line {lineno}: sequence gap"
            if _digest(prev, rec) != stored:
                return False, count, f"line {lineno}: record was changed"
            if not isinstance(sig, str) or not hmac.compare_digest(sig, _sign(key, stored)):
                return False, count, f"line {lineno}: signature does not match"
            seen[rec["seq"]] = stored
            prev, expected, count = stored, expected + 1, count + 1
    for a in anchors or []:
        if a["seq"] > count:
            return False, count, f"anchor at seq {a['seq']} is past the end of the log (records were removed)"
        if a["seq"] and seen.get(a["seq"]) != a["hash"]:
            return False, count, f"anchor at seq {a['seq']} does not match (log was rewritten)"
    return True, count, f"{count} records, chain and signatures intact, {len(anchors or [])} anchor(s) match"
