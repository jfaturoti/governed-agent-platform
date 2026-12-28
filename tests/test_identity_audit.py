import base64
import json

import pytest
from conftest import AUDIT_KEY, IDP_KEY, START

from agp import audit, identity
from agp.audit import AuditLog
from agp.identity import AuthError

ISS = "https://idp.example.test"


def tok(**kw):
    args = {"key": IDP_KEY, "issuer": ISS, "sub": "rchen", "roles": ["approver"], "teams": ["data-platform"],
            "now": START}
    args.update(kw)
    return identity.issue(**args)


def test_valid_token():
    p = identity.verify(tok(), IDP_KEY, ISS, START + 10)
    assert p.sub == "rchen" and "approver" in p.roles and "data-platform" in p.teams


@pytest.mark.parametrize("token, msg", [
    (lambda: tok(key=b"x" * 32), "signature"),
    (lambda: tok(issuer="https://evil.test"), "issuer"),
    (lambda: tok(ttl=7200), "lifetime"),
])
def test_bad_tokens(token, msg):
    with pytest.raises(AuthError, match=msg):
        identity.verify(token(), IDP_KEY, ISS, START + 10)


def test_expired_and_not_yet_valid():
    with pytest.raises(AuthError, match="expired"):
        identity.verify(tok(ttl=600), IDP_KEY, ISS, START + 600 + 61)
    with pytest.raises(AuthError, match="not valid yet"):
        identity.verify(tok(), IDP_KEY, ISS, START - 120)


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def test_alg_none_and_role_escalation_refused():
    h, p, s = tok().split(".")
    with pytest.raises(AuthError, match="algorithm"):
        identity.verify(f"{_b64({'alg': 'none'})}.{p}.", IDP_KEY, ISS, START)
    claims = json.loads(base64.urlsafe_b64decode(p + "=="))
    claims["roles"] = ["security", "platform-admin"]
    with pytest.raises(AuthError, match="signature"):
        identity.verify(f"{h}.{_b64(claims)}.{s}", IDP_KEY, ISS, START)


def test_wrong_audience_and_garbage():
    h, p, s = tok().split(".")
    claims = json.loads(base64.urlsafe_b64decode(p + "=="))
    claims["aud"] = "other"
    import hashlib
    import hmac
    sig = base64.urlsafe_b64encode(hmac.new(IDP_KEY, f"{h}.{_b64(claims)}".encode(), hashlib.sha256).digest())
    with pytest.raises(AuthError, match="audience"):
        identity.verify(f"{h}.{_b64(claims)}.{sig.rstrip(b'=').decode()}", IDP_KEY, ISS, START)
    with pytest.raises(AuthError, match="malformed"):
        identity.verify("not-a-token", IDP_KEY, ISS, START)


def make_log(tmp_path, n=5):
    log = AuditLog(tmp_path / "a.jsonl", AUDIT_KEY, clock=lambda: START)
    for i in range(n):
        log.append("event", i=i)
    return log


def test_audit_intact_and_anchor(tmp_path):
    log = make_log(tmp_path)
    ok, count, _ = audit.verify(log.path, AUDIT_KEY, [log.anchor()])
    assert ok and count == 5


def test_audit_edit_delete_and_wrong_key(tmp_path):
    log = make_log(tmp_path)
    lines = log.path.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["i"] = 99
    log.path.write_text("\n".join(lines[:2] + [json.dumps(rec)] + lines[3:]) + "\n")
    assert not audit.verify(log.path, AUDIT_KEY)[0]
    log.path.write_text("\n".join(lines[:2] + lines[3:]) + "\n")
    assert "chain broken" in audit.verify(log.path, AUDIT_KEY)[2]
    log.path.write_text("\n".join(lines) + "\n")
    assert "signature" in audit.verify(log.path, b"z" * 32)[2]


def test_insider_rebuild_caught_by_anchor(tmp_path):
    log = make_log(tmp_path)
    anchor = log.anchor()
    rebuilt = AuditLog(tmp_path / "b.jsonl", AUDIT_KEY, clock=lambda: START)
    for i in range(5):
        rebuilt.append("event", i=i if i != 3 else 42)
    ok, _, msg = audit.verify(rebuilt.path, AUDIT_KEY, [anchor])
    assert not ok and "rewritten" in msg


def test_short_audit_key_refused(tmp_path):
    with pytest.raises(ValueError):
        AuditLog(tmp_path / "x.jsonl", b"short")
