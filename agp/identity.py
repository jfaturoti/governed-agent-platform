"""Signed identity for approvals and administration.

Every decision (approve, deploy, retire, kill) needs a bearer token from the identity
provider, not a username typed on the command line. Tokens are compact JWTs:
header.payload.signature, base64url, HS256.

Checked on every use: the algorithm is exactly HS256 (so "none" and algorithm swaps are
refused), the signature matches in constant time, issuer and audience match, the token
is not expired or used before it is valid, and the subject is present. Roles and teams
come from the signed claims, so a caller can't promote themselves.

In production the IdP signs with its private key and the platform checks with the IdP's
public keys (RS256 or EdDSA from its JWKS), so the platform can't mint tokens itself.
Python's standard library has no RSA or Ed25519, so this lab uses a shared HMAC key held
outside the platform's database (AGP_IDP_KEY). docs/design.md covers that trade-off.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

AUDIENCE = "governed-agent-platform"
MAX_LIFETIME = 3600
SKEW = 60


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class Principal:
    sub: str
    roles: frozenset[str]
    teams: frozenset[str]
    jti: str


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue(key: bytes, issuer: str, sub: str, roles: list[str], teams: list[str],
          ttl: int = 900, now: float | None = None, jti: str | None = None) -> str:
    now = time.time() if now is None else now
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {"iss": issuer, "aud": AUDIENCE, "sub": sub, "roles": sorted(roles), "teams": sorted(teams),
              "iat": int(now), "nbf": int(now), "exp": int(now) + ttl,
              "jti": jti or hashlib.sha256(f"{sub}{now}".encode()).hexdigest()[:16]}
    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    sig = hmac.new(key, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64(sig)}"


def verify(token: str, key: bytes, issuer: str, now: float | None = None) -> Principal:
    now = time.time() if now is None else now
    try:
        h64, p64, s64 = token.split(".")
        header = json.loads(_unb64(h64))
        claims = json.loads(_unb64(p64))
        sig = _unb64(s64)
    except (ValueError, json.JSONDecodeError) as e:
        raise AuthError("token is malformed") from e
    if header.get("alg") != "HS256":
        raise AuthError(f"token algorithm {header.get('alg')!r} is not accepted")
    expected = hmac.new(key, f"{h64}.{p64}".encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected):
        raise AuthError("token signature does not match")
    if claims.get("iss") != issuer:
        raise AuthError("token issuer is not trusted")
    if claims.get("aud") != AUDIENCE:
        raise AuthError("token is for a different audience")
    exp, nbf, iat = claims.get("exp"), claims.get("nbf", claims.get("iat")), claims.get("iat")
    if not all(isinstance(v, int) for v in (exp, nbf, iat)):
        raise AuthError("token is missing its time claims")
    if now > exp + SKEW:
        raise AuthError("token has expired")
    if now < nbf - SKEW:
        raise AuthError("token is not valid yet")
    if exp - iat > MAX_LIFETIME:
        raise AuthError("token lifetime is longer than allowed")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        raise AuthError("token has no subject")
    return Principal(sub=sub, roles=frozenset(claims.get("roles") or []),
                     teams=frozenset(claims.get("teams") or []), jti=str(claims.get("jti", "")))
