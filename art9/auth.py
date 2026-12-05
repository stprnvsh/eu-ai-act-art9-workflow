"""Verifying the bearer token from the organisation's identity provider.

The token proves who is calling and for which organisation: issuer, audience, expiry and
signature are checked, and only the expected asymmetric algorithms are accepted, so a
token signed with "none" or with the public key as an HMAC secret fails. The role is not
taken from the token: it comes from the organisation's membership (service.who), which an
admin changes, so a role change or a departure applies on the next request rather than
when the token expires.
"""

from dataclasses import dataclass, field

import jwt


class Unauthenticated(Exception):
    """No token, or one that does not verify. The API answers 401."""


@dataclass(frozen=True)
class TokenConfig:
    issuer: str
    audience: str
    keys: dict = field(default_factory=dict)  # key id -> public key, from the provider's JWKS
    algorithms: tuple[str, ...] = ("ES256", "RS256")
    tenant_claim: str = "org_id"
    leeway_seconds: int = 30
    max_lifetime_seconds: int = 3600  # refuse long-lived tokens: a departed person's token must die soon

    @classmethod
    def from_jwks(cls, issuer: str, audience: str, jwks: dict, **kw) -> "TokenConfig":
        keys = {k["kid"]: jwt.PyJWK(k).key for k in jwks["keys"]}
        return cls(issuer, audience, keys, **kw)


def verify(token: str, cfg: TokenConfig | None) -> tuple[str, str]:
    """Return (tenant, subject) from a token that verifies, or raise Unauthenticated."""
    if cfg is None or not cfg.keys:
        raise Unauthenticated("no identity provider configured")
    try:
        header = jwt.get_unverified_header(token)
        key = cfg.keys.get(header.get("kid"))
        if key is None:
            raise Unauthenticated("token signed with an unknown key")
        claims = jwt.decode(
            token, key, algorithms=list(cfg.algorithms), audience=cfg.audience, issuer=cfg.issuer,
            leeway=cfg.leeway_seconds, options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError as e:
        raise Unauthenticated(f"token does not verify: {type(e).__name__}") from e
    if claims["exp"] - claims["iat"] > cfg.max_lifetime_seconds:
        raise Unauthenticated("token lifetime is longer than allowed")
    tenant, subject = claims.get(cfg.tenant_claim), claims.get("sub")
    if not isinstance(tenant, str) or not tenant or not isinstance(subject, str) or not subject:
        raise Unauthenticated("token names no organisation or subject")
    return tenant, subject
