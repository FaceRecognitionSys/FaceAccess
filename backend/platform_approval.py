"""Private isolated approval preflight. No database access or lifecycle writer."""
from dataclasses import dataclass
from uuid import UUID

import jwt


@dataclass(frozen=True)
class Change:
    organization: int
    action: str
    revision: str
    reason: str
    request_id: UUID

    def claims(self):
        if (type(self.organization) is not int or self.organization <= 0 or
                (self.action, self.reason) not in {("suspend", "security_hold"), ("reactivate", "hold_cleared"),
                                                   ("delete", "tenant_closed")} or not self.request_id.int or
                not self.revision):
            raise ValueError("Invalid platform request")
        return dict(organization=self.organization, action=self.action, revision=self.revision,
                    reason=self.reason, request_id=str(self.request_id))


def check_pair(change, operator, reviewer, *, operator_key, reviewer_key):
    """Keys supplied by the private host. Do not use as a single-use consumption receipt."""
    if operator_key.public_bytes_raw() == reviewer_key.public_bytes_raw():
        return False
    try:
        identities = []
        for purpose, token, key in (("operate", operator, operator_key), ("review", reviewer, reviewer_key)):
            claims = jwt.decode(token, key, algorithms=["EdDSA"], audience="platform-lifecycle",
                                issuer="isolated-platform", options={"strict_aud": True,
                                "require": ["iat", "exp", "sub", "mfa_at"]})
            expected = dict(change.claims(), purpose=purpose)
            if (any(claims.get(k) != v or type(claims[k]) is not type(v) for k, v in expected.items())
                    or any(type(claims[k]) is not int for k in ("iat", "exp", "mfa_at"))
                    or not 0 < claims["exp"] - claims["iat"] <= 60
                    or not claims["exp"] - 300 <= claims["mfa_at"] <= claims["iat"]
                    or not UUID(claims["sub"]).int):
                return False
            identities.append(UUID(claims["sub"]))
        return identities[0] != identities[1]
    except (ValueError, TypeError, AttributeError, jwt.PyJWTError):
        return False
