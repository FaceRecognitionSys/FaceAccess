"""Private, isolated handoff from the trusted recognition orchestrator."""

import json
from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest
from time import monotonic
from uuid import UUID

from psycopg_pool import ConnectionPool

from .activation_runtime import serve
from .head_turn import HEAD_TURN_POLICY
from .lifecycle_authority import revision
from .initial_admin_activation import ActivationDatabase


def authorization_binding(attempt):
    return sha256(json.dumps(attempt, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


class BiometricAuthorization:
    def __init__(self, database, *, simulated_commands=False):
        self._database = database
        self._routine = "authorize_facial_access_with_simulated_command" if simulated_commands else "authorize_facial_access"

    def __call__(self, operation, *, attempt, binding):
        if (operation != "authorize" or not compare_digest(authorization_binding(attempt), binding)
                or attempt["liveness"] != "CHALLENGE_PASSED" or attempt["policy"] != HEAD_TURN_POLICY):
            return None
        peer = attempt["peer"]
        if attempt.get("epoch") != revision(peer["organization"]):
            return None
        now = datetime.now(timezone.utc)
        cert_until = datetime.fromisoformat(peer["expires"])
        expires_at = datetime.fromisoformat(attempt["expires_at"])
        if not datetime.fromisoformat(peer["not_before"]) <= now < min(cert_until, expires_at):
            return None
        timeout = int((attempt["deadline"]-monotonic())*1000)
        if timeout <= 0:
            return None
        return self._database.call(
            self._routine, peer["organization"], peer["device"], bytes.fromhex(peer["fingerprint"]),
            cert_until, expires_at, UUID(attempt["id"]), attempt["point"], attempt["snapshot"], attempt["subject"],
            attempt["template"], attempt["revision"], attempt["consent"], statement_timeout_ms=timeout,
        )


def run_biometric_authorization(connection, db_options, *, simulated_commands=False):
    """Bind the write-only authority to the orchestrator's inherited channel."""
    with ConnectionPool(kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1, open=True,
                        check=ConnectionPool.check_connection) as pool:
        database = ActivationDatabase(pool.connection, "biometric_authorization", scalar=True)
        serve(connection, BiometricAuthorization(database, simulated_commands=simulated_commands),
              request_limit=2048, response_limit=256)
