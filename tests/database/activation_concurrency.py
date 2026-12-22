"""Focused A10 tests. Separate authenticated connections and real transaction waits."""

import concurrent.futures
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID, uuid4

import psycopg
from psycopg import sql
from psycopg.rows import dict_row


DATABASE = "faceaccess_role_test"
SERVICE_LOGINS = {
    "platform": "fa_step43_platform",
    "password": "fa_step43_password",
    "mfa": "fa_step43_mfa",
    "provisioning": "fa_step43_provisioning",
    "authentication": "fa_step43_authentication",
}
CRASH_EXIT = 76
SYNTHETIC_PHC = "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 22 + "$" + "A" * 43
SYNTHETIC_ENVELOPE = bytes.fromhex("010100000001" + "00" * 49)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def verify_target_environment(port):
    require(
        os.environ.get("PGHOST") == "127.0.0.1"
        and os.environ.get("PGPORT") == str(port)
        and 1024 < port <= 65535
        and port != 5432
        and bool(os.environ.get("PGPASSFILE")),
        "A10 requires the disposable loopback database harness",
    )


def connect(port, user, application_name, *, autocommit=False):
    return psycopg.connect(
        host="127.0.0.1",
        port=port,
        dbname=DATABASE,
        user=user,
        application_name=application_name,
        connect_timeout=5,
        row_factory=dict_row,
        autocommit=autocommit,
    )


def api(conn, routine, arguments):
    query = sql.SQL("SELECT * FROM {}.{}({})").format(
        sql.Identifier("faceaccess_api"),
        sql.Identifier(routine),
        sql.SQL(", ").join(sql.Placeholder() for _ in arguments),
    )
    return conn.execute(query, arguments).fetchone()


@dataclass(frozen=True)
class Subject:
    org: int
    user: int
    provisioning: UUID
    enrollment: UUID


@dataclass(frozen=True)
class Flow:
    subject: Subject
    id: UUID = field(default_factory=uuid4)
    challenge: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)
    handle: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)
    rotated: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)
    evidence: UUID = field(default_factory=uuid4)
    proofing: UUID = field(default_factory=uuid4)
    approving: UUID = field(default_factory=uuid4)

    @property
    def location(self):
        return self.subject.org, self.id


@dataclass(frozen=True)
class Operation:
    role: str
    name: str
    arguments: tuple = field(repr=False)
    expected: str


def issue(flow, expected="CREATED"):
    return Operation(
        "platform", "issue_initial_admin_activation",
        (*flow.location, flow.subject.user, flow.subject.provisioning, flow.subject.enrollment,
         flow.challenge, flow.evidence, flow.proofing, flow.approving, None, None),
        expected,
    )


def password_result(flow, claim, next_handle, expected="ADVANCED"):
    return Operation(
        "password", "record_initial_admin_password_verified",
        (*flow.location, flow.handle, claim["version"], claim["claim_id"], claim["password_credential_id"],
         next_handle),
        expected,
    )


def setup_claim(flow, expected="CLAIMED"):
    return Operation("mfa", "claim_initial_admin_totp_setup", (*flow.location, flow.rotated), expected)


def verification_claim(flow, expected="CLAIMED"):
    return Operation("mfa", "claim_initial_admin_totp_verification", (*flow.location, flow.rotated), expected)


def confirm(flow, claim, factor_uuid, counter, expected="ACTIVATED", *, target_flow=None, handle=None):
    location = (target_flow or flow).location
    return Operation(
        "mfa", "confirm_totp_and_activate_initial_admin",
        (*location, flow.rotated if handle is None else handle, claim["version"], claim["claim_id"],
         claim["factor_credential_id"], factor_uuid, hashlib.sha256(SYNTHETIC_ENVELOPE).digest(),
         "synthetic-a10-key", counter),
        expected,
    )


def close_flow(flow, version, reason="OPERATOR_CANCEL", expected="CLOSED"):
    refs = (None, None) if reason == "CLAIM_TIMEOUT" else (uuid4(), uuid4())
    return Operation("platform", "close_initial_admin_activation", (*flow.location, version, reason, *refs), expected)


def hold(flow, expected="HELD"):
    subject = flow.subject
    return Operation(
        "platform", "hold_initial_admin_activation",
        (subject.org, subject.user, subject.provisioning, subject.enrollment,
         uuid4(), uuid4(), uuid4(), uuid4()),
        expected,
    )


class Fixture:
    def __init__(self, port, inspector):
        self.port = port
        self.inspector = inspector
        self.waits = 0

    def admin_rows(self, query, args=()):
        return self.inspector.execute(query, args).fetchall()

    def one(self, query, args=()):
        rows = self.admin_rows(query, args)
        require(len(rows) == 1, "A10 expected exactly one fixture row")
        return rows[0]

    def service(self, role, application_name="a10_service"):
        return connect(self.port, SERVICE_LOGINS[role], application_name)

    def check_logins(self):
        for role, login in SERVICE_LOGINS.items():
            with self.service(role) as conn:
                identity = conn.execute("SELECT session_user, current_user, current_database() AS db").fetchone()
                require(
                    identity["session_user"] == login == identity["current_user"] and identity["db"] == DATABASE,
                    "A10 did not use the actual authenticated service login",
                )
            flags = self.one("SELECT rolsuper, rolbypassrls, rolcreaterole FROM pg_roles WHERE rolname=%s", (login,))
            require(not any(flags.values()), "A10 service login has privileged role flags")

    def provision(self, label):
        provision_id, enrollment_id = uuid4(), uuid4()
        with self.service("provisioning") as conn:
            created = api(
                conn, "provision_organization",
                ("Concurrent fixture " + label, "a10-" + provision_id.hex, "Synthetic", "Test", "Administrator",
                 "admin", provision_id),
            )
        subject = Subject(created["organization_id"], created["administrator_user_id"], provision_id, enrollment_id)
        with self.service("provisioning") as conn:
            api(conn, "authorize_initial_admin_enrollment", (subject.org, subject.user, provision_id, enrollment_id))
        with self.service("authentication") as conn:
            api(conn, "enroll_initial_admin_password", (subject.org, subject.user, provision_id, enrollment_id, SYNTHETIC_PHC))
        return subject

    def execute(self, conn, operation):
        result = api(conn, operation.name, operation.arguments)
        require(
            result is not None and result["code"] == operation.expected,
            f"A10 {operation.name} expected {operation.expected}, received {result['code'] if result else 'no result'}",
        )
        return result

    def committed(self, operation):
        with self.service(operation.role) as conn:
            return self.execute(conn, operation)

    def flow(self, flow):
        return self.one(
            "SELECT * FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=%s AND flow_id=%s",
            flow.location,
        )

    def factor(self, flow):
        return self.one(
            "SELECT c.credential_id,c.user_id,c.mfa_factor_id,c.revoked_at,c.mfa_enrolled_at,c.mfa_last_counter"
            " FROM faceaccess.user_credential c JOIN faceaccess_auth_internal.initial_admin_activation_flow f"
            " ON c.organization_id=f.organization_id AND c.credential_id=f.factor_credential_id"
            " WHERE f.organization_id=%s AND f.flow_id=%s",
            flow.location,
        )

    def audit_count(self, flow, action, claim_kind=None):
        return self.one(
            "SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s AND action=%s"
            " AND (%s::text IS NULL OR metadata->>'claim_kind'=%s)",
            (*flow.location, action, claim_kind, claim_kind),
        )["n"]

    def flow_count(self, subject):
        return self.one(
            "SELECT count(*) AS n FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=%s",
            (subject.org,),
        )["n"]

    def assert_one_activation(self, flow, counter):
        state = self.one(
            "SELECT u.is_active,c.mfa_last_counter,c.mfa_enrolled_at,c.expires_at,f.state,"
            " f.handle_digest IS NULL AS handle_cleared,f.challenge_digest IS NULL AS challenge_cleared,"
            " f.claim_id IS NULL AND f.claim_kind IS NULL AND f.claim_expires_at IS NULL AS claim_cleared"
            " FROM faceaccess_auth_internal.initial_admin_activation_flow f"
            " JOIN faceaccess.app_user u ON u.organization_id=f.organization_id AND u.user_id=f.user_id"
            " JOIN faceaccess.user_credential c ON c.organization_id=f.organization_id AND c.credential_id=f.factor_credential_id"
            " WHERE f.organization_id=%s AND f.flow_id=%s",
            flow.location,
        )
        require(
            state["is_active"] and state["mfa_last_counter"] == counter and state["mfa_enrolled_at"] is not None
            and state["expires_at"] is None and state["state"] == "ACTIVATED"
            and state["handle_cleared"] and state["challenge_cleared"] and state["claim_cleared"],
            "A10 committed activation did not preserve the exact terminal result",
        )
        receipt = self.admin_rows(
            "SELECT request_id FROM faceaccess.audit_log WHERE organization_id=%s AND action='initial_admin_activated'",
            (flow.subject.org,),
        )
        require(len(receipt) == 1 and receipt[0]["request_id"] == flow.id, "A10 duplicate or incorrect activation receipt")

    def counter(self):
        return self.one("SELECT floor(extract(epoch FROM clock_timestamp()) / 30)::bigint AS n")["n"]

    def wait_for_blockers(self, label, leader, peers, wait_events, tenants):
        """Require observed PostgreSQL waits and matching transaction/tenant lock keys before release."""
        leader_pid = leader.info.backend_pid
        peer_pids = [conn.info.backend_pid for conn in peers]
        participants = {leader_pid, *peer_pids}
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            activity = {
                row["pid"]: row for row in self.admin_rows(
                    "SELECT pid,usename,wait_event_type,wait_event,pg_blocking_pids(pid) AS blockers"
                    " FROM pg_stat_activity WHERE pid=ANY(%s)",
                    (peer_pids,),
                )
            }
            confirmed = True
            for pid, peer, event, tenant in zip(peer_pids, peers, wait_events, tenants):
                row = activity.get(pid)
                if not row or row["usename"] != peer.info.user or row["wait_event_type"] != "Lock":
                    confirmed = False
                    break
                if row["wait_event"] != event or not (set(row["blockers"]) & (participants - {pid})):
                    confirmed = False
                    break
                lock = self.one(
                    "SELECT EXISTS (SELECT FROM pg_locks WHERE pid=%s AND locktype='advisory' AND objsubid=1"
                    " AND classid::bigint=%s AND objid::bigint=%s AND granted=%s) AS observed",
                    (pid, tenant >> 32, tenant & 0xFFFFFFFF, event != "advisory"),
                )
                if not lock["observed"]:
                    confirmed = False
                    break
            if confirmed:
                self.waits += len(peers)
                print(f"A10 observed {label}: {', '.join(wait_events)} wait(s)", flush=True)
                return
            time.sleep(0.03)
        raise AssertionError(f"A10 fixture did not observe expected lock waits for {label}")

    def race(self, label, leader_op, followers, tenants, *, wait_events=None, before_commit=None):
        """Run actual API calls in overlapping transactions; release the leader only after observation."""
        if wait_events is None:
            wait_events = ["advisory"] * len(followers)
        with ExitStack() as stack:
            leader = stack.enter_context(self.service(leader_op.role, "a10_leader"))
            peers = [
                stack.enter_context(self.service(op.role, f"a10_peer_{index}"))
                for index, op in enumerate(followers)
            ]
            require(len({leader.info.backend_pid, *(peer.info.backend_pid for peer in peers)}) == len(peers)+1,
                    "A10 interleaving reused a database connection")
            first = self.execute(leader, leader_op)

            def finish(conn, operation):
                try:
                    result = self.execute(conn, operation)
                    conn.commit()
                    return result
                except BaseException:
                    conn.rollback()
                    raise

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(peers)) as pool:
                futures = [pool.submit(finish, peer, operation) for peer, operation in zip(peers, followers)]
                try:
                    self.wait_for_blockers(label, leader, peers, wait_events, tenants)
                    if before_commit is not None:
                        before_commit()
                    leader.commit()
                except BaseException:
                    leader.rollback()
                    raise
                others = [future.result(timeout=8) for future in futures]
            return first, others

    def redeem(self, flow):
        return self.committed(Operation(
            "platform", "redeem_initial_admin_activation", (*flow.location, flow.challenge, flow.handle), "ADVANCED"
        ))

    def password_proof(self, flow):
        claim = self.committed(Operation("password", "claim_initial_admin_password", (*flow.location, flow.handle), "CLAIMED"))
        return self.committed(password_result(flow, claim, flow.rotated))

    def store_factor(self, flow, setup, factor_uuid):
        return self.committed(Operation(
            "mfa", "store_initial_admin_totp",
            (*flow.location, flow.rotated, setup["version"], setup["claim_id"], factor_uuid,
             SYNTHETIC_ENVELOPE, "synthetic-a10-key"),
            "ADVANCED",
        ))

    def pending_factor(self, flow):
        self.redeem(flow)
        self.password_proof(flow)
        setup = self.committed(setup_claim(flow))
        factor_uuid = uuid4()
        stored = self.store_factor(flow, setup, factor_uuid)
        return factor_uuid, stored["factor_credential_id"]

    def crashed_claim(self, flow):
        payload = json.dumps({
            "org": flow.subject.org, "flow": str(flow.id), "handle": flow.rotated.hex(),
        })
        child = subprocess.run(
            [sys.executable, "-B", str(Path(__file__).resolve()), "--crash-after-claim", str(self.port)],
            input=payload, text=True, capture_output=True, timeout=10,
        )
        require(child.returncode == CRASH_EXIT, "A10 worker fixture did not exit immediately after its committed claim")
        captured = json.loads(child.stdout)
        captured["claim_id"] = UUID(captured["claim_id"])
        captured["mfa_factor_id"] = UUID(captured["mfa_factor_id"])
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if not self.admin_rows("SELECT pid FROM pg_stat_activity WHERE pid=%s", (captured["pid"],)):
                break
            time.sleep(0.03)
        else:
            raise AssertionError("A10 crashed worker connection did not disappear")
        persisted = self.flow(flow)
        require(
            persisted["claim_id"] == captured["claim_id"] and persisted["version"] == captured["version"]
            and persisted["claim_kind"] == "TOTP_VERIFY" and persisted["totp_attempts"] == 1,
            "A10 committed claim was lost when the worker crashed",
        )
        print("A10 observed abrupt worker-process exit after claim commit; claim persisted", flush=True)
        return captured

    def wait_for_expiry(self, flow):
        remaining = self.one(
            "SELECT extract(epoch FROM claim_expires_at-clock_timestamp()) AS remaining"
            " FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=%s AND flow_id=%s",
            flow.location,
        )["remaining"]
        require(remaining is not None and remaining <= 30, "A10 unexpected claim deadline")
        time.sleep(max(0, float(remaining)) + 0.1)
        expired = self.one(
            "SELECT claim_expires_at<=clock_timestamp() AS expired FROM faceaccess_auth_internal.initial_admin_activation_flow"
            " WHERE organization_id=%s AND flow_id=%s",
            flow.location,
        )
        require(expired["expired"], "A10 actual claim deadline did not expire")
        print("A10 observed actual database claim deadline elapse without modifying timestamps", flush=True)


def crash_after_claim(port):
    """Child intentionally exits without cleanup after a durable verification claim."""
    verify_target_environment(port)
    payload = json.load(sys.stdin)
    with_connection = connect(port, SERVICE_LOGINS["mfa"], "a10_crash_worker")
    identity = with_connection.execute("SELECT session_user, current_user, current_database() AS db").fetchone()
    require(identity["session_user"] == SERVICE_LOGINS["mfa"] == identity["current_user"]
            and identity["db"] == DATABASE, "A10 crash worker is not authenticated as the MFA service")
    result = api(with_connection, "claim_initial_admin_totp_verification",
                 (int(payload["org"]), UUID(payload["flow"]), bytes.fromhex(payload["handle"])))
    require(result["code"] == "CLAIMED", "A10 crash worker did not claim pending verification")
    with_connection.commit()
    # Return only fixture correlation IDs, never the ciphertext, verifier or handle.
    print(json.dumps({
        "pid": with_connection.info.backend_pid,
        "claim_id": str(result["claim_id"]),
        "version": result["version"],
        "factor_credential_id": result["factor_credential_id"],
        "mfa_factor_id": str(result["mfa_factor_id"]),
    }), flush=True)
    os._exit(CRASH_EXIT)


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable cluster owner")
    with connect(port, admin, "a10_lock_observer", autocommit=True) as inspector:
        target = inspector.execute(
            "SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data,"
            " inet_server_port() AS port,current_database() AS db"
        ).fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"]
                and target["port"] == port and target["db"] == DATABASE, "A10 unexpected isolated cluster identity")
        f = Fixture(port, inspector)
        f.check_logins()

        a, b, c = (f.provision(label) for label in ("A", "B", "C"))
        winning = Flow(a)
        competing = Flow(a)
        f.race(
            "competing issue for one tenant", issue(winning), [issue(competing, "DENIED")], [a.org],
            before_commit=lambda: require(f.flow_count(a) == 0, "A10 uncommitted issue was visible"),
        )
        require(f.flow_count(a) == 1 and f.flow(winning)["version"] == 0
                and f.audit_count(winning, "initial_admin_activation_issued") == 1,
                "A10 competing issue produced duplicate flow or audit")

        crashing = Flow(b)
        duplicate = Flow(c, id=crashing.id)
        f.race(
            "duplicate flow UUID across eligible tenants", issue(crashing), [issue(duplicate, "DENIED")], [c.org],
            wait_events=["transactionid"],
            before_commit=lambda: require(f.flow_count(b) == f.flow_count(c) == 0, "A10 uncommitted duplicate issue was visible"),
        )
        require(f.flow_count(b) == 1 and f.flow_count(c) == 0
                and f.audit_count(crashing, "initial_admin_activation_issued") == 1,
                "A10 global duplicate issue created a losing tenant flow")

        # Start the crash countdown first; use the wait window for other real interleavings.
        old_factor_uuid, old_factor_id = f.pending_factor(crashing)
        lost_claim = f.crashed_claim(crashing)
        require(lost_claim["factor_credential_id"] == old_factor_id and lost_claim["mfa_factor_id"] == old_factor_uuid,
                "A10 crashed claim was bound to another pending factor")
        f.committed(verification_claim(crashing, "BUSY"))
        f.committed(close_flow(crashing, lost_claim["version"], "CLAIM_TIMEOUT", "DENIED"))

        # The password result winner holds the tenant advisory lock through commit.
        f.redeem(winning)
        pw = f.committed(Operation("password", "claim_initial_admin_password", (*winning.location, winning.handle), "CLAIMED"))
        conflicting_failure = Operation(
            "password", "record_initial_admin_password_failure",
            (*winning.location, winning.handle, pw["version"], pw["claim_id"], pw["password_credential_id"], "BAD_PASSWORD"),
            "DENIED",
        )
        f.race(
            "competing password success and failure results",
            password_result(winning, pw, winning.rotated),
            [password_result(winning, pw, secrets.token_bytes(32), "DENIED"), conflicting_failure],
            [a.org, a.org],
            before_commit=lambda: require(f.flow(winning)["version"] == pw["version"], "A10 uncommitted password proof was visible"),
        )
        password_state = f.flow(winning)
        require(password_state["state"] == "PASSWORD_VERIFIED" and password_state["version"] == pw["version"] + 1
                and password_state["handle_digest"] == winning.rotated and password_state["claim_id"] is None
                and f.audit_count(winning, "initial_admin_activation_password_verified") == 1
                and f.audit_count(winning, "initial_admin_activation_failed") == 0,
                "A10 competing password results advanced or charged the same proof twice")
        require(f.one("SELECT failed_attempts FROM faceaccess.user_credential WHERE organization_id=%s AND credential_id=%s",
                      (a.org, pw["password_credential_id"]))["failed_attempts"] == 0,
                "A10 losing password failure charged the verified credential")

        setup, _ = f.race("competing MFA setup claims", setup_claim(winning), [setup_claim(winning, "BUSY")], [a.org])
        setup_state = f.flow(winning)
        require(setup_state["claim_id"] == setup["claim_id"] and setup_state["version"] == password_state["version"] + 1
                and setup_state["totp_attempts"] == 0 and f.audit_count(winning, "initial_admin_activation_claimed", "TOTP_SETUP") == 1,
                "A10 duplicate setup admission")
        factor_uuid = uuid4()
        f.store_factor(winning, setup, factor_uuid)
        pending = f.flow(winning)
        verification, _ = f.race(
            "competing MFA verification claims", verification_claim(winning), [verification_claim(winning, "BUSY")], [a.org]
        )
        verification_state = f.flow(winning)
        require(verification_state["claim_id"] == verification["claim_id"]
                and verification_state["version"] == pending["version"] + 1 and verification_state["totp_attempts"] == 1
                and f.audit_count(winning, "initial_admin_activation_claimed", "TOTP_VERIFY") == 1,
                "A10 duplicate verification admission")

        # Reverse the already verified cancellation-first ordering.
        counter = f.counter()
        f.race(
            "activation commits ahead of cancellation and hold", confirm(winning, verification, factor_uuid, counter),
            [close_flow(winning, verification["version"], expected="DENIED"), hold(winning, "DENIED")],
            [a.org, a.org],
            before_commit=lambda: require(f.flow(winning)["state"] == "TOTP_PENDING"
                and f.audit_count(winning, "initial_admin_activated") == 0, "A10 uncommitted activation was visible"),
        )
        f.assert_one_activation(winning, counter)
        require(f.audit_count(winning, "initial_admin_activation_closed") == 0
                and f.one("SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND action='initial_admin_activation_held'",
                          (a.org,))["n"] == 0, "A10 delayed cancellation or hold undid activation")
        f.committed(Operation("platform", "get_initial_admin_activation_status", winning.location, "ACTIVATED"))

        # The duplicate-UUID losing tenant has never issued a flow. Exercise hold-first ordering on it.
        held = Flow(c)
        f.committed(issue(held))
        held_factor, _ = f.pending_factor(held)
        held_claim = f.committed(verification_claim(held))
        f.race(
            "platform hold commits ahead of verifier", hold(held),
            [confirm(held, held_claim, held_factor, f.counter(), "DENIED")], [c.org],
            before_commit=lambda: require(f.flow(held)["state"] == "TOTP_PENDING", "A10 uncommitted hold was visible"),
        )
        require(f.flow(held)["state"] == "CANCELLED" and f.flow(held)["close_reason"] == "PLATFORM_HOLD"
                and f.audit_count(held, "initial_admin_activated") == 0
                and f.factor(held)["mfa_enrolled_at"] is None, "A10 hold-first race activated the held subject")

        f.wait_for_expiry(crashing)
        expired_before = f.flow(crashing)
        f.committed(verification_claim(crashing, "DENIED"))
        f.committed(confirm(crashing, lost_claim, old_factor_uuid, f.counter(), "DENIED"))
        require(f.flow(crashing) == expired_before, "A10 expired committed claim allowed takeover or late result")
        premature_replacement = Flow(b)
        f.committed(issue(premature_replacement, "DENIED"))

        # Closure and cleanup are separate committed operations; neither can be skipped.
        f.race(
            "timeout closes before stale worker and premature reissue",
            close_flow(crashing, lost_claim["version"], "CLAIM_TIMEOUT"),
            [confirm(crashing, lost_claim, old_factor_uuid, f.counter(), "DENIED"),
             issue(Flow(b), "DENIED")],
            [b.org, b.org],
            before_commit=lambda: require(f.flow(crashing)["state"] == "TOTP_PENDING", "A10 uncommitted timeout was visible"),
        )
        closed = f.flow(crashing)
        require(closed["state"] == "EXPIRED" and closed["close_reason"] == "CLAIM_TIMEOUT"
                and closed["claim_id"] is None and closed["handle_digest"] is None and closed["challenge_digest"] is None
                and closed["version"] == lost_claim["version"] + 1 and f.factor(crashing)["revoked_at"] is None
                and f.audit_count(crashing, "initial_admin_activation_closed") == 1,
                "A10 timeout did not durably invalidate the stale claim")
        replacement = Flow(b)
        f.race(
            "pending factor cleanup commits before fresh independent issue",
            Operation("mfa", "revoke_closed_pending_totp", crashing.location, "REVOKED"),
            [issue(replacement)], [b.org],
            before_commit=lambda: require(f.factor(crashing)["revoked_at"] is None and f.flow_count(b) == 1,
                "A10 uncommitted cleanup or replacement was visible"),
        )
        old_factor = f.factor(crashing)
        replacement_state = f.flow(replacement)
        require(old_factor["credential_id"] == old_factor_id and old_factor["revoked_at"] is not None
                and old_factor["mfa_enrolled_at"] is None and old_factor["mfa_last_counter"] is None
                and f.flow(crashing) == closed and replacement_state["state"] == "CHALLENGE_PENDING"
                and replacement_state["version"] == 0 and replacement_state["claim_id"] is None
                and replacement_state["factor_credential_id"] is None and f.flow_count(b) == 2
                and f.audit_count(crashing, "initial_admin_activation_factor_revoked") == 1
                and f.audit_count(replacement, "initial_admin_activation_issued") == 1,
                "A10 replacement reused closed flow, pending factor or stale claim")

        new_factor_uuid, new_factor_id = f.pending_factor(replacement)
        new_claim = f.committed(verification_claim(replacement))
        require(new_factor_uuid != old_factor_uuid and new_factor_id != old_factor_id
                and new_claim["claim_id"] != lost_claim["claim_id"], "A10 replacement reused old proof identities")
        # The resumed process presents the old proof against both the original and new flow.
        old_state, new_state = f.flow(crashing), f.flow(replacement)
        f.committed(confirm(crashing, lost_claim, old_factor_uuid, f.counter(), "DENIED"))
        f.committed(confirm(crashing, lost_claim, old_factor_uuid, f.counter(), "DENIED",
                            target_flow=replacement, handle=replacement.rotated))
        require(f.flow(crashing) == old_state and f.flow(replacement) == new_state
                and f.audit_count(crashing, "initial_admin_activated") == 0
                and f.audit_count(replacement, "initial_admin_activated") == 0,
                "A10 stale worker advanced an old or replacement flow")
        new_counter = f.counter()
        f.committed(confirm(replacement, new_claim, new_factor_uuid, new_counter))
        f.assert_one_activation(replacement, new_counter)
        require(f.factor(crashing) == old_factor, "A10 replacement activation mutated the revoked old factor")

        print(f"A10 passed: {f.waits} observed blocked connections, committed crash recovery and exactly-once transitions.",
              flush=True)


if __name__ == "__main__":
    try:
        if sys.argv[1] == "--crash-after-claim":
            crash_after_claim(int(sys.argv[2]))
        else:
            run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        # Never emit SQL parameters, credential/verifier values, or connection configuration.
        import traceback

        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"A10 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"A10 database operation failed with SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"A10 test failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
