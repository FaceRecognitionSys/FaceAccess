"""Focused A11 rollback, fault injection and lost-handoff integration."""

import secrets
import sys
import time
import traceback
from contextlib import contextmanager
from dataclasses import dataclass
from uuid import uuid4

import psycopg
import pyotp
from psycopg import sql

# Reuse the earlier isolated service connections, operation fixtures and worker adapters.
from activation_concurrency import (
    Fixture, Flow, Operation, Subject, SYNTHETIC_ENVELOPE, api, close_flow,
    confirm, connect, hold, issue, password_result, require, setup_claim,
    verification_claim, verify_target_environment,
)
from activation_integration import TestAdmission, TestCustody, TestIdentity
from backend.activation_crypto import VerificationUnavailable, create_password_hash
from backend.initial_admin_activation import (
    ActivationDatabase, ActivationTransactionError, ApprovedSubject,
    MFAActivation, PasswordActivation, PlatformActivation,
)


SOURCE = "verified-fixture-source"
AUDIT_STATE = "P0111"
STORE_STATE = "P0112"
# Public synthetic diagnostic marker; no real secret is supplied to the error path.
FAULT_MARKER = "synthetic-a11-private-diagnostic"


class TransactionFault:
    """Inject a lost response before or after a real PostgreSQL transaction commit."""

    def __init__(self, connection, mode, terminate=None):
        self.connection = connection
        self.mode = mode
        self.terminate = terminate

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def __enter__(self):
        self.connection.__enter__()
        return self

    def __exit__(self, *exc):
        return self.connection.__exit__(*exc)

    @contextmanager
    def transaction(self):
        with self.connection.transaction():
            yield
            if self.mode == "before":
                raise psycopg.OperationalError(FAULT_MARKER)
            if self.mode == "terminate":
                # Real connection death after mutation but before transaction commit.
                self.terminate(self.connection.info.backend_pid)
        if self.mode == "after":
            # The server committed; the caller never receives its successful result.
            raise psycopg.OperationalError(FAULT_MARKER)


@dataclass
class StagedFlow:
    flow: Flow
    password: dict | None = None
    setup: dict | None = None
    factor_uuid: object = None
    verification: dict | None = None


def expect_transaction_error(call, correlation=None, state=None):
    try:
        call()
    except ActivationTransactionError as error:
        if correlation is not None:
            require(error.correlation_id == correlation, "A11 lost the exact operation correlation")
        if state is not None:
            require(error.sqlstate == state, "A11 operation failed at an unexpected SQLSTATE")
        formatted = "".join(traceback.format_exception(error))
        require(FAULT_MARKER not in formatted and FAULT_MARKER not in str(error),
                "A11 adapter exposed private SQL diagnostics")
        return error
    raise AssertionError("A11 expected a transaction failure without a returned success result")


def expect_unavailable(call):
    try:
        call()
    except VerificationUnavailable:
        return
    raise AssertionError("A11 expected a failed handoff or unavailable proof")


class FaultFixture:
    def __init__(self, database):
        self.f = database
        self.inspector = database.inspector
        self.admission = TestAdmission()
        self.identity = TestIdentity()
        self.custody = TestCustody()
        self.password = "Synthetic-A11-" + secrets.token_urlsafe(24)
        self.platform_db = self.db("platform")
        self.password_db = self.db("password")
        self.mfa_db = self.db("mfa")
        self.platform = PlatformActivation(self.platform_db, self.admission, self.identity)
        self.password_worker = PasswordActivation(self.password_db, self.admission)
        self.mfa = MFAActivation(self.mfa_db, self.admission, self.custody, lambda: True)

    def db(self, role, *, audit=None, store=False, fault=None, fault_at=1):
        calls = 0

        def factory():
            nonlocal calls
            calls += 1
            connection = self.f.service(role, "a11_" + role)
            try:
                if audit is not None:
                    connection.execute("SELECT set_config('test.a11_audit_action',%s,false)", (audit,))
                    connection.commit()
                if store:
                    connection.execute("SELECT set_config('test.a11_fail_store','on',false)")
                    connection.commit()
                if calls == fault_at and fault is not None:
                    return TransactionFault(connection, fault, terminate=self.terminate)
                return connection
            except BaseException:
                connection.close()
                raise

        return ActivationDatabase(factory, role)

    def terminate(self, pid):
        result = self.inspector.execute("SELECT pg_terminate_backend(%s,5000) AS stopped", (pid,)).fetchone()
        require(result["stopped"], "A11 isolated worker backend was not terminated")

    def snapshot(self, org):
        # Keep synthetic credential and flow bytes in memory for equality checks only.
        tables = (
            ("faceaccess", "organization"), ("faceaccess", "role"),
            ("faceaccess", "role_capability"), ("faceaccess", "app_user"),
            ("faceaccess", "user_credential"), ("faceaccess", "auth_session"),
            ("faceaccess", "auth_refresh_token"), ("faceaccess", "audit_log"),
            ("faceaccess_auth_internal", "initial_admin_activation_flow"),
        )
        return {
            table: self.inspector.execute(
                sql.SQL("SELECT to_jsonb(t) AS row FROM {}.{} t WHERE organization_id=%s ORDER BY to_jsonb(t)::text")
                .format(sql.Identifier(schema), sql.Identifier(table)), (org,)
            ).fetchall()
            for schema, table in tables
        }

    def reconcile(self, org, flow_id, expected, state=None):
        before = self.snapshot(org)
        status = self.platform_db.call("get_initial_admin_activation_status", org, flow_id)
        require(status["code"] == expected and (state is None or status["state"] == state),
                "A11 status reconciliation did not report the committed outcome")
        for field in ("challenge_digest", "handle_digest", "challenge", "handle", "claim_id",
                      "claim_expires_at", "secret_hash", "mfa_secret_encrypted", "mfa_key_ref",
                      "mfa_factor_id", "seed", "seed_base32", "token", "password_input_profile"):
            require(status.get(field) is None, "A11 status exposed secret or reusable proof material")
        if expected == "DENIED":
            require(status["user_id"] is None and status["version"] is None,
                    "A11 unbound status exposed subject or flow data")
        require(self.snapshot(org) == before, "A11 reconciliation modified durable state")
        return status

    def abandon(self, org, flow_id):
        status = self.platform_db.call("get_initial_admin_activation_status", org, flow_id)
        if status["code"] == "DENIED":
            return
        if status["code"] != "CLOSED":
            closed = self.platform_db.call(
                "close_initial_admin_activation", org, flow_id, status["version"], "HANDOFF_LOST", uuid4(), uuid4()
            )
            require(closed["code"] == "CLOSED", "A11 abandoned handoff could not be closed")
        status = self.reconcile(org, flow_id, "CLOSED")
        if status["factor_credential_id"] is not None:
            revoked = self.mfa_db.call("revoke_closed_pending_totp", org, flow_id)
            require(revoked["code"] in ("REVOKED", "ALREADY_REVOKED"), "A11 abandoned pending factor cleanup failed")

    def stage(self, level, label):
        """Create an independent genuine-API fixture up to the requested stage."""
        stages = ("unissued", "issued", "redeemed", "password_claim", "password_verified",
                  "setup_claim", "pending_factor", "verification_claim", "closed_factor")
        stop = stages.index(level)
        staged = StagedFlow(Flow(self.f.provision("A11 " + label)))
        flow = staged.flow
        if stop >= 1:
            self.f.committed(issue(flow))
        if stop >= 2:
            self.f.redeem(flow)
        if stop >= 3:
            staged.password = self.f.committed(Operation(
                "password", "claim_initial_admin_password", (*flow.location, flow.handle), "CLAIMED"
            ))
        if stop >= 4:
            self.f.committed(password_result(flow, staged.password, flow.rotated))
        if stop >= 5:
            staged.setup = self.f.committed(setup_claim(flow))
        if stop >= 6:
            staged.factor_uuid = uuid4()
            self.f.store_factor(flow, staged.setup, staged.factor_uuid)
        if stop >= 7:
            staged.verification = self.f.committed(verification_claim(flow))
        if stop >= 8:
            self.f.committed(close_flow(flow, staged.verification["version"]))
        return staged

    def install_faults(self):
        # Trigger failures are armed only on the test connection; production migrations are untouched.
        self.inspector.execute("""
            CREATE FUNCTION faceaccess.test_a11_reject_audit() RETURNS trigger
            LANGUAGE plpgsql SET search_path=pg_catalog AS $test$
            BEGIN
                IF NEW.action=current_setting('test.a11_audit_action',true) THEN
                    RAISE EXCEPTION 'synthetic-a11-private-diagnostic' USING ERRCODE='P0111';
                END IF;
                RETURN NEW;
            END;
            $test$
        """)
        self.inspector.execute("""
            CREATE TRIGGER test_a11_reject_audit BEFORE INSERT ON faceaccess.audit_log
            FOR EACH ROW EXECUTE FUNCTION faceaccess.test_a11_reject_audit()
        """)
        self.inspector.execute("""
            CREATE FUNCTION faceaccess_auth_internal.test_a11_reject_store() RETURNS trigger
            LANGUAGE plpgsql SET search_path=pg_catalog AS $test$
            BEGIN
                IF NEW.state='TOTP_PENDING' AND current_setting('test.a11_fail_store',true)='on' THEN
                    RAISE EXCEPTION 'synthetic-a11-private-diagnostic' USING ERRCODE='P0112';
                END IF;
                RETURN NEW;
            END;
            $test$
        """)
        self.inspector.execute("""
            CREATE TRIGGER test_a11_reject_store BEFORE UPDATE ON faceaccess_auth_internal.initial_admin_activation_flow
            FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.test_a11_reject_store()
        """)

    def remove_faults(self):
        self.inspector.execute("DROP TRIGGER test_a11_reject_audit ON faceaccess.audit_log")
        self.inspector.execute("DROP FUNCTION faceaccess.test_a11_reject_audit()")
        self.inspector.execute("DROP TRIGGER test_a11_reject_store ON faceaccess_auth_internal.initial_admin_activation_flow")
        self.inspector.execute("DROP FUNCTION faceaccess_auth_internal.test_a11_reject_store()")

    def store_operation(self, staged):
        flow, claim = staged.flow, staged.setup
        return Operation(
            "mfa", "store_initial_admin_totp",
            (*flow.location, flow.rotated, claim["version"], claim["claim_id"],
             uuid4(), SYNTHETIC_ENVELOPE, "synthetic-a11-key"), "ADVANCED",
        )

    def password_failure(self, staged):
        flow, claim = staged.flow, staged.password
        return Operation(
            "password", "record_initial_admin_password_failure",
            (*flow.location, flow.handle, claim["version"], claim["claim_id"], claim["password_credential_id"], "BAD_PASSWORD"),
            "DENIED",
        )

    def totp_failure(self, staged):
        flow, claim = staged.flow, staged.verification
        return Operation(
            "mfa", "record_initial_admin_totp_failure",
            (*flow.location, flow.rotated, claim["version"], claim["claim_id"], claim["factor_credential_id"],
             claim["mfa_factor_id"], "BAD_TOTP"), "DENIED",
        )

    def audit_failures(self):
        cases = (
            ("issuance", "unissued", "initial_admin_activation_issued", lambda s: issue(s.flow)),
            ("redemption", "issued", "initial_admin_activation_identity_verified", lambda s: Operation(
                "platform", "redeem_initial_admin_activation", (*s.flow.location, s.flow.challenge, s.flow.handle), "ADVANCED")),
            ("bad challenge", "issued", "initial_admin_activation_failed", lambda s: Operation(
                "platform", "redeem_initial_admin_activation", (*s.flow.location, secrets.token_bytes(32), s.flow.handle), "DENIED")),
            ("password claim", "redeemed", "initial_admin_activation_claimed", lambda s: Operation(
                "password", "claim_initial_admin_password", (*s.flow.location, s.flow.handle), "CLAIMED")),
            ("password success", "password_claim", "initial_admin_activation_password_verified",
             lambda s: password_result(s.flow, s.password, s.flow.rotated)),
            ("password failure", "password_claim", "initial_admin_activation_failed", self.password_failure),
            ("setup claim", "password_verified", "initial_admin_activation_claimed", lambda s: setup_claim(s.flow)),
            ("pending factor store", "setup_claim", "initial_admin_activation_totp_started", self.store_operation),
            ("TOTP verification claim", "pending_factor", "initial_admin_activation_claimed", lambda s: verification_claim(s.flow)),
            ("TOTP failure result", "verification_claim", "initial_admin_activation_failed", self.totp_failure),
            ("flow closure", "verification_claim", "initial_admin_activation_closed",
             lambda s: close_flow(s.flow, s.verification["version"])),
            ("platform hold after closure write", "verification_claim", "initial_admin_activation_held", lambda s: hold(s.flow)),
            ("pending factor cleanup", "closed_factor", "initial_admin_activation_factor_revoked", lambda s: Operation(
                "mfa", "revoke_closed_pending_totp", s.flow.location, "REVOKED")),
        )
        for label, level, action, make_operation in cases:
            staged = self.stage(level, label)
            flow = staged.flow
            operation = make_operation(staged)
            before = self.snapshot(flow.subject.org)
            db = self.db(operation.role, audit=action)
            correlation = operation.arguments[4] if operation.name == "hold_initial_admin_activation" else flow.id
            expect_transaction_error(lambda: db.call(operation.name, *operation.arguments), correlation, AUDIT_STATE)
            require(self.snapshot(flow.subject.org) == before, "A11 audit failure left a partial or unaudited transition: " + label)
            # Abandon any previously committed claim; never retry that proof result.
            self.abandon(flow.subject.org, flow.id)
            print("A11 passed: audit failure rolls back " + label, flush=True)

    def explicit_rollbacks(self):
        cases = (
            ("unissued", "issuance", lambda s: issue(s.flow)),
            ("redeemed", "password claim", lambda s: Operation(
                "password", "claim_initial_admin_password", (*s.flow.location, s.flow.handle), "CLAIMED")),
            ("verification_claim", "final activation", lambda s: confirm(
                s.flow, s.verification, s.factor_uuid, self.f.counter())),
        )
        for level, label, make_operation in cases:
            staged = self.stage(level, "outer rollback " + label)
            flow = staged.flow
            operation = make_operation(staged)
            before = self.snapshot(flow.subject.org)
            with self.f.service(operation.role) as conn:
                result = self.f.execute(conn, operation)
                # The result was internal to the uncommitted transaction only.
                require(result["code"] == operation.expected and self.snapshot(flow.subject.org) == before,
                        "A11 uncommitted transaction became visible to another connection")
                conn.rollback()
            require(self.snapshot(flow.subject.org) == before, "A11 explicit transaction rollback retained state")
            self.abandon(flow.subject.org, flow.id)
            print("A11 passed: explicit outer rollback of " + label, flush=True)

    def timeout_and_aborted_claim(self):
        staged = self.stage("redeemed", "lock timeout")
        flow = staged.flow
        before = self.snapshot(flow.subject.org)
        with connect(self.f.port, self.inspector.info.user, "a11_lock_holder") as holder:
            holder.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (flow.subject.org,))
            start = time.monotonic()
            expect_transaction_error(
                lambda: self.password_db.call("claim_initial_admin_password", *flow.location, flow.handle),
                flow.id, "55P03",
            )
            require(time.monotonic()-start >= 4.5, "A11 lock timeout returned before the configured bound")
            require(self.snapshot(flow.subject.org) == before, "A11 lock timeout left a partial claim")
            holder.rollback()
        self.abandon(flow.subject.org, flow.id)
        print("A11 passed: actual five-second tenant lock timeout without partial claim", flush=True)

        staged = self.stage("redeemed", "aborted claim")
        flow = staged.flow
        before = self.snapshot(flow.subject.org)
        expect_transaction_error(
            lambda: self.db("password", fault="terminate").call("claim_initial_admin_password", *flow.location, flow.handle),
            flow.id,
        )
        require(self.snapshot(flow.subject.org) == before, "A11 backend death before commit retained a claim or receipt")
        self.reconcile(flow.subject.org, flow.id, "ADVANCED", "PASSWORD_PENDING")
        self.abandon(flow.subject.org, flow.id)
        print("A11 passed: actual terminated database connection before claim commit", flush=True)

        staged = self.stage("redeemed", "database unavailable")
        flow = staged.flow
        before = self.snapshot(flow.subject.org)

        def unavailable():
            raise psycopg.OperationalError(FAULT_MARKER)

        db = ActivationDatabase(unavailable, "password")
        expect_transaction_error(lambda: db.call("claim_initial_admin_password", *flow.location, flow.handle), flow.id)
        require(self.snapshot(flow.subject.org) == before, "A11 unavailable database admitted proof state")
        self.abandon(flow.subject.org, flow.id)
        print("A11 passed: unavailable database connection fails closed", flush=True)

    def real_subject(self, label):
        provision_id, enrollment_id = uuid4(), uuid4()
        with self.f.service("provisioning") as connection:
            created = api(connection, "provision_organization", (
                "Rollback fixture " + label, "a11-" + provision_id.hex, "Synthetic", "Test",
                "Administrator", "admin", provision_id,
            ))
        subject = Subject(created["organization_id"], created["administrator_user_id"], provision_id, enrollment_id)
        with self.f.service("provisioning") as connection:
            api(connection, "authorize_initial_admin_enrollment", (subject.org, subject.user, provision_id, enrollment_id))
        with self.f.service("authentication") as connection:
            api(connection, "enroll_initial_admin_password",
                (subject.org, subject.user, provision_id, enrollment_id, create_password_hash(self.password)))
        return subject

    def approve(self, subject):
        evidence = uuid4()
        self.identity.evidence[evidence] = ApprovedSubject(
            subject.org, subject.user, subject.provisioning, subject.enrollment,
            evidence, uuid4(), uuid4(),
        )
        return evidence

    def issued(self, subject):
        flow_id = self.platform.issue(self.approve(subject))
        require(flow_id is not None, "A11 fixture did not issue")
        return flow_id, self.identity.delivery.pop(flow_id)

    def ready(self, subject, *, password_proven=True):
        flow_id, challenge = self.issued(subject)
        handle = self.platform.redeem(SOURCE, subject.org, flow_id, challenge)
        require(handle is not None, "A11 fixture did not redeem challenge")
        if password_proven:
            handle = self.password_worker.verify(SOURCE, subject.org, flow_id, handle, self.password)
            require(handle is not None, "A11 fixture did not verify password")
        return flow_id, handle

    def handoff_failures(self):
        # Earlier tested outright challenge delivery failure. Test lost acknowledgement after redemption.
        subject = self.real_subject("challenge acknowledgement")
        captured = {}
        normal_delivery = self.identity.deliver

        def lost_delivery(approved, flow_id, challenge):
            normal_delivery(approved, flow_id, challenge)
            captured["flow_id"] = flow_id
            captured["challenge"] = challenge
            captured["handle"] = self.platform.redeem(SOURCE, approved.organization_id, flow_id, challenge)
            require(captured["handle"] is not None, "A11 delivered challenge did not redeem")
            raise VerificationUnavailable("Synthetic acknowledgement lost")

        self.identity.deliver = lost_delivery
        try:
            expect_unavailable(lambda: self.platform.issue(self.approve(subject)))
        finally:
            self.identity.deliver = normal_delivery
        flow_id = captured["flow_id"]
        status = self.reconcile(subject.org, flow_id, "CLOSED", "CANCELLED")
        consumed = self.inspector.execute(
            "SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s"
            " AND action='initial_admin_activation_identity_verified' AND outcome='SUCCESS'",
            (subject.org, flow_id),
        ).fetchone()["n"]
        require(captured["handle"] is not None and consumed == 1 and status["close_reason"] == "HANDOFF_LOST" and self.platform.redeem(
            SOURCE, subject.org, flow_id, captured["challenge"]) is None
            and self.password_worker.verify(SOURCE, subject.org, flow_id, captured["handle"], self.password) is None,
            "A11 lost acknowledgement did not discard consumed challenge/handle")
        self.identity.delivery.pop(flow_id, None)
        print("A11 passed: challenge delivered and redeemed before failed acknowledgement, then closed", flush=True)

        # No browser endpoint exists yet. Simulate loss of the local QR handoff after actual setup commit.
        subject = self.real_subject("QR handoff")
        flow_id, handle = self.ready(subject)
        pending = self.mfa.setup(SOURCE, subject.org, flow_id, handle)
        require(pending is not None and pending.seed_base32 not in repr(pending), "A11 pending factor handoff exposed seed in repr")
        del pending
        before = self.snapshot(subject.org)
        require(self.mfa.setup(SOURCE, subject.org, flow_id, handle) is None and self.snapshot(subject.org) == before,
                "A11 lost QR handoff allowed seed redisplay or replacement")
        self.reconcile(subject.org, flow_id, "ADVANCED", "TOTP_PENDING")
        self.abandon(subject.org, flow_id)
        new_flow, _ = self.issued(subject)
        require(new_flow != flow_id, "A11 QR handoff loss reused old activation after cleanup")
        self.abandon(subject.org, new_flow)
        print("A11 passed: lost local QR handoff denied redisplay and required fresh independent issue", flush=True)

        subject = self.real_subject("state store outage")
        flow_id, handle = self.ready(subject)
        failing_mfa = MFAActivation(self.db("mfa", store=True), self.admission, self.custody, lambda: True)
        expect_transaction_error(lambda: failing_mfa.setup(SOURCE, subject.org, flow_id, handle), flow_id, STORE_STATE)
        status = self.reconcile(subject.org, flow_id, "ADVANCED", "PASSWORD_VERIFIED")
        require(status["factor_credential_id"] is None and not self.inspector.execute(
            "SELECT FROM faceaccess.user_credential WHERE organization_id=%s AND credential_type='TOTP'",
            (subject.org,)).fetchone(), "A11 failed flow-store update persisted a partial pending factor")
        require(not self.inspector.execute(
            "SELECT FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s"
            " AND action='initial_admin_activation_totp_started'", (subject.org, flow_id)
        ).fetchone(), "A11 failed flow-store update persisted a factor-start receipt")
        # The committed setup claim survives; another setup cannot claim it.
        require(self.mfa.setup(SOURCE, subject.org, flow_id, handle) is None, "A11 failed store allowed claim takeover")
        self.abandon(subject.org, flow_id)
        print("A11 passed: failed authoritative flow-store update rolled back factor insertion and denied seed handoff", flush=True)

        subject = self.real_subject("key provider outage")
        flow_id, handle = self.ready(subject)

        def unavailable_wrap(*_):
            raise VerificationUnavailable("Synthetic provider outage")

        broken_custody = TestCustody()
        broken_custody.wrap = unavailable_wrap
        failed_mfa = MFAActivation(self.mfa_db, self.admission, broken_custody, lambda: True)
        require(failed_mfa.setup(SOURCE, subject.org, flow_id, handle) is None, "A11 unavailable key provider returned factor")
        status = self.reconcile(subject.org, flow_id, "CLOSED", "CANCELLED")
        require(status["close_reason"] == "VERIFIER_UNAVAILABLE" and status["factor_credential_id"] is None,
                "A11 provider failure did not close without a factor")
        print("A11 passed: unavailable key provider closed setup without a pending factor", flush=True)

    def uncertain_commits(self):
        # Both outcomes are deliberately ambiguous to the caller; reconciliation distinguishes them.
        for mode, expected, expected_state in (
            ("before", "DENIED", None), ("after", "ADVANCED", "CHALLENGE_PENDING")
        ):
            subject = self.real_subject("uncertain issue " + mode)
            failing_platform = PlatformActivation(self.db("platform", fault=mode), self.admission, self.identity)
            previously_delivered = set(self.identity.delivery)
            error = expect_transaction_error(lambda: failing_platform.issue(self.approve(subject)))
            flow_id = error.correlation_id
            require(flow_id is not None and set(self.identity.delivery) == previously_delivered,
                    "A11 uncertain issue delivered challenge or lost correlation")
            self.reconcile(subject.org, flow_id, expected, expected_state)
            self.abandon(subject.org, flow_id)
            fresh, _ = self.issued(subject)
            require(fresh != flow_id, "A11 uncertain issue reused flow identity")
            self.abandon(subject.org, fresh)
            print("A11 passed: uncertain issue reconciled " + ("rolled back" if mode == "before" else "committed"), flush=True)

        subject = self.real_subject("uncertain redemption")
        flow_id, challenge = self.issued(subject)
        failing_platform = PlatformActivation(self.db("platform", fault="after"), self.admission, self.identity)
        expect_transaction_error(lambda: failing_platform.redeem(SOURCE, subject.org, flow_id, challenge), flow_id)
        self.reconcile(subject.org, flow_id, "ADVANCED", "PASSWORD_PENDING")
        require(self.platform.redeem(SOURCE, subject.org, flow_id, challenge) is None,
                "A11 uncertain redemption permitted consumed challenge replay")
        self.abandon(subject.org, flow_id)
        print("A11 passed: lost redeemed handle response reconciled without redisplay", flush=True)

        subject = self.real_subject("uncertain password proof")
        flow_id, handle = self.ready(subject, password_proven=False)
        worker = PasswordActivation(self.db("password", fault="after", fault_at=2), self.admission)
        expect_transaction_error(lambda: worker.verify(SOURCE, subject.org, flow_id, handle, self.password), flow_id)
        self.reconcile(subject.org, flow_id, "ADVANCED", "PASSWORD_VERIFIED")
        require(self.mfa.setup(SOURCE, subject.org, flow_id, handle) is None,
                "A11 uncertain password result allowed old handle")
        self.abandon(subject.org, flow_id)
        print("A11 passed: lost password-proven handle response reconciled without token recovery", flush=True)

        subject = self.real_subject("uncertain setup commit")
        flow_id, handle = self.ready(subject)
        worker = MFAActivation(self.db("mfa", fault="after", fault_at=2), self.admission, self.custody, lambda: True)
        expect_transaction_error(lambda: worker.setup(SOURCE, subject.org, flow_id, handle), flow_id)
        status = self.reconcile(subject.org, flow_id, "ADVANCED", "TOTP_PENDING")
        require(status["factor_credential_id"] is not None and self.mfa.setup(SOURCE, subject.org, flow_id, handle) is None,
                "A11 uncertain setup commit allowed factor redisplay")
        self.abandon(subject.org, flow_id)
        print("A11 passed: committed pending factor reconciled without recovering or replaying seed", flush=True)

        subject = self.real_subject("uncertain activation")
        flow_id, handle = self.ready(subject)
        pending = self.mfa.setup(SOURCE, subject.org, flow_id, handle)
        require(pending is not None, "A11 activation fixture requires pending factor")
        code = pyotp.TOTP(pending.seed_base32).now()
        worker = MFAActivation(self.db("mfa", fault="after", fault_at=2), self.admission, self.custody, lambda: True)
        expect_transaction_error(lambda: worker.verify(SOURCE, subject.org, flow_id, handle, code), flow_id)
        status = self.reconcile(subject.org, flow_id, "ACTIVATED", "ACTIVATED")
        require(status["factor_credential_id"] is not None and not self.mfa.verify(SOURCE, subject.org, flow_id, handle, code),
                "A11 uncertain activation replay advanced again")
        require(self.inspector.execute(
            "SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND action='initial_admin_activated'",
            (subject.org,)).fetchone()["n"] == 1, "A11 uncertain successful commit duplicated activation evidence")
        state = self.inspector.execute(
            "SELECT u.is_active,c.mfa_enrolled_at,c.mfa_last_counter,c.expires_at"
            " FROM faceaccess.app_user u JOIN faceaccess.user_credential c USING (organization_id,user_id)"
            " WHERE u.organization_id=%s AND c.credential_type='TOTP'", (subject.org,)
        ).fetchone()
        require(state["is_active"] and state["mfa_enrolled_at"] is not None and state["mfa_last_counter"] is not None
                and state["expires_at"] is None, "A11 reconciliation did not find the committed atomic activation")
        # Exact status cannot recover the activation's input material or return a successful session.
        unbound = self.platform_db.call("get_initial_admin_activation_status", subject.org + 1000000, flow_id)
        require(unbound["code"] == "DENIED" and unbound["user_id"] is None, "A11 wrong tenant could reconcile a private flow")
        print("A11 passed: uncertain successful activation reconciled exactly once without replay or secret recovery", flush=True)


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable cluster owner")
    with connect(port, admin, "a11_observer", autocommit=True) as inspector:
        target = inspector.execute(
            "SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data,"
            " inet_server_port() AS port,current_database() AS db"
        ).fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"]
                and target["port"] == port and target["db"] == "faceaccess_role_test", "A11 unexpected isolated target")
        database = Fixture(port, inspector)
        database.check_logins()
        fixture = FaultFixture(database)
        fixture.install_faults()
        try:
            fixture.audit_failures()
            fixture.explicit_rollbacks()
            fixture.timeout_and_aborted_claim()
            fixture.handoff_failures()
            fixture.uncertain_commits()
        finally:
            fixture.remove_faults()
        print("A11 passed: stage audit rollback, outer rollback, lock timeout, aborted claims, failed handoffs and uncertain commits.", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        # Never emit SQL or connection details or verifier material.
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"A11 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, (psycopg.Error, ActivationTransactionError)):
            print(f"A11 database operation failed with SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"A11 test failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
