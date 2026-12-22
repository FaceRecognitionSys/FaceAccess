"""Disposable PostgreSQL 17.12 integration; launched only by the cluster harness."""

import concurrent.futures
import hashlib
import os
import re
import secrets
import sys
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import psycopg
import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.activation_crypto import (
    VerificationUnavailable,
    create_password_hash,
    new_token,
    open_factor,
    seal_factor,
    token_digest,
    totp_counter,
    verify_password,
)
from backend.initial_admin_activation import (
    ActivationDatabase,
    ActivationTransactionError,
    ApprovedSubject,
    MFAActivation,
    PasswordActivation,
    PlatformActivation,
)

DB = "faceaccess_role_test"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class TestAdmission:
    permitted = True

    @contextmanager
    def reserve(self, operation, source, organization):
        yield self.permitted and source == "verified-fixture-source" and organization > 0


class TestIdentity:
    def __init__(self):
        self.evidence = {}
        self.delivery = {}
        self.fail_delivery = False

    def verify(self, purpose, evidence):
        if purpose not in ("activation_issue", "activation_hold") or evidence not in self.evidence:
            raise VerificationUnavailable("Unverified fixture evidence")
        return self.evidence[evidence]

    def deliver(self, subject, flow, challenge):
        if self.fail_delivery:
            raise VerificationUnavailable("Fixture delivery interrupted")
        require(flow not in self.delivery, "Challenge delivered twice")
        self.delivery[flow] = challenge


class TestCustody:
    def __init__(self):
        self.cipher = AESGCM(AESGCM.generate_key(bit_length=256))

    def wrap(self, data_key, context):
        nonce = secrets.token_bytes(12)
        return "isolated-fixture/v1", nonce + self.cipher.encrypt(nonce, data_key, context)

    def unwrap(self, key_ref, wrapped, context):
        require(key_ref == "isolated-fixture/v1", "Unexpected test key reference")
        return self.cipher.decrypt(wrapped[:12], wrapped[12:], context)


def run(port, admin):
    require(os.environ.get("PGHOST") == "127.0.0.1" and os.environ.get("PGPORT") == str(port)
            and 1024 < port <= 65535 and port != 5432 and bool(os.environ.get("PGPASSFILE")),
            "Activation tests require the disposable harness")
    require(admin.startswith("fa_test_"), "Unexpected disposable cluster owner")

    def connect(user):
        return psycopg.connect(
            host="127.0.0.1", port=port, dbname=DB, user=user, connect_timeout=5,
            application_name=f"activation_{user}",
        )

    def query(user, statement, args=()):
        with connect(user) as conn:
            cur = conn.execute(statement, args)
            return cur.fetchall() if cur.description else None

    version, managed = query(admin, "SELECT current_setting('server_version_num'), current_setting('data_directory')")[0]
    require(version == "170012" and "faceaccess-pg-test-" in managed, "Unexpected PostgreSQL test cluster")

    def denied_query(user, statement, args=()):
        try:
            query(user, statement, args)
        except psycopg.errors.InsufficientPrivilege:
            return
        raise AssertionError("Unexpected query privilege")

    def rejected_constraint(error_type, statement, args):
        try:
            query(admin, statement, args)
        except error_type:
            return
        raise AssertionError("Invalid activation data bypassed a database constraint")

    for service in ("platform", "password", "mfa"):
        login = f"fa_step43_{service}"
        denied_query(login, "SELECT secret_hash FROM faceaccess.user_credential")
        denied_query(login, "SELECT * FROM faceaccess_auth_internal.initial_admin_activation_flow")
        denied_query(login, "SELECT faceaccess.set_tenant_context(1)")
        denied_query(login, "SET ROLE faceaccess_activation_finalize_owner")
        denied_query(login, "CREATE TABLE faceaccess_api.unauthorized(id int)")
        denied_query(login, "SET ROLE faceaccess_activation_approval")
    denied_query("fa_rls_authentication", "SELECT faceaccess_api.claim_initial_admin_password(1, %s, %s)",
                 (uuid4(), secrets.token_bytes(32)))
    reserved = query(admin, """SELECT DISTINCT action FROM pg_policies p
        CROSS JOIN LATERAL regexp_matches(p.with_check, '(initial_admin_activat[a-z_]+)', 'g') AS actions(action)
        WHERE p.policyname = 'initial_activation_evidence_insert'""")
    require(len(reserved) == 10, "Reserved activation audit action list drifted")
    with connect("fa_rls_probe") as probe:
        probe.execute("SELECT faceaccess.set_tenant_context(1)")
        for ([action],) in reserved:
            try:
                with probe.transaction():
                    probe.execute("INSERT INTO faceaccess.audit_log"
                                  " (organization_id,actor_type,action,target_type,target_id,outcome,request_id)"
                                  " VALUES (1,'SYSTEM',%s,'app_user',1,'SUCCESS',%s)", (action, uuid4()))
            except psycopg.errors.InsufficientPrivilege:
                continue
            raise AssertionError("Generic audit writer could forge reserved activation evidence")

    with connect("fa_step43_platform") as reused:
        try:
            with reused.transaction():
                reused.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                reused.execute("SELECT code FROM faceaccess_api.get_initial_admin_activation_status(%s,%s)", (1, uuid4()))
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError("Activation ran inside a repeatable-read transaction")
        with reused.transaction():
            reused.execute("SELECT set_config('app.organization_id','1',true),"
                           " set_config('app.tenant_context_stamp',pg_current_xact_id()::text || ':1',true)")
            try:
                with reused.transaction():
                    reused.execute("SELECT code FROM faceaccess_api.get_initial_admin_activation_status(%s,%s)", (1, uuid4()))
            except psycopg.errors.InsufficientPrivilege:
                pass
            else:
                raise AssertionError("Activation accepted already stamped context")
        with reused.transaction():
            fresh = reused.execute("SELECT code FROM faceaccess_api.get_initial_admin_activation_status(%s,%s)",
                                   (1, uuid4())).fetchone()
            require(fresh == ("DENIED",), "Reused connection could not start a clean scoped transaction")

    def worker_db(service):
        return ActivationDatabase(lambda: connect(f"fa_step43_{service}"), service)

    pd, wd, md = map(worker_db, ("platform", "password", "mfa"))
    admission, identity, custody = TestAdmission(), TestIdentity(), TestCustody()
    platform = PlatformActivation(pd, admission, identity)
    password_worker = PasswordActivation(wd, admission)
    mfa = MFAActivation(md, admission, custody, lambda: True)
    source = "verified-fixture-source"
    password = "Synthetic " + uuid4().hex + " e\u0301"

    def provision():
        prov, approval, evidence = uuid4(), uuid4(), uuid4()
        org, user = query("fa_rls_provisioning", "SELECT * FROM faceaccess_api.provision_organization"
                          "(%s, %s, %s, %s, %s, %s, %s)",
                          ("Activation test", f"activation-{prov.hex}", "Synthetic", "Test", "Admin", "admin", prov))[0]
        query("fa_rls_provisioning", "SELECT faceaccess_api.authorize_initial_admin_enrollment(%s,%s,%s,%s)",
              (org, user, prov, approval))
        verifier = create_password_hash(password)
        query("fa_rls_authentication", "SELECT faceaccess_api.enroll_initial_admin_password(%s,%s,%s,%s,%s)",
              (org, user, prov, approval, verifier))
        bound = query(admin, "SELECT c.credential_id, a.metadata->'password_credential_id', a.metadata->>'password_input_profile'"
                      " FROM faceaccess.user_credential c JOIN faceaccess.audit_log a USING (organization_id)"
                      " WHERE a.action = 'initial_admin_password_enrolled' AND c.organization_id = %s", (org,))[0]
        require(bound[0] == bound[1] and bound[2] == "UTF8_NFC_V1", "Enrollment receipt not origin-bound")
        identity.evidence[evidence] = ApprovedSubject(org, user, prov, approval, evidence, uuid4(), uuid4())
        return identity.evidence[evidence], verifier

    def issued(subject):
        flow = platform.issue(subject.evidence)
        require(flow is not None, "Expected exact binding to issue")
        return flow, identity.delivery.pop(flow)

    def ready(subject):
        flow, challenge = issued(subject)
        handle = platform.redeem(source, subject.organization_id, flow, challenge)
        require(handle is not None, "Challenge redemption failed")
        advanced = password_worker.verify(source, subject.organization_id, flow, handle, password)
        require(advanced is not None and advanced != handle, "Password proof did not rotate handle")
        return flow, advanced

    subject, verifier = provision()
    org = subject.organization_id
    require(verify_password(verifier, password, "UTF8_NFC_V1"), "Real Argon2id verification failed")
    require(verify_password(verifier, password.replace("e\u0301", "\u00e9"), "UTF8_NFC_V1"),
            "NFC input profile failed")
    require(not verify_password(verifier, password, "UTF8_EXACT_V1"), "Exact legacy profile unexpectedly normalized")
    require(create_password_hash(password) != verifier, "Enrollment salt was reused")
    try:
        verify_password(verifier.replace("m=65536", "m=999999"), password, "UTF8_NFC_V1")
    except VerificationUnavailable:
        pass
    else:
        raise AssertionError("Unbounded KDF verifier accepted")
    try:
        platform.issue(uuid4())
    except VerificationUnavailable:
        pass
    else:
        raise AssertionError("Unknown platform proof accepted")

    duplicate_operators = uuid4()
    identity.evidence[duplicate_operators] = replace(
        subject, evidence=duplicate_operators, approving_operator=subject.proofing_operator
    )
    require(platform.issue(duplicate_operators) is None, "Duplicate platform operators accepted")
    flow, challenge = issued(subject)
    require(platform.issue(subject.evidence) is None, "Duplicate active flow accepted")
    require(platform.redeem(source, org + 10000, flow, challenge) is None, "Cross-tenant redemption succeeded")
    require(platform.redeem(source, org, flow, new_token()) is None, "Wrong challenge advanced")
    barrier = Barrier(2)

    def redeem():
        barrier.wait(5)
        return platform.redeem(source, org, flow, challenge)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = [pool.submit(redeem), pool.submit(redeem)]
        handles = [future.result() for future in results]
    require(sum(handle is not None for handle in handles) == 1, "Concurrent redemption did not converge")
    handle = next(value for value in handles if value is not None)
    require(platform.redeem(source, org, flow, challenge) is None, "Challenge replay succeeded")
    require(password_worker.verify(source, org, flow, handle, "wrong-password-fixture") is None,
            "Wrong password advanced")
    old_handle = handle
    handle = password_worker.verify(source, org, flow, handle, password)
    require(handle is not None and handle != old_handle, "Password verification or rotation failed")
    require(mfa.setup(source, org, flow, old_handle) is None, "Stale handle accepted by MFA")
    pending = mfa.setup(source, org, flow, handle)
    require(pending is not None and mfa.setup(source, org, flow, handle) is None, "MFA seed was not issued once")
    seed = pending.seed_base32
    # Select an incorrect syntactically valid code outside the two acceptable counters.
    otp = pyotp.TOTP(seed)
    counter = int(time.time()) // 30
    bad_code = next(f"{index:06d}" for index in range(6)
                    if f"{index:06d}" not in {otp.generate_otp(counter + offset) for offset in (-2, -1, 0, 1)})
    require(not mfa.verify(source, org, flow, handle, bad_code), "Wrong TOTP activated")
    barrier = Barrier(2)

    def activate():
        barrier.wait(5)
        return mfa.verify(source, org, flow, handle, otp.now())

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        workers = [pool.submit(activate), pool.submit(activate)]
        require(sum(future.result() for future in workers) == 1, "Concurrent TOTP did not activate exactly once")
    require(not mfa.verify(source, org, flow, handle, otp.now()), "Activated counter was replayed")
    status = pd.call("get_initial_admin_activation_status", org, flow)
    require(status["state"] == "ACTIVATED" and status["secret_hash"] is None
            and status["mfa_secret_encrypted"] is None and status["claim_id"] is None, "Status leaked proof data")
    require(not platform.hold(subject.evidence, uuid4()), "Hold reversed activation")
    require(pd.call("close_initial_admin_activation", org, flow, status["version"],
                    "OPERATOR_CANCEL", uuid4(), uuid4())["code"] == "DENIED", "Cancel reversed activation")
    state = query(admin, "SELECT u.is_active, c.mfa_last_counter, c.mfa_enrolled_at = c.last_used_at, c.expires_at,"
                  " (SELECT count(*) FROM faceaccess.auth_session WHERE organization_id = %s),"
                  " (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id = %s AND action = 'initial_admin_activated')"
                  " FROM faceaccess.app_user u JOIN faceaccess.user_credential c USING (organization_id, user_id)"
                  " WHERE u.organization_id = %s AND c.credential_type = 'TOTP'", (org, org, org))[0]
    require(state[0] and state[1] is not None and state[2:] == (True, None, 0, 1), "Atomic activation result invalid")
    require(md.call("revoke_closed_pending_totp", org, flow)["code"] == "DENIED", "Verified factor can be revoked")
    rejected_constraint(psycopg.errors.ForeignKeyViolation,
                        "DELETE FROM faceaccess.user_credential WHERE organization_id = %s AND credential_type = 'PASSWORD'",
                        (org,))
    rejected_constraint(psycopg.errors.ForeignKeyViolation,
                        "DELETE FROM faceaccess.audit_log WHERE organization_id = %s AND action = 'organization_provisioned'",
                        (org,))
    rejected_constraint(psycopg.errors.CheckViolation,
                        "UPDATE faceaccess.user_credential SET secret_hash = 'invalid fixture'"
                        " WHERE organization_id = %s AND credential_type = 'PASSWORD'", (org,))
    rejected_constraint(psycopg.errors.CheckViolation,
                        "UPDATE faceaccess.user_credential SET mfa_last_counter = mfa_last_counter - 1"
                        " WHERE organization_id = %s AND credential_type = 'TOTP'", (org,))

    held, _ = provision()
    hold = uuid4()
    require(platform.hold(held.evidence, hold), "Subject hold without flow failed")
    require(pd.call("get_initial_admin_activation_hold_status", held.organization_id, held.user_id, hold)["code"] == "HELD",
            "Exact hold cannot be reconciled")
    require(platform.issue(held.evidence) is None, "Held subject issued a flow")

    throttled, _ = provision()
    limited_flow, limited_challenge = issued(throttled)
    limited_org = throttled.organization_id
    limited_handle = platform.redeem(source, limited_org, limited_flow, limited_challenge)
    require(limited_handle is not None, "Rate limit fixture failed")
    for _ in range(5):
        require(password_worker.verify(source, limited_org, limited_flow, limited_handle, "incorrect fixture") is None,
                "Bad password passed rate limit fixture")
    locked = query(admin, "SELECT failed_attempts, locked_until FROM faceaccess.user_credential"
                   " WHERE organization_id = %s AND credential_type = 'PASSWORD'", (limited_org,))[0]
    require(locked[0] == 5 and locked[1] is not None, "Real password failures did not charge the durable lock")
    require(pd.call("get_initial_admin_activation_status", limited_org, limited_flow)["close_reason"] == "ATTEMPT_LIMIT",
            "Password attempt exhaustion did not close the flow")
    require(password_worker.verify(source, limited_org, limited_flow, limited_handle, password) is None,
            "Locked closed flow accepted the original password")
    require(query(admin, "SELECT failed_attempts, locked_until FROM faceaccess.user_credential"
                  " WHERE organization_id = %s AND credential_type = 'PASSWORD'", (limited_org,))[0] == locked,
            "Denied replay extended or reset the credential lock")

    limited, _ = provision()
    limited_org = limited.organization_id
    first_flow, _ = issued(limited)
    for _ in range(4):
        require(platform.redeem(source, limited_org, first_flow, new_token()) is None, "Bad challenge advanced")
    require(pd.call("close_initial_admin_activation", limited_org, first_flow, 4,
                    "OPERATOR_CANCEL", uuid4(), uuid4())["code"] == "CLOSED", "Challenge budget fixture could not close")
    second_flow, _ = issued(limited)
    require(platform.redeem(source, limited_org, second_flow, new_token()) is None, "Bad challenge advanced new flow")
    limited_state = pd.call("get_initial_admin_activation_status", limited_org, second_flow)
    require(limited_state["close_reason"] == "ATTEMPT_LIMIT", "Challenge reissue reset the subject budget")
    third_flow, third_challenge = issued(limited)
    require(platform.redeem(source, limited_org, third_flow, third_challenge) is None, "Exhausted subject redeemed challenge")
    require(pd.call("close_initial_admin_activation", limited_org, third_flow, 0,
                    "OPERATOR_CANCEL", uuid4(), uuid4())["code"] == "CLOSED", "Third flow could not close")
    require(platform.issue(limited.evidence) is None, "Subject exceeded three issued flows per hour")

    cancelled, _ = provision()
    cancel_org = cancelled.organization_id
    closed_flow, closed_handle = ready(cancelled)
    require(mfa.setup(source, cancel_org, closed_flow, closed_handle) is not None, "Setup before cancellation failed")
    digest = token_digest(b"FA_ACT_HANDLE_V1", cancel_org, closed_flow, closed_handle)
    claim = md.call("claim_initial_admin_totp_verification", cancel_org, closed_flow, digest)
    require(claim["code"] == "CLAIMED", "Expected committed TOTP claim")
    def delayed_result():
        return md.call("confirm_totp_and_activate_initial_admin", cancel_org, closed_flow, digest,
                       claim["version"], claim["claim_id"], claim["factor_credential_id"], claim["mfa_factor_id"],
                       hashlib.sha256(claim["mfa_secret_encrypted"]).digest(), claim["mfa_key_ref"],
                       int(claim["server_time"].timestamp()) // 30)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        with connect("fa_step43_platform") as platform_connection:
            closed = platform_connection.execute(
                "SELECT code FROM faceaccess_api.close_initial_admin_activation(%s,%s,%s,%s,%s,%s)",
                (cancel_org, closed_flow, claim["version"], "OPERATOR_CANCEL", uuid4(), uuid4()),
            ).fetchone()
            require(closed == ("CLOSED",), "Platform cancellation failed")
            waiting_result = pool.submit(delayed_result)
            until = time.monotonic() + 3
            while time.monotonic() < until:
                wait_observed = query(admin, "SELECT EXISTS (SELECT FROM pg_stat_activity"
                                      " WHERE application_name = 'activation_fa_step43_mfa' AND wait_event = 'advisory')")[0][0]
                if wait_observed:
                    break
                time.sleep(0.025)
            require(wait_observed, "Verifier did not wait for concurrent cancellation's tenant lock")
        result = waiting_result.result()
    require(result["code"] == "DENIED", "Delayed verifier overrode cancellation")
    require(platform.issue(cancelled.evidence) is None, "Reissue bypassed pending factor cleanup")
    require(md.call("revoke_closed_pending_totp", cancel_org, closed_flow)["code"] == "REVOKED", "Cleanup failed")
    require(md.call("revoke_closed_pending_totp", cancel_org, closed_flow)["code"] == "ALREADY_REVOKED", "Cleanup replay changed state")
    next_flow, _ = issued(cancelled)
    require(next_flow != closed_flow, "Reissue reused a flow")
    require(platform.hold(cancelled.evidence, uuid4()), "Hold with current flow failed")
    require(pd.call("get_initial_admin_activation_status", cancel_org, next_flow)["close_reason"] == "PLATFORM_HOLD",
            "Hold did not close active flow")

    legacy_rows = query(admin, "SELECT a.organization_id, a.target_id, provision.request_id, a.request_id"
                        " FROM faceaccess.audit_log a JOIN faceaccess.audit_log provision USING (organization_id)"
                        " WHERE a.action = 'initial_admin_password_enrolled' AND NOT a.metadata ? 'password_credential_id'"
                        " AND provision.action = 'organization_provisioned' AND NOT provision.metadata ? 'administrator_user_id'")
    require(len(legacy_rows) == 1, "Missing genuine pre-upgrade 0007 and 0008 receipts")
    old_org, old_user, old_provision, old_enrollment = legacy_rows[0]
    old_evidence, old_proofing, old_approving = uuid4(), uuid4(), uuid4()
    old_subject = ApprovedSubject(old_org, old_user, old_provision, old_enrollment, old_evidence, old_proofing, old_approving)
    identity.evidence[old_evidence] = old_subject
    require(platform.issue(old_evidence) is None, "Legacy flow inferred provenance")
    identity.evidence[old_evidence] = replace(old_subject, legacy_ref=uuid4(), legacy_profile="UTF8_EXACT_V1")
    old_flow, _ = issued(old_subject)
    require(pd.call("close_initial_admin_activation", old_org, old_flow, 0,
                    "OPERATOR_CANCEL", old_approving, old_evidence)["code"] == "CLOSED", "Legacy flow could not close")
    identity.evidence[old_evidence] = replace(old_subject, legacy_ref=uuid4(), legacy_profile="UTF8_NFC_V1")
    require(platform.issue(old_evidence) is None, "Legacy original credential provenance was rebound")

    interrupted, _ = provision()
    rollback_flow, rollback_handle = ready(interrupted)
    rollback_org = interrupted.organization_id
    pending = mfa.setup(source, rollback_org, rollback_flow, rollback_handle)
    require(pending is not None, "Rollback fixture did not store factor")
    query(admin, """CREATE FUNCTION faceaccess.test_activation_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN
                        IF NEW.action = 'initial_admin_activated' THEN RAISE EXCEPTION 'Synthetic audit failure'; END IF;
                        RETURN NEW;
                    END; $$""")
    query(admin, """CREATE TRIGGER test_activation_audit_failure BEFORE INSERT ON faceaccess.audit_log
                    FOR EACH ROW EXECUTE FUNCTION faceaccess.test_activation_audit_failure()""")
    try:
        mfa.verify(source, rollback_org, rollback_flow, rollback_handle, pyotp.TOTP(pending.seed_base32).now())
    except ActivationTransactionError as error:
        require(error.sqlstate == "P0001", "Confirmation failed before the injected final audit error")
        require(error.correlation_id == rollback_flow, "Unknown commit lost its exact reconciliation ID")
    else:
        raise AssertionError("Expected atomic audit failure")
    state = query(admin, "SELECT u.is_active, c.mfa_last_counter, f.state, f.claim_id IS NOT NULL"
                  " FROM faceaccess.app_user u JOIN faceaccess.user_credential c USING (organization_id, user_id)"
                  " JOIN faceaccess_auth_internal.initial_admin_activation_flow f USING (organization_id, user_id)"
                  " WHERE u.organization_id = %s AND c.credential_type = 'TOTP'", (rollback_org,))[0]
    require(state == (False, None, "TOTP_PENDING", True), "Activation did not roll back atomically")
    query(admin, "DROP TRIGGER test_activation_audit_failure ON faceaccess.audit_log")
    query(admin, "DROP FUNCTION faceaccess.test_activation_audit_failure()")
    require(not mfa.verify(source, rollback_org, rollback_flow, rollback_handle,
                           pyotp.TOTP(pending.seed_base32).now()), "Interrupted claim could be taken over")

    undelivered, _ = provision()
    identity.fail_delivery = True
    try:
        platform.issue(undelivered.evidence)
    except VerificationUnavailable:
        pass
    else:
        raise AssertionError("Uncertain delivery reported success")
    identity.fail_delivery = False
    require(query(admin, "SELECT state, close_reason FROM faceaccess_auth_internal.initial_admin_activation_flow"
                  " WHERE organization_id = %s", (undelivered.organization_id,)) == [("CANCELLED", "HANDOFF_LOST")],
            "Uncertain challenge handoff left a live flow")

    org_bound, user_bound, factor_bound = 1, 2, uuid4()
    raw, envelope, key_ref = seal_factor(custody, org_bound, user_bound, factor_bound)
    require(open_factor(custody, org_bound, user_bound, factor_bound, envelope, key_ref) == raw,
            "AES-GCM factor did not round trip")
    for wrong_org, wrong_user, wrong_factor, changed in (
        (2, 2, factor_bound, envelope), (1, 3, factor_bound, envelope), (1, 2, uuid4(), envelope),
        (1, 2, factor_bound, envelope[:18] + bytes([envelope[18] ^ 1]) + envelope[19:]),
        (1, 2, factor_bound, b"\x02" + envelope[1:]),
    ):
        try:
            open_factor(custody, wrong_org, wrong_user, wrong_factor, changed, key_ref)
        except VerificationUnavailable:
            continue
        raise AssertionError("Invalid MFA encryption context or envelope accepted")
    require(totp_counter(b"12345678901234567890", "287082", 59) == 1, "RFC 6238 SHA-1 fixture failed")

    claim_wait, claim_version = query(
        admin, "SELECT extract(epoch FROM claim_expires_at - clock_timestamp()), version"
        " FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id = %s AND flow_id = %s",
        (rollback_org, rollback_flow),
    )[0]
    require(claim_wait <= 30, "Claim expiry was extended")
    time.sleep(max(0, float(claim_wait)) + 0.1)
    require(not mfa.verify(source, rollback_org, rollback_flow, rollback_handle,
                           pyotp.TOTP(pending.seed_base32).now()), "Expired claim could be taken over")
    expired = pd.call("close_initial_admin_activation", rollback_org, rollback_flow, claim_version,
                      "CLAIM_TIMEOUT", None, None)
    require(expired["state"] == "EXPIRED", "Actual claim deadline could not terminalize the flow")
    require(md.call("revoke_closed_pending_totp", rollback_org, rollback_flow)["code"] == "REVOKED",
            "Timed-out pending factor cleanup failed")
    issued(interrupted)
    print("Activation catalog, worker isolation, genuine Argon2id/TOTP, cancellation, hold, replay, expiry, and atomic rollback passed.")


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        # Report test location without emitting secrets, connection details or SQL bind values.
        import traceback

        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"Step 43 test assertion: {error}", file=sys.stderr)
        elif isinstance(error, (psycopg.Error, ActivationTransactionError)):
            print(f"Step 43 database test failed with SQLSTATE {error.sqlstate}", file=sys.stderr)
            if isinstance(error, psycopg.Error) and re.fullmatch(
                r"permission denied for (function|schema|table) [a-z0-9_.]+", error.diag.message_primary or ""
            ):
                print(error.diag.message_primary, file=sys.stderr)
        else:
            print(f"Step 43 test failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
