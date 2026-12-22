"""Focused A12 lifecycle and protected-evidence checks on the disposable harness."""

import sys
import traceback
from datetime import timedelta
from uuid import uuid4

import psycopg
from psycopg import sql

from activation_concurrency import (
    Fixture, Flow, Operation, api, close_flow, confirm, connect, hold, issue,
    require, verification_claim, verify_target_environment,
)


PROBE = "fa_step43_retention"


def held_status(f, flow, hold_id, expected="HELD", *, user=None):
    return f.committed(Operation(
        "platform", "get_initial_admin_activation_hold_status",
        (flow.subject.org, flow.subject.user if user is None else user, hold_id), expected,
    ))


def cleanup(flow, expected):
    return Operation("mfa", "revoke_closed_pending_totp", flow.location, expected)


def deadline(flow, version, expected):
    return Operation(
        "platform", "close_initial_admin_activation", (*flow.location, version, "DEADLINE", None, None), expected
    )


def check_hold_without_flow(f):
    subject = f.provision("A12 hold without flow")
    flow = Flow(subject)
    op = hold(flow)
    f.committed(op)
    hold_id = op.arguments[4]
    status = held_status(f, flow, hold_id)
    require(status["hold_id"] == hold_id and status["occurred_at"] is not None and f.flow_count(subject) == 0,
            "A12 standalone hold is not durable")
    held_status(f, flow, uuid4(), "DENIED")
    held_status(f, flow, hold_id, "DENIED", user=subject.user+100000)
    f.committed(hold(flow, "DENIED"))
    f.committed(issue(Flow(subject), "DENIED"))
    require(f.one("SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s"
                  " AND action='initial_admin_activation_held'", (subject.org,))["n"] == 1,
            "A12 hold replay created duplicate evidence")
    print("A12 passed: durable standalone hold, exact status and repeated issuance denial", flush=True)
    return subject


def check_held_factor(f):
    subject = f.provision("A12 held factor")
    flow = Flow(subject)
    f.committed(issue(flow))
    factor_uuid, _ = f.pending_factor(flow)
    claim = f.committed(verification_claim(flow))
    f.committed(cleanup(flow, "DENIED"))
    f.committed(cleanup(Flow(subject), "DENIED"))
    op = hold(flow)
    f.committed(op)
    held = f.flow(flow)
    require(held["state"] == "CANCELLED" and held["close_reason"] == "PLATFORM_HOLD"
            and held["handle_digest"] is None and held["claim_id"] is None
            and f.factor(flow)["revoked_at"] is None, "A12 hold did not close the flow independently of cleanup")
    held_status(f, flow, op.arguments[4])
    f.committed(confirm(flow, claim, factor_uuid, f.counter(), "DENIED"))
    f.committed(verification_claim(flow, "DENIED"))
    f.committed(issue(Flow(subject), "DENIED"))
    # Cleanup another tenant locator cannot reach the actual pending factor.
    wrong = Flow(f.provision("A12 unrelated cleanup tenant"), id=flow.id)
    f.committed(cleanup(wrong, "DENIED"))
    require(f.factor(flow)["revoked_at"] is None, "A12 wrong tenant or denied result changed pending factor")
    f.committed(cleanup(flow, "REVOKED"))
    revoked = f.factor(flow)
    f.committed(cleanup(flow, "ALREADY_REVOKED"))
    f.committed(issue(Flow(subject), "DENIED"))
    require(f.factor(flow) == revoked and revoked["revoked_at"] is not None
            and revoked["mfa_enrolled_at"] is None and revoked["mfa_last_counter"] is None
            and f.audit_count(flow, "initial_admin_activation_factor_revoked") == 1
            and f.audit_count(flow, "initial_admin_activated") == 0 and f.flow(flow) == held,
            "A12 cleanup replay altered factor, receipt or terminal flow")
    print("A12 passed: held factor unusable before cleanup, exact one-time revoke, hold survives cleanup", flush=True)
    return subject, flow


def check_cancel_and_expiration(f):
    subject = f.provision("A12 deadline")
    flow = Flow(subject)
    f.committed(issue(flow))
    pending = f.flow(flow)
    f.committed(deadline(flow, pending["version"], "DENIED"))
    f.committed(close_flow(flow, pending["version"], "CLAIM_TIMEOUT", "DENIED"))
    f.committed(Operation("platform", "close_initial_admin_activation",
                          (*flow.location, pending["version"], "OPERATOR_CANCEL", None, None), "DENIED"))
    require(f.flow(flow) == pending, "A12 premature deadline or unapproved closure modified flow")
    f.committed(close_flow(flow, pending["version"]))
    f.committed(cleanup(flow, "NO_FACTOR"))
    f.committed(cleanup(flow, "NO_FACTOR"))
    require(f.audit_count(flow, "initial_admin_activation_factor_revoked") == 0,
            "A12 no-factor cleanup wrote a false revocation receipt")

    expired = Flow(subject)
    f.committed(issue(expired))
    factor_uuid, _ = f.pending_factor(expired)
    claim = f.committed(verification_claim(expired))
    # Preserve the original interval but age the synthetic row past its actual
    # cutoff. A10 already waited out a real claim deadline without clock changes.
    aged = f.flow(expired)
    now = f.one("SELECT clock_timestamp() AS now")["now"]
    aged["expires_at"] = now-timedelta(seconds=1)
    aged["created_at"] = aged["expires_at"]-timedelta(minutes=10)
    aged["identity_verified_at"] = aged["created_at"]+timedelta(minutes=1)
    aged["password_verified_at"] = aged["created_at"]+timedelta(minutes=2)
    aged["password_valid_until"] = aged["created_at"]+timedelta(minutes=7)
    aged["claim_expires_at"] = aged["password_verified_at"]+timedelta(seconds=30)
    with connect(f.port, f.inspector.info.user, "a12_age_fixture") as conn:
        conn.execute("DELETE FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE flow_id=%s", (expired.id,))
        query = sql.SQL("INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow ({}) VALUES ({})").format(
            sql.SQL(",").join(map(sql.Identifier, aged)), sql.SQL(",").join(sql.Placeholder() for _ in aged))
        conn.execute(query, tuple(aged.values()))
        conn.execute("UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,'{expires_at}',to_jsonb(%s::timestamptz))"
                     " WHERE organization_id=%s AND request_id=%s AND action='initial_admin_activation_issued'",
                     (aged["expires_at"], *expired.location))
    f.committed(deadline(expired, aged["version"], "CLOSED"))
    terminal = f.flow(expired)
    require(terminal["state"] == "EXPIRED" and terminal["close_reason"] == "DEADLINE"
            and terminal["claim_id"] is None and terminal["handle_digest"] is None
            and f.factor(expired)["revoked_at"] is None, "A12 elapsed flow deadline failed to terminalize")
    f.committed(confirm(expired, claim, factor_uuid, f.counter(), "DENIED"))
    f.committed(issue(Flow(subject), "DENIED"))
    f.committed(cleanup(expired, "REVOKED"))
    f.committed(issue(Flow(subject)))
    print("A12 passed: premature close denial, manual no-factor closure, elapsed deadline and cleanup-gated reissue", flush=True)
    return subject, expired


def check_verified_factor(f):
    subject = f.provision("A12 verified factor")
    flow = Flow(subject)
    f.committed(issue(flow))
    factor_uuid, _ = f.pending_factor(flow)
    claim = f.committed(verification_claim(flow))
    counter = f.counter()
    f.committed(confirm(flow, claim, factor_uuid, counter))
    original = f.factor(flow)
    f.committed(cleanup(flow, "DENIED"))
    # Defensive fixture: even a terminal cancelled record referencing a verified
    # credential must not allow the cleanup owner to revoke it.
    synthetic_id = uuid4()
    row = f.flow(flow)
    row.update(flow_id=synthetic_id, state="CANCELLED", close_reason="OPERATOR_CANCEL")
    with connect(f.port, f.inspector.info.user, "a12_terminal_fixture") as conn:
        query = sql.SQL("INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow ({}) VALUES ({})").format(
            sql.SQL(",").join(map(sql.Identifier, row)), sql.SQL(",").join(sql.Placeholder() for _ in row))
        conn.execute(query, tuple(row.values()))
    synthetic = Flow(subject, id=synthetic_id)
    f.committed(cleanup(synthetic, "DENIED"))
    require(f.factor(flow) == original and f.audit_count(synthetic, "initial_admin_activation_factor_revoked") == 0,
            "A12 terminal cleanup revoked verified factor")
    print("A12 passed: verified TOTP cannot be revoked even through inconsistent terminal fixture", flush=True)
    return subject


def verify_evidence_protection(f, subjects):
    admin = f.inspector
    # Deliberately grant the isolated retention probe broad fixture-only operations.
    # Existing restrictive RLS must still protect original and activation evidence.
    admin.execute("GRANT USAGE ON SCHEMA faceaccess TO fa_step43_retention")
    admin.execute("GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint) TO fa_step43_retention")
    admin.execute("GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.valid_activation_audit(text,jsonb) TO fa_step43_retention")
    admin.execute("GRANT SELECT,UPDATE,DELETE ON faceaccess.audit_log TO fa_step43_retention")
    admin.execute("CREATE POLICY test_a12_probe_select ON faceaccess.audit_log FOR SELECT TO fa_step43_retention USING (true)")
    admin.execute("CREATE POLICY test_a12_probe_update ON faceaccess.audit_log FOR UPDATE TO fa_step43_retention USING (true) WITH CHECK (true)")
    admin.execute("CREATE POLICY test_a12_probe_delete ON faceaccess.audit_log FOR DELETE TO fa_step43_retention USING (true)")
    try:
        for subject in subjects:
            control = admin.execute(
                "INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,outcome)"
                " VALUES(%s,'SYSTEM','test_a12_generic','fixture','SUCCESS') RETURNING audit_log_id",
                (subject.org,)).fetchone()["audit_log_id"]
            query = ("SELECT to_jsonb(a) AS row FROM faceaccess.audit_log a WHERE organization_id=%s"
                     " AND audit_log_id<>%s ORDER BY audit_log_id")
            original = f.admin_rows(query, (subject.org, control))
            with connect(f.port, PROBE, "a12_retention_probe") as conn:
                identity = conn.execute("SELECT session_user,current_user").fetchone()
                require(identity["session_user"] == PROBE == identity["current_user"], "A12 expected authenticated retention probe")
                conn.execute("SELECT faceaccess.set_tenant_context(%s)", (subject.org,))
                visible = conn.execute(query, (subject.org, control)).fetchall()
                require(visible == original and len(visible) >= 4, "A12 probe could not read genuine protected evidence")
                require(conn.execute("UPDATE faceaccess.audit_log SET metadata=jsonb_build_object('fixture',true)"
                                     " WHERE audit_log_id=%s AND organization_id=%s", (control,subject.org)).rowcount == 1,
                        "A12 generic update control did not work")
                require(conn.execute("UPDATE faceaccess.audit_log SET metadata=jsonb_build_object('modified',true)"
                                     " WHERE organization_id=%s AND audit_log_id<>%s", (subject.org,control)).rowcount == 0,
                        "A12 protected evidence update succeeded")
                require(conn.execute("DELETE FROM faceaccess.audit_log WHERE organization_id=%s AND audit_log_id<>%s",
                                     (subject.org,control)).rowcount == 0, "A12 protected evidence deletion succeeded")
                require(conn.execute("DELETE FROM faceaccess.audit_log WHERE organization_id=%s AND audit_log_id=%s",
                                     (subject.org,control)).rowcount == 1, "A12 generic delete control did not work")
                conn.rollback()
            require(f.admin_rows(query, (subject.org,control)) == original, "A12 protected history changed")
        print("A12 passed: real generic writer cannot modify/delete original, activation or hold evidence", flush=True)
    finally:
        for name in ("select","update","delete"):
            admin.execute(sql.SQL("DROP POLICY {} ON faceaccess.audit_log").format(sql.Identifier("test_a12_probe_"+name)))
        admin.execute("REVOKE SELECT,UPDATE,DELETE ON faceaccess.audit_log FROM fa_step43_retention")
        admin.execute("REVOKE EXECUTE ON FUNCTION faceaccess_auth_internal.valid_activation_audit(text,jsonb) FROM fa_step43_retention")
        admin.execute("REVOKE EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint) FROM fa_step43_retention")
        admin.execute("REVOKE USAGE ON SCHEMA faceaccess FROM fa_step43_retention")


def verify_fk_restrictions(f, flow):
    row = f.flow(flow)
    for table, column, value in (
        ("user_credential", "credential_id", row["password_credential_id"]),
        ("user_credential", "credential_id", row["factor_credential_id"]),
        ("audit_log", "audit_log_id", row["provisioning_audit_id"]),
        ("audit_log", "audit_log_id", row["password_enrollment_audit_id"]),
    ):
        try:
            with connect(f.port, f.inspector.info.user, "a12_fk_probe") as conn:
                query = sql.SQL("DELETE FROM faceaccess.{} WHERE organization_id=%s AND {}=%s").format(
                    sql.Identifier(table), sql.Identifier(column))
                conn.execute(query, (flow.subject.org, value))
                raise AssertionError("A12 retained terminal flow permitted referenced parent deletion")
        except psycopg.errors.ForeignKeyViolation:
            pass
    print("A12 passed: genuine retained terminal flow restricts original credential, factor and receipt deletion", flush=True)


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable cluster owner")
    with connect(port, admin, "a12_observer", autocommit=True) as inspector:
        target = inspector.execute(
            "SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data,"
            " inet_server_port() AS port,current_database() AS db"
        ).fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"]
                and target["port"] == port and target["db"] == "faceaccess_role_test", "A12 unexpected isolated target")
        f = Fixture(port, inspector)
        f.check_logins()
        standalone = check_hold_without_flow(f)
        held, held_flow = check_held_factor(f)
        expired, expired_flow = check_cancel_and_expiration(f)
        activated = check_verified_factor(f)
        verify_evidence_protection(f, (standalone, held, expired, activated))
        verify_fk_restrictions(f, held_flow)
        verify_fk_restrictions(f, expired_flow)
        print("A12 passed: durable holds, terminal cleanup, protected evidence and historical foreign keys.", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"A12 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"A12 database operation failed with SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"A12 test failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
