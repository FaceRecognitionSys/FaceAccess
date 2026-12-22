"""Focused A13 privileged audit and credential isolation tests."""
import sys
import traceback
from contextlib import contextmanager
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from activation_concurrency import (
    Fixture, Flow, Operation, SERVICE_LOGINS, Subject, confirm, connect,
    hold, issue, require, verification_claim, verify_target_environment,
)

PREFIX = "initial_admin_activation_"
OWNERS = {name: "faceaccess_activation_" + name + "_owner"
          for name in ("approval", "password_lookup", "password_result", "totp", "finalize", "eligibility")}
# Independently specified receipt keys and permitted authority.
CONTRACT = {
    PREFIX + "issued": ("approval", "role_id:n provisioning_audit_id:n password_enrollment_audit_id:n password_credential_id:n binding_mode:s password_input_profile:s legacy_provenance_ref:u? identity_evidence_ref:u proofing_operator_ref:u approving_operator_ref:u expires_at:t"),
    PREFIX + "identity_verified": ("approval", "version:i"),
    PREFIX + "claimed": ("password_lookup totp", "version:i claim_id:u claim_kind:s"),
    PREFIX + "password_verified": ("password_result", "version:i claim_id:u password_credential_id:n"),
    PREFIX + "totp_started": ("totp", "version:i claim_id:u factor_credential_id:n mfa_factor_id:u"),
    PREFIX + "failed": ("approval password_result totp finalize", "version:i phase:s reason:s claim_id:u?"),
    PREFIX + "closed": ("approval password_result totp", "version:i state:s reason:s operator_ref:u? evidence_ref:u?"),
    PREFIX + "held": ("approval", "provisioning_audit_id:n password_enrollment_audit_id:n identity_evidence_ref:u proofing_operator_ref:u approving_operator_ref:u"),
    PREFIX + "factor_revoked": ("totp", "factor_credential_id:n mfa_factor_id:u reason:s"),
    "initial_admin_activated": ("finalize", "version:i claim_id:u password_credential_id:n factor_credential_id:n mfa_factor_id:u accepted_counter:i provisioning_audit_id:n password_enrollment_audit_id:n"),
}


@contextmanager
def owner_transaction(f, owner, org):
    # Only the disposable cluster owner can SET ROLE to a non-login definer.
    # Current user is the tested owner; no role membership or grant is added.
    with connect(f.port, f.inspector.info.user, "a13_owner_probe") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(OWNERS[owner])))
        require(conn.execute("SELECT current_user AS name").fetchone()["name"] == OWNERS[owner],
                "A13 probe did not assume exact definer")
        yield conn
        conn.rollback()


def reject(conn, query, args, state):
    try:
        with conn.transaction():
            conn.execute(query, args)
    except psycopg.Error as error:
        require(error.sqlstate == state, f"A13 expected SQLSTATE {state}, got {error.sqlstate}")
    else:
        raise AssertionError(f"A13 forbidden operation succeeded; expected SQLSTATE {state}")


def generate_receipts(f):
    active = Flow(f.provision("A13 activated"))
    f.committed(issue(active))
    factor, _ = f.pending_factor(active)
    claim = f.committed(verification_claim(active))
    f.committed(confirm(active, claim, factor, f.counter()))
    pending = Flow(f.provision("A13 pending"))
    f.committed(issue(pending))
    f.committed(Operation("platform", "redeem_initial_admin_activation",
                          (*pending.location, bytes(32), pending.handle), "DENIED"))
    f.pending_factor(pending)
    held = Flow(f.provision("A13 held"))
    f.committed(issue(held))
    f.pending_factor(held)
    f.committed(hold(held))
    f.committed(Operation("mfa", "revoke_closed_pending_totp", held.location, "REVOKED"))
    rows = f.admin_rows("SELECT * FROM faceaccess.audit_log WHERE action=ANY(%s)"
                        " AND organization_id=ANY(%s) ORDER BY audit_log_id",
                        (list(CONTRACT), [active.subject.org, pending.subject.org, held.subject.org]))
    require({r["action"] for r in rows} == set(CONTRACT), "A13 missing genuine receipt action")
    return active, pending, held, rows


INSERT = ("INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,"
          "outcome,request_id,metadata) VALUES(%s,'SYSTEM',%s,'app_user',%s,%s,%s,%s)")


def insert_args(subject, row, principal, *, metadata=None, request=None):
    payload = dict(row["metadata"] if metadata is None else metadata)
    payload["database_principal"] = principal
    return (subject.org, row["action"], subject.user, row["outcome"], request or uuid4(), Jsonb(payload))


def check_metadata_and_owners(f, rows, spare):
    templates = {}
    for row in rows:
        action, metadata = row["action"], row["metadata"]
        fields = dict(item.split(":") for item in CONTRACT[action][1].split())
        require(set(metadata) == set(fields) | {"database_principal"}, "A13 audit metadata contains unexpected keys")
        expected_login = {
            "approval": "platform", "password_lookup": "password", "password_result": "password",
            "totp": "mfa", "finalize": "mfa",
        }
        if action == PREFIX + "claimed":
            allowed = ["password_lookup" if metadata["claim_kind"] == "PASSWORD" else "totp"]
        elif action == PREFIX + "failed":
            allowed = [{"CHALLENGE": "approval", "PASSWORD": "password_result", "TOTP_SETUP": "totp",
                        "TOTP_VERIFY": "totp", "FINALIZE": "finalize"}[metadata["phase"]]]
        else:
            allowed = CONTRACT[action][0].split()
        require(metadata["database_principal"] in {SERVICE_LOGINS[expected_login[a]] for a in allowed},
                "A13 receipt attributed to wrong authenticated service")
        require(row["actor_type"] == "SYSTEM" and row["actor_user_id"] is None and row["ip_address"] is None
                and row["target_type"] == "app_user" and row["request_id"] is not None,
                "A13 receipt actor/correlation shape invalid")
        templates.setdefault(action, row)

    # All allowed and disallowed action/phase combinations use rollback-only
    # valid synthetic receipts, with current_user set to the actual definer.
    probes = list(templates.values())
    base = templates[PREFIX + "claimed"]
    for kind in ("PASSWORD", "TOTP_SETUP", "TOTP_VERIFY"):
        probes.append(dict(base, metadata=dict(base["metadata"], claim_kind=kind)))
    base = templates[PREFIX + "failed"]
    for phase, reason in (("CHALLENGE", "BAD_CHALLENGE"), ("PASSWORD", "BAD_PASSWORD"),
                          ("TOTP_SETUP", "VERIFIER_UNAVAILABLE"), ("TOTP_VERIFY", "BAD_TOTP"),
                          ("FINALIZE", "STALE_OR_INELIGIBLE")):
        probes.append(dict(base, metadata=dict(base["metadata"], phase=phase, reason=reason)))
    principal = f.inspector.info.user
    columns = set("organization_id actor_type action target_type target_id outcome occurred_at request_id metadata".split())
    for owner in OWNERS:
        grants = f.admin_rows(
            "SELECT attname,has_column_privilege(%s,'faceaccess.audit_log',attname,'INSERT') AS allowed"
            " FROM pg_attribute WHERE attrelid='faceaccess.audit_log'::regclass AND attnum>0 AND NOT attisdropped",
            (OWNERS[owner],))
        require({g["attname"] for g in grants if g["allowed"]} == (set() if owner == "eligibility" else columns),
                "A13 unexpected audit INSERT column grant")
        for operation in ("UPDATE", "DELETE"):
            require(not f.one("SELECT has_table_privilege(%s,'faceaccess.audit_log',%s) AS allowed",
                              (OWNERS[owner], operation))["allowed"], "A13 audit owner has mutation privilege")
    for row in probes:
        action, md = row["action"], row["metadata"]
        allowed = CONTRACT[action][0].split()
        if action == PREFIX + "claimed":
            allowed = ["password_lookup" if md["claim_kind"] == "PASSWORD" else "totp"]
        if action == PREFIX + "failed":
            allowed = [{"CHALLENGE": "approval", "PASSWORD": "password_result", "TOTP_SETUP": "totp",
                        "TOTP_VERIFY": "totp", "FINALIZE": "finalize"}[md["phase"]]]
        for owner in OWNERS:
            with owner_transaction(f, owner, spare.org) as conn:
                args = insert_args(spare, row, principal)
                if owner in allowed:
                    require(conn.execute(INSERT, args).rowcount == 1, "A13 allowed audit owner denied")
                else:
                    reject(conn, INSERT, args, "42501")
        with owner_transaction(f, allowed[0], spare.org) as conn:
            args = insert_args(spare, row, "synthetic_wrong_principal")
            reject(conn, INSERT, args, "42501")

    # Check every action's field schema using the enforced database CHECK under
    # superuser (RLS independently verified above). No writes survive rollback.
    malformed = 0
    for action, row in templates.items():
        fields = dict(item.split(":") for item in CONTRACT[action][1].split())
        md = row["metadata"]
        with connect(f.port, principal, "a13_check_probe") as conn:
            for name, kind in fields.items():
                variants = [{k: v for k, v in md.items() if k != name},
                            dict(md, **{name: []})]
                invalid_scalar = {"n": -1, "i": 1.5, "s": 42, "u": "invalid-uuid", "t": "invalid-time"}[kind[0]]
                variants.append(dict(md, **{name: invalid_scalar}))
                if not kind.endswith("?"):
                    variants.append(dict(md, **{name: None}))
                for variant in variants:
                    reject(conn, INSERT, insert_args(spare, row, principal, metadata=variant), "23514")
                    malformed += 1
            for secret in ("secret_hash", "challenge_digest", "handle_digest", "mfa_secret_encrypted",
                           "mfa_key_ref", "envelope_fingerprint", "seed", "otp", "token"):
                reject(conn, INSERT, insert_args(spare, row, principal,
                       metadata=dict(md, **{secret: "synthetic-sensitive-field"})), "23514")
                malformed += 1
            args = list(insert_args(spare, row, principal))
            args[-1] = Jsonb({k: v for k, v in md.items() if k != "database_principal"})
            reject(conn, INSERT, args, "23514")
            malformed += 1
            for invalid in ("", "x" * 64, None, 42):
                args = list(insert_args(spare, row, invalid))
                reject(conn, INSERT, args, "23514")
                malformed += 1
            conn.rollback()
    print(f"A13 passed: {len(probes) * len(OWNERS)} owner/action/phase probes, {malformed} malformed or secret metadata denials", flush=True)
    return templates


def check_duplicates(f, templates, spare):
    for action, owner in ((PREFIX + "issued", "approval"), (PREFIX + "held", "approval"),
                          ("initial_admin_activated", "finalize")):
        row = templates[action]
        subject = Subject(row["organization_id"], row["target_id"], uuid4(), uuid4())
        with owner_transaction(f, owner, subject.org) as conn:
            # Issue deduplicates globally by request; hold and activation by org.
            request = row["request_id"] if action == PREFIX + "issued" else uuid4()
            reject(conn, INSERT, insert_args(subject, row, f.inspector.info.user, request=request), "23505")
    issued = templates[PREFIX + "issued"]
    with owner_transaction(f, "approval", spare.org) as conn:
        reject(conn, INSERT, insert_args(spare, issued, f.inspector.info.user,
                                       request=issued["request_id"]), "23505")
    print("A13 passed: duplicate global issue (including another tenant) and per-organization hold/activation receipt denied", flush=True)


def check_credentials(f, active, pending, held):
    expected = {
        "approval": (set(), set()),
        "eligibility": (set("organization_id user_id credential_id credential_type revoked_at expires_at mfa_enrolled_at mfa_last_counter".split()), set()),
        "password_lookup": (set("organization_id user_id credential_id secret_hash locked_until".split()), set()),
        "password_result": (set("organization_id user_id credential_id failed_attempts locked_until".split()), set("failed_attempts locked_until last_used_at".split())),
        "totp": (set("organization_id user_id credential_id mfa_factor_id mfa_secret_encrypted mfa_key_ref failed_attempts locked_until revoked_at mfa_enrolled_at mfa_last_counter".split()), set("failed_attempts locked_until revoked_at".split())),
        "finalize": (set("organization_id user_id credential_id mfa_factor_id mfa_secret_encrypted mfa_key_ref locked_until mfa_enrolled_at mfa_last_counter revoked_at".split()), set("mfa_enrolled_at mfa_last_counter last_used_at expires_at failed_attempts locked_until".split())),
    }
    for owner, (read, write) in expected.items():
        actual = f.admin_rows("SELECT attname,has_column_privilege(%s,'faceaccess.user_credential',attname,'SELECT') AS r,"
                              "has_column_privilege(%s,'faceaccess.user_credential',attname,'UPDATE') AS w"
                              " FROM pg_attribute WHERE attrelid='faceaccess.user_credential'::regclass AND attnum>0 AND NOT attisdropped",
                              (OWNERS[owner], OWNERS[owner]))
        require({r["attname"] for r in actual if r["r"]} == read
                and {r["attname"] for r in actual if r["w"]} == write,
                f"A13 unexpected credential privileges for {owner}")
    password = f.flow(pending)["password_credential_id"]
    factor = f.flow(pending)["factor_credential_id"]
    for owner, visible, forbidden in (("password_lookup", {password}, "mfa_secret_encrypted"),
                                     ("password_result", {password}, "secret_hash"),
                                     ("totp", {factor}, "secret_hash"), ("finalize", {factor}, "secret_hash"),
                                     ("eligibility", {password, factor}, "secret_hash")):
        with owner_transaction(f, owner, pending.subject.org) as conn:
            ids = conn.execute("SELECT credential_id FROM faceaccess.user_credential").fetchall()
            require({r["credential_id"] for r in ids} == visible, f"A13 credential row isolation failed for {owner}")
            reject(conn, sql.SQL("SELECT {} FROM faceaccess.user_credential").format(sql.Identifier(forbidden)), (), "42501")
            reject(conn, "UPDATE faceaccess.user_credential SET secret_hash=NULL", (), "42501")
    for owner, target, denied in (("password_result", password, factor), ("totp", factor, password)):
        with owner_transaction(f, owner, pending.subject.org) as conn:
            require(conn.execute("UPDATE faceaccess.user_credential SET failed_attempts=1 WHERE credential_id=%s", (target,)).rowcount == 1,
                    "A13 allowed credential update failed")
            require(conn.execute("UPDATE faceaccess.user_credential SET failed_attempts=1 WHERE credential_id=%s", (denied,)).rowcount == 0,
                    "A13 cross-type credential update succeeded")
    for owner, flow in (("totp", active), ("finalize", active), ("totp", held)):
        with owner_transaction(f, owner, flow.subject.org) as conn:
            require(conn.execute("UPDATE faceaccess.user_credential SET failed_attempts=1 WHERE credential_id=%s",
                                 (f.flow(flow)["factor_credential_id"],)).rowcount == 0,
                    "A13 verified/revoked factor update succeeded")
    print("A13 passed: exact credential column ACLs, tenant/type visibility and pending-only mutation", flush=True)


def check_helpers_and_unknown(f, pending):
    helpers = f.admin_rows("SELECT p.oid,p.proname FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid"
                           " WHERE n.nspname='faceaccess_auth_internal' AND p.proname=ANY(%s)",
                           (["assert_original_inactive_subject", "resolve_initial_activation_subject",
                             "assert_initial_activation_subject", "read_initial_admin_hold"],))
    require(len(helpers) == 4, "A13 helper inventory changed")
    for helper in helpers:
        for owner, principal in OWNERS.items():
            expected = owner in ("approval", "eligibility") or (helper["proname"] == "assert_initial_activation_subject" and owner != "eligibility")
            require(f.one("SELECT has_function_privilege(%s,%s,'EXECUTE') AS permitted", (principal, helper["oid"]))["permitted"] == expected,
                    "A13 private helper owner ACL mismatch")
        for login in SERVICE_LOGINS.values():
            require(not f.one("SELECT has_function_privilege(%s,%s,'EXECUTE') AS permitted", (login, helper["oid"]))["permitted"],
                    "A13 caller has private helper execution grant")
    require(not f.one("SELECT has_function_privilege(%s,'faceaccess.set_tenant_context(bigint)','EXECUTE') AS permitted",
                      (OWNERS["eligibility"],))["permitted"], "A13 eligibility owner can initialize context")
    unknown = Flow(pending.subject)
    nonexistent_org = pending.subject.org + 1000000000
    def snapshot():
        return f.one("SELECT (SELECT count(*) FROM faceaccess.audit_log) AS audits,"
                     "(SELECT count(*) FROM faceaccess_auth_internal.initial_admin_activation_flow) AS flows,"
                     "(SELECT count(*) FROM faceaccess.user_credential) AS credentials")
    before = snapshot()
    for location in (unknown.location, (nonexistent_org, unknown.id)):
        for role, name, tail in (
            ("platform", "get_initial_admin_activation_status", ()),
            ("platform", "redeem_initial_admin_activation", (unknown.challenge, unknown.handle)),
            ("platform", "close_initial_admin_activation", (0, "OPERATOR_CANCEL", uuid4(), uuid4())),
            ("password", "claim_initial_admin_password", (unknown.handle,)),
            ("password", "record_initial_admin_password_verified", (unknown.handle, 1, uuid4(), 1, unknown.rotated)),
            ("mfa", "claim_initial_admin_totp_setup", (unknown.handle,)),
            ("mfa", "claim_initial_admin_totp_verification", (unknown.handle,)),
            ("mfa", "revoke_closed_pending_totp", ()),
        ):
            result = f.committed(Operation(role, name, (*location, *tail), "DENIED"))
            require(all(result[k] is None for k in ("secret_hash", "mfa_secret_encrypted", "mfa_key_ref")),
                    "A13 unknown locator exposed credential proof")
    require(before == snapshot(), "A13 unknown locator fabricated audit or state")
    subject = pending.subject
    flow = f.flow(pending)
    helper_calls = (
        ("assert_original_inactive_subject", (subject.org, subject.user, subject.provisioning, subject.enrollment)),
        ("resolve_initial_activation_subject", (subject.org, subject.user, subject.provisioning, subject.enrollment,
                                                None, None, flow["factor_credential_id"])),
        ("assert_initial_activation_subject", (subject.org, subject.user, flow["role_id"], flow["provisioning_audit_id"],
                                               flow["password_enrollment_audit_id"], flow["password_credential_id"],
                                               flow["binding_mode"], flow["password_input_profile"], None, flow["factor_credential_id"])),
        ("read_initial_admin_hold", (subject.org, subject.user, uuid4())),
    )
    for role in SERVICE_LOGINS:
        with f.service(role) as conn:
            for name, arguments in helper_calls:
                query = sql.SQL("SELECT * FROM faceaccess_auth_internal.{}({})").format(
                    sql.Identifier(name), sql.SQL(",").join(sql.Placeholder() for _ in arguments))
                reject(conn, query, arguments, "42501")
    print("A13 passed: eligibility helper restrictions and unknown locator denials without fabricated rows", flush=True)


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "A13 unexpected disposable owner")
    with connect(port, admin, "a13_observer", autocommit=True) as inspector:
        target = inspector.execute("SELECT current_setting('server_version_num') AS version,"
                                   "current_setting('data_directory') AS data, inet_server_port() AS port").fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"]
                and target["port"] == port, "A13 unexpected disposable cluster")
        f = Fixture(port, inspector)
        f.check_logins()
        active, pending, held, rows = generate_receipts(f)
        spare = f.provision("A13 rollback-only audit target")
        templates = check_metadata_and_owners(f, rows, spare)
        check_duplicates(f, templates, spare)
        check_credentials(f, active, pending, held)
        check_helpers_and_unknown(f, pending)
        print("A13 passed: reserved audit integrity and role isolation.", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"A13 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"A13 database operation failed with SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"A13 unexpected failure: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
