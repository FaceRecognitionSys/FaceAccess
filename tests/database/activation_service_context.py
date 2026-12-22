"""Remaining A04 checks against the disposable migration 0009 prefix."""
import sys
import traceback
from uuid import uuid4

import psycopg
from psycopg import sql

from activation_concurrency import (
    Fixture, Flow, Operation, SYNTHETIC_ENVELOPE, SYNTHETIC_PHC,
    api, connect, issue, password_result, require, setup_claim,
    verify_target_environment,
)

GROUPS = {
    "platform": "faceaccess_activation_approval",
    "password": "faceaccess_admin_password_verifier",
    "mfa": "faceaccess_admin_mfa_verifier",
    **{r: "faceaccess_" + r for r in ("provisioning", "authentication", "runtime", "notification", "retention")},
}
LOGINS = {r: "fa_step43_" + r for r in GROUPS}
OWNERS = {r: "faceaccess_activation_" + r + "_owner"
          for r in ("approval", "password_lookup", "password_result", "totp", "finalize", "eligibility")}
SCHEMAS = ("faceaccess", "faceaccess_api", "faceaccess_auth_internal")
API = {
    "issue_initial_admin_activation": ("platform", "bigint uuid bigint uuid uuid bytea uuid uuid uuid uuid text"),
    "redeem_initial_admin_activation": ("platform", "bigint uuid bytea bytea"),
    "close_initial_admin_activation": ("platform", "bigint uuid bigint text uuid uuid"),
    "get_initial_admin_activation_status": ("platform", "bigint uuid"),
    "hold_initial_admin_activation": ("platform", "bigint bigint uuid uuid uuid uuid uuid uuid"),
    "get_initial_admin_activation_hold_status": ("platform", "bigint bigint uuid"),
    "claim_initial_admin_password": ("password", "bigint uuid bytea"),
    "record_initial_admin_password_verified": ("password", "bigint uuid bytea bigint uuid bigint bytea"),
    "record_initial_admin_password_failure": ("password", "bigint uuid bytea bigint uuid bigint text"),
    "claim_initial_admin_totp_setup": ("mfa", "bigint uuid bytea"),
    "claim_initial_admin_totp_verification": ("mfa", "bigint uuid bytea"),
    "store_initial_admin_totp": ("mfa", "bigint uuid bytea bigint uuid uuid bytea text"),
    "record_initial_admin_totp_failure": ("mfa", "bigint uuid bytea bigint uuid bigint uuid text"),
    "confirm_totp_and_activate_initial_admin": ("mfa", "bigint uuid bytea bigint uuid bigint uuid bytea text bigint"),
    "revoke_closed_pending_totp": ("mfa", "bigint uuid"),
    "provision_organization": ("provisioning", "text text text text text text uuid"),
    "authorize_initial_admin_enrollment": ("provisioning", "bigint bigint uuid uuid"),
    "enroll_initial_admin_password": ("authentication", "bigint bigint uuid uuid text"),
}
SECRET_FIELDS = ("secret_hash", "mfa_secret_encrypted", "mfa_key_ref")


def denied(conn, query, args=(), state="42501"):
    try:
        with conn.transaction():
            conn.execute(query, args)
    except psycopg.Error as error:
        require(error.sqlstate == state, f"A04 expected SQLSTATE {state}, got {error.sqlstate}")
    else:
        raise AssertionError("A04 forbidden operation succeeded")


def validate_catalog(f):
    routines = f.admin_rows(
        "SELECT p.oid,p.proname,oidvectortypes(p.proargtypes) AS args,p.prosecdef,p.proconfig"
        " FROM pg_proc p WHERE p.pronamespace='faceaccess_api'::regnamespace")
    require(len(routines) == len(API) and {r["proname"] for r in routines} == set(API),
            "A04 API inventory differs from the named routine contract")
    for routine in routines:
        caller, signature = API[routine["proname"]]
        require(routine["args"].split(", ") == signature.split() and routine["prosecdef"]
                and {"row_security=on", "search_path=pg_catalog, pg_temp"}.issubset(routine["proconfig"]),
                "A04 API signature or definer configuration changed")
        grants = f.admin_rows(
            "SELECT principal,has_function_privilege(principal,%s,'EXECUTE') AS permitted"
            " FROM unnest(%s::text[]) AS callers(principal)", (routine["oid"], list(LOGINS.values())))
        require({r["principal"] for r in grants if r["permitted"]} == {LOGINS[caller]},
                "A04 API routine allowed a wrong service login")

    owners = f.admin_rows(
        "SELECT rolname,rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls"
        " FROM pg_roles WHERE rolname=ANY(%s)", (list(OWNERS.values()),))
    require(len(owners) == len(OWNERS) and all(not any(v for k, v in r.items() if k != "rolname") for r in owners),
            "A04 activation owner has unsafe role attributes")
    for owner in OWNERS.values():
        privileges = f.one(
            "SELECT (SELECT count(*) FROM pg_auth_members WHERE roleid=%s::regrole) = 1 AND EXISTS("
            " SELECT FROM pg_auth_members WHERE roleid=%s::regrole AND member='faceaccess_owner'::regrole"
            " AND set_option AND NOT inherit_option AND NOT admin_option) AS membership,"
            " EXISTS(SELECT FROM pg_namespace WHERE nspname=ANY(%s) AND has_schema_privilege(%s,oid,'CREATE')) AS creates,"
            " EXISTS(SELECT FROM pg_class WHERE relowner=%s::regrole AND relkind IN ('r','S')) AS owns_relation",
            (owner, owner, [*SCHEMAS, "public"], owner, owner))
        require(privileges == {"membership": True, "creates": False, "owns_relation": False},
                "A04 activation owner membership or ownership boundary changed")

    public = f.one(
        "SELECT has_database_privilege('public',current_database(),'CONNECT, TEMP, CREATE') AS db,"
        " EXISTS(SELECT FROM pg_namespace WHERE nspname=ANY(%s) AND has_schema_privilege('public',oid,'USAGE, CREATE')) AS schemas,"
        " EXISTS(SELECT FROM pg_proc JOIN pg_namespace n ON n.oid=pronamespace WHERE n.nspname=ANY(%s)"
        " AND has_function_privilege('public',pg_proc.oid,'EXECUTE')) AS routines,"
        " has_type_privilege('public','faceaccess_api.initial_admin_activation_result','USAGE') AS result,"
        " EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY(%s)"
        " AND ((c.relkind='r' AND (has_any_column_privilege('public',c.oid,'SELECT, INSERT, UPDATE, REFERENCES')"
        " OR has_table_privilege('public',c.oid,'DELETE, TRUNCATE, TRIGGER, MAINTAIN')))"
        " OR (c.relkind='S' AND has_sequence_privilege('public',c.oid,'USAGE, SELECT, UPDATE')))) AS relations",
        ([*SCHEMAS, "public"], list(SCHEMAS), list(SCHEMAS)))
    require(not any(public.values()), "A04 PUBLIC received a protected privilege")
    print("A04 passed: exact 18 API signatures and caller ACLs, closed PUBLIC ACLs and six constrained owners", flush=True)


def set_context_values(conn, tenant_id, stamp):
    conn.execute("SELECT set_config('app.organization_id',%s,true),"
                 " set_config('app.tenant_context_stamp',%s,true)", (tenant_id, stamp))


def xid(conn):
    return conn.execute("SELECT pg_current_xact_id()::text AS id").fetchone()["id"]


def validate_services(f, flow):
    protected_roles = {*GROUPS.values(), *OWNERS.values(), "faceaccess_owner", "faceaccess_migration"}
    protected_sql = (
        "SELECT secret_hash, mfa_secret_encrypted, mfa_key_ref FROM faceaccess.user_credential",
        "SELECT organization_id FROM faceaccess_auth_internal.initial_admin_activation_flow",
        "SELECT metadata FROM faceaccess.audit_log",
        "UPDATE faceaccess.user_credential SET failed_attempts=0",
        "SELECT faceaccess.set_tenant_context(1)",
        "SELECT nextval('faceaccess.organization_organization_id_seq')",
        "CREATE TEMP TABLE a04_forbidden (id int)",
        "CREATE TABLE faceaccess_api.a04_forbidden (id int)",
        "CREATE TABLE public.a04_forbidden (id int)",
        "ALTER TABLE faceaccess.user_credential DISABLE ROW LEVEL SECURITY",
        "CREATE ROLE a04_forbidden",
    )
    blocked_calls = 0
    for role, login in LOGINS.items():
        membership = f.admin_rows(
            "SELECT parent.rolname,m.inherit_option,m.set_option,m.admin_option FROM pg_auth_members m"
            " JOIN pg_roles parent ON parent.oid=m.roleid WHERE m.member=%s::regrole", (login,))
        require(membership == [{"rolname": GROUPS[role], "inherit_option": True,
                                "set_option": False, "admin_option": False}], "A04 service membership changed")
        with connect(f.port, login, "a04_service") as conn, conn.transaction():
            identity = conn.execute("SELECT session_user,current_user").fetchone()
            require(identity["session_user"] == identity["current_user"] == login, "A04 expected actual service login")
            for target in sorted(protected_roles):
                denied(conn, sql.SQL("SET ROLE {}").format(sql.Identifier(target)))
            set_context_values(conn, str(flow.subject.org), f"{xid(conn)}:{flow.subject.org}")
            for command in protected_sql:
                denied(conn, command)
            for name, (caller, types) in API.items():
                if caller != role:
                    # Typed NULLs exercise ACLs without sending usable proof or mutation inputs.
                    arguments = sql.SQL(",").join(sql.SQL("NULL::{}").format(sql.SQL(t)) for t in types.split())
                    denied(conn, sql.SQL("SELECT faceaccess_api.{}({})").format(sql.Identifier(name), arguments))
                    blocked_calls += 1
    print(f"A04 passed: eight real service logins, {blocked_calls} unauthorized routine calls denied", flush=True)


def expect_response(result, code, *, password=False, mfa=False):
    require(result["code"] == code, f"A04 expected {code}, got {result['code']}")
    require(result["secret_hash"] == (SYNTHETIC_PHC if password else None)
            and result["mfa_secret_encrypted"] == (SYNTHETIC_ENVELOPE if mfa else None)
            and (result["mfa_key_ref"] is not None) == mfa, "A04 secret projection exceeded its bound claim")


def validate_context(f, a, b):
    status = "get_initial_admin_activation_status"
    a_org, b_org = str(a.subject.org), str(b.subject.org)
    with f.service("platform") as conn:
        with conn.transaction():
            expect_response(api(conn, status, a.location), "ADVANCED")
            stamp = conn.execute("SELECT current_setting('app.tenant_context_stamp') AS stamp").fetchone()["stamp"]
            denied(conn, "SELECT * FROM faceaccess_api.get_initial_admin_activation_status(%s,%s)", b.location)
        # Same connection, deliberately retained session settings from a prior transaction.
        with conn.transaction():
            conn.execute("SELECT set_config('app.organization_id',%s,false),"
                         " set_config('app.tenant_context_stamp',%s,false)", (a_org, stamp))
        with conn.transaction():
            xid(conn)
            expect_response(api(conn, status, (b.subject.org, a.id)), "DENIED")
        with conn.transaction():
            set_context_values(conn, a_org, f"{xid(conn)}:{a_org}")
            denied(conn, "SELECT * FROM faceaccess_api.get_initial_admin_activation_status(%s,%s)", a.location)
        for raw in ("malformed", "9223372036854775808"):
            with conn.transaction():
                set_context_values(conn, raw, "invalid-stamp")
                expect_response(api(conn, status, (b.subject.org, a.id)), "DENIED")
        # Malformed same-xid stamp is rejected by the no-switch initializer.
        with conn.transaction():
            set_context_values(conn, "malformed", f"{xid(conn)}:malformed")
            denied(conn, "SELECT * FROM faceaccess_api.get_initial_admin_activation_status(%s,%s)", a.location, "22023")
        with conn.transaction(force_rollback=True):
            expect_response(api(conn, status, b.location), "ADVANCED")
        with conn.transaction():
            result = api(conn, status, a.location)
            expect_response(result, "ADVANCED")
            require(result["user_id"] == a.subject.user, "A04 reused connection retained wrong subject")

    # Inspect the effective inherited tenant predicate directly as a NOLOGIN
    # owner on the disposable server, with no grants or executable path added.
    with connect(f.port, f.inspector.info.user, "a04_context_probe") as conn, conn.transaction():
        conn.execute("SET LOCAL ROLE faceaccess_activation_approval_owner")
        query = "SELECT organization_id,flow_id FROM faceaccess_auth_internal.initial_admin_activation_flow"
        require(conn.execute(query).fetchall() == [], "A04 missing context exposed private flow")
        current_xid = xid(conn)
        for tenant, stamp in (("malformed", f"{current_xid}:malformed"),
                              ("9223372036854775808", f"{current_xid}:9223372036854775808"),
                              (a_org, ""), (a_org, f"{current_xid}:{b_org}")):
            set_context_values(conn, tenant, stamp)
            require(conn.execute(query).fetchall() == [], "A04 invalid context exposed private flow")
        set_context_values(conn, "", "")
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (a.subject.org,))
        require(conn.execute(query).fetchall() == [{"organization_id": a.subject.org, "flow_id": a.id}],
                "A04 trusted context did not isolate private flow")
        touched = conn.execute("UPDATE faceaccess_auth_internal.initial_admin_activation_flow SET version=version+1"
                               " WHERE organization_id=%s AND flow_id=%s", b.location).rowcount
        require(touched == 0, "A04 private-flow write crossed tenants")
    print("A04 passed: invalid context, same-xid fabrication, cross-tenant RLS, commit/rollback and connection reuse", flush=True)


def validate_secrets(f, a, b):
    for flow in (a, b):
        f.redeem(flow)
    with f.service("password") as conn:
        with conn.transaction():
            expect_response(api(conn, "claim_initial_admin_password", (*a.location, b.handle)), "DENIED")
        with conn.transaction():
            expect_response(api(conn, "claim_initial_admin_password", (b.subject.org, a.id, a.handle)), "DENIED")
        with conn.transaction():
            claim = api(conn, "claim_initial_admin_password", (*a.location, a.handle))
            expect_response(claim, "CLAIMED", password=True)
            require(claim["password_credential_id"] == f.flow(a)["password_credential_id"],
                    "A04 password proof not bound to its original credential")
    f.committed(password_result(a, claim, a.rotated))
    setup = f.committed(setup_claim(a))
    expect_response(setup, "CLAIMED")
    stored = f.store_factor(a, setup, uuid4())
    expect_response(stored, "ADVANCED")
    with f.service("mfa") as conn:
        with conn.transaction():
            expect_response(api(conn, "claim_initial_admin_totp_verification", (b.subject.org, a.id, a.rotated)), "DENIED")
        with conn.transaction():
            expect_response(api(conn, "claim_initial_admin_totp_verification", (*a.location, b.rotated)), "DENIED")
        with conn.transaction():
            claim = api(conn, "claim_initial_admin_totp_verification", (*a.location, a.rotated))
            expect_response(claim, "CLAIMED", mfa=True)
            require(claim["factor_credential_id"] == stored["factor_credential_id"],
                    "A04 MFA envelope not bound to its stored factor")
    expect_response(f.committed(Operation("platform", "get_initial_admin_activation_status", a.location, "ADVANCED")),
                    "ADVANCED")
    print("A04 passed: password hash or encrypted factor returned only to the correct bound verifier", flush=True)


def validate_existing_rls(f, a, b):
    # Exercise a real 0002 table under its preserved 0006 tenant boundary
    # and the 0009 metadata-only eligibility policy, without fixture grants.
    with connect(f.port, f.inspector.info.user, "a04_existing_rls") as conn, conn.transaction():
        conn.execute("SET LOCAL ROLE faceaccess_activation_approval_owner")
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (a.subject.org,))
        conn.execute("SET LOCAL ROLE faceaccess_activation_eligibility_owner")
        require(conn.execute("SELECT row_security_active('faceaccess.organization') AS enabled").fetchone()["enabled"],
                "A04 existing application table has inactive RLS")
        visible = conn.execute("SELECT organization_id FROM faceaccess.organization"
                               " WHERE organization_id IN (%s,%s)", (a.subject.org, b.subject.org)).fetchall()
        require(visible == [{"organization_id": a.subject.org}], "A04 existing tenant policy leaked metadata")
    count = f.one("SELECT count(*) AS n FROM pg_policy p JOIN pg_class t ON t.oid=p.polrelid"
                  " WHERE t.relnamespace='faceaccess'::regnamespace AND t.relowner='faceaccess_owner'::regrole"
                  " AND t.relrowsecurity AND t.relforcerowsecurity AND p.polname='tenant_boundary'"
                  " AND NOT p.polpermissive AND p.polcmd='*' AND p.polroles=ARRAY[0::oid]")["n"]
    require(count == 23, "A04 original forced-RLS baseline changed")
    print("A04 passed: existing tenant boundary operates with activation policies on the 23-table baseline", flush=True)


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "A04 unexpected disposable owner")
    with connect(port, admin, "a04_observer", autocommit=True) as inspector:
        target = inspector.execute("SELECT current_setting('server_version_num') AS version,"
                                   "current_setting('data_directory') AS data,inet_server_port() AS port").fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"]
                and target["port"] == port, "A04 unexpected disposable cluster")
        f = Fixture(port, inspector)
        f.check_logins()
        validate_catalog(f)
        a, b = (Flow(f.provision(f"A04 tenant {name}")) for name in ("A", "B"))
        for flow in (a, b):
            f.committed(issue(flow))
        validate_services(f, a)
        validate_context(f, a, b)
        validate_secrets(f, a, b)
        validate_existing_rls(f, a, b)
        print("A04 passed: exact permissions, context boundaries and inherited row security.", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"A04 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"A04 database operation failed with SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"A04 unexpected failure: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
