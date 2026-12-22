"""Consolidated 45.2 checks. Reuses the successful 45.1 CRUD and fault evidence."""

import json
import multiprocessing as mp
import secrets
import sys
import time
import traceback
from contextlib import ExitStack, contextmanager
from functools import partial
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg import sql
from psycopg.types.json import Jsonb

from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, api, connect, require, verify_target_environment
from activation_end_to_end import absent
from activation_runtime_integration import change_db, custody
from administrator_login_acceptance import Fixture, logged_worker
from administrator_login_smoke import activate, post, provision, start_worker
from backend.activation_crypto import create_password_hash, new_token
from backend.activation_runtime import PrivateClient, RemoteCustody, SharedAdmission
from backend.administrator_auth import create_administrator_app
from backend.administrator_workers import refresh_digest
from role_administration_smoke import family_state, fixture_family, fixture_user, permission_denied


class Roles(Fixture):
    def call(self, role, routine, *args):
        with connect(self.port, SERVICE_LOGINS[role], "accept45_" + role) as conn:
            return api(conn, routine, args)[routine]

    def race(self, org, *calls, before_release=None, application_pattern="accept45_%"):
        return super().race(org, *calls, before_release=before_release, application_pattern=application_pattern)

    def change(self, binding, operation, target=None, expected=None, proposed=None, *, request=None):
        return self.call("role_admin", "admin_role_change", *binding, request or uuid4(), operation, target,
                         Jsonb(expected) if expected is not None else None, Jsonb(proposed) if proposed is not None else None)

    def list(self, binding, after=0):
        return self.call("role_admin", "admin_role_list", *binding, after)

    def spec(self, org, role):
        row = self.observer.execute("""SELECT r.name,r.description,ARRAY(SELECT capability_code FROM faceaccess.role_capability c
            WHERE c.organization_id=r.organization_id AND c.role_id=r.role_id ORDER BY capability_code) AS capabilities
            FROM faceaccess.role r WHERE organization_id=%s AND role_id=%s""", (org, role)).fetchone()
        return row

    def membership(self, org, user):
        return self.observer.execute("SELECT role_id FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s", (org, user)).fetchone()["role_id"]

    def success_count(self, org, request):
        return self.observer.execute("SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s AND outcome='SUCCESS'", (org, request)).fetchone()["n"]


def binding_from_token(token):
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims["org"], int(claims["sid"]), int(claims["sub"]), claims["exp"]


def role_ids(observer, org):
    return {row["name"]: row["role_id"] for row in observer.execute("SELECT name,role_id FROM faceaccess.role WHERE organization_id=%s", (org,)).fetchall()}


def family(observer, org, user, method):
    sid = fixture_family(observer, org, user, method)
    # Include a consumed predecessor to test full-family rather than just current-token revocation.
    observer.execute("""INSERT INTO faceaccess.auth_refresh_token(organization_id,session_id,token_hash,issued_at,expires_at,consumed_at)
        VALUES(%s,%s,%s,statement_timestamp(),statement_timestamp()+interval '15 minutes',statement_timestamp())""",
        (org, sid, secrets.token_bytes(32)))
    return sid


def state_is(observer, org, sids, revoked):
    for sid in sids:
        if family_state(observer, org, sid) != {"session_revoked": revoked, "tokens_revoked": revoked}:
            return False
        history = observer.execute("""SELECT count(*) AS n,count(*) FILTER (WHERE consumed_at IS NOT NULL) AS consumed
            FROM faceaccess.auth_refresh_token WHERE organization_id=%s AND session_id=%s""", (org, sid)).fetchone()
        require(history == {"n": 2, "consumed": 1}, "Refresh family history was lost or unexpectedly extended")
    return True


def expect_error(operation, state):
    try:
        operation()
    except psycopg.Error as error:
        require(error.sqlstate == state, f"Expected SQLSTATE {state}, got {error.sqlstate}")
    else:
        raise AssertionError(f"Expected SQLSTATE {state}")


def service_checks(f, binding, foreign):
    org, sid, uid, expiry = binding
    routines = ("admin_role_list(bigint,bigint,bigint,bigint,bigint)",
                "admin_role_user(bigint,bigint,bigint,bigint,bigint)",
                "admin_role_change(bigint,bigint,bigint,bigint,uuid,text,bigint,jsonb,jsonb)")
    for name in routines:
        spec = "faceaccess_api." + name
        acl = f.observer.execute("""SELECT has_function_privilege('faceaccess_role_admin',%s,'EXECUTE') AS permitted,
            EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                WHERE p.oid=%s::regprocedure AND a.grantee=0) AS public_access""", (spec, spec)).fetchone()
        require(acl == {"permitted": True, "public_access": False}, "Role API ACL or PUBLIC access changed")
        for role in ("login_password", "login_mfa", "login_session", "platform", "password", "mfa", "provisioning", "authentication"):
            require(not f.observer.execute("SELECT has_function_privilege(%s,%s,'EXECUTE') AS allowed",
                    (SERVICE_LOGINS[role], spec)).fetchone()["allowed"], "Unrelated service can invoke role API")
    permission_denied(f.port, "role_admin", "SELECT faceaccess_api.admin_session_action('probe',%s,%s,%s,NULL,NULL)", (org, sid, uid))
    permission_denied(f.port, "role_admin", "SELECT token_hash FROM faceaccess.auth_refresh_token")
    permission_denied(f.port, "role_admin", "SELECT mfa_secret_encrypted FROM faceaccess.user_credential")
    permission_denied(f.port, "role_admin", "INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,outcome) VALUES(%s,'USER','admin_role_created','role','SUCCESS')", (org,))
    for role in ("faceaccess_role_admin", "faceaccess_role_admin_owner"):
        row = f.observer.execute("SELECT rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb FROM pg_roles WHERE rolname=%s", (role,)).fetchone()
        require(row is not None and not any(row.values()), "Role administration principal has unsafe attributes")
    privileges = f.observer.execute("""SELECT
        has_column_privilege('faceaccess_role_admin_owner','faceaccess.user_credential','secret_hash','SELECT') AS phc,
        has_column_privilege('faceaccess_role_admin_owner','faceaccess.user_credential','mfa_secret_encrypted','SELECT') AS factor,
        has_column_privilege('faceaccess_role_admin_owner','faceaccess.auth_refresh_token','token_hash','SELECT') AS digest,
        EXISTS(SELECT FROM pg_class WHERE relkind='r' AND relowner='faceaccess_role_admin_owner'::regrole) AS owns_table""").fetchone()
    require(not any(privileges.values()), "Routine owner acquired secrets or table ownership")
    require(f.list((foreign[0], sid, uid, expiry)) is None and f.list((org, foreign[1], uid, expiry)) is None
            and f.list((org, sid, foreign[2], expiry)) is None, "Mismatched trusted session/tenant/actor binding accepted")
    # Exercise actual transaction context reuse on one authenticated login.
    with connect(f.port, SERVICE_LOGINS["role_admin"], "accept45_context", autocommit=True) as conn:
        for args in (binding, foreign, binding):
            with conn.transaction():
                result = api(conn, "admin_role_list", (*args, 0))["admin_role_list"]
                require(result is not None and {row["role_id"] for row in result["roles"]} <= set(role_ids(f.observer, args[0]).values()),
                        "Reused connection leaked another tenant")
        with conn.transaction():
            conn.execute("SELECT set_config('app.organization_id',%s,true),set_config('app.tenant_context_stamp','invalid',true)", (str(foreign[0]),))
            require(api(conn, "admin_role_list", (*binding, 0))["admin_role_list"] is not None, "Malformed context prevented safe initialization")
        try:
            with conn.transaction():
                conn.execute("SELECT set_config('app.organization_id',%s,true),set_config('app.tenant_context_stamp',pg_current_xact_id()::text||':'||%s,true)",
                             (str(foreign[0]), str(foreign[0])))
                api(conn, "admin_role_list", (*binding, 0))
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError("Fabricated current transaction context accepted")
        with conn.transaction():
            require(api(conn, "admin_role_list", (*foreign, 0))["admin_role_list"] is not None, "Connection not reusable after rejected context")
    # Isolated rollback-only assumption of the non-login owner tests RLS independently of API denials.
    with connect(f.port, f.observer.info.user, "accept45_owner_rls") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        conn.execute("SET LOCAL ROLE faceaccess_role_admin_owner")
        require(conn.execute("SELECT count(*) AS n FROM faceaccess.role WHERE organization_id=%s", (org,)).fetchone()["n"] >= 4,
                "Owner RLS positive control failed")
        require(conn.execute("SELECT count(*) AS n FROM faceaccess.role WHERE organization_id=%s", (foreign[0],)).fetchone()["n"] == 0,
                "Owner RLS exposed another tenant")
        require(conn.execute("UPDATE faceaccess.role SET name='Cross tenant' WHERE organization_id=%s", (foreign[0],)).rowcount == 0,
                "Owner RLS allowed foreign update")
        expect_error(lambda: conn.execute("INSERT INTO faceaccess.role(organization_id,name) VALUES(%s,'Cross tenant')", (foreign[0],)), "42501")
        conn.rollback()
    print("45.2 passed: exact service ACLs, secret and direct write denial, matched tenant bindings and reused contexts", flush=True)


def hierarchy_and_concurrency(f, binding, other_binding, marker):
    org, _, actor, _ = binding
    other_org = other_binding[0]
    roles = role_ids(f.observer, org)
    foreign_roles = role_ids(f.observer, other_org)
    base = {"name": marker, "description": marker, "capabilities": []}
    request = uuid4()
    result = f.change(binding, "create", proposed=base, request=request)
    require(result is not None, "Empty custom capability set rejected")
    rid = result["target_id"]
    require(f.spec(org, rid) == base, "Custom role payload changed")
    receipt = f.observer.execute("SELECT actor_user_id,target_type,target_id,action,outcome,metadata FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s", (org, request)).fetchone()
    require(receipt == {"actor_user_id": actor, "target_type": "role", "target_id": rid, "action": "admin_role_created",
                        "outcome": "SUCCESS", "metadata": {"previous_caps": [], "new_caps": [], "legacy_sessions_revoked": 0}},
            "Creation receipt did not match exact committed change")
    require(f.change(binding, "create", proposed=dict(base, name=marker+"-retry"), request=request) is None
            and f.success_count(org, request) == 1, "Committed request replay created another transition")
    for bad in (dict(base, name=marker.upper()), dict(base, name="Visitor"), dict(base, name="Authorized\u00a0User"),
                dict(base, capabilities=["unknown_code"]), dict(base, capabilities=["manage_users"]),
                dict(base, capabilities=["view_audit_logs"]), dict(base, capabilities=[1]), dict(base, system=True),
                dict(base, name=" "), dict(base, name="x"*51)):
        require(f.change(binding, "create", proposed=bad) is None, "Invalid or excessive role specification accepted")
    for name, system_id in roles.items():
        expected = f.spec(org, system_id)
        require(f.change(binding, "delete", system_id, expected) is None
                and f.change(binding, "update", system_id, expected, base) is None, "Seeded role mutated")
    require(f.change(binding, "delete", foreign_roles["Visitor"], f.spec(other_org, foreign_roles["Visitor"])) is None,
            "Foreign role deletion accepted")
    protected = fixture_user(f.observer, org, roles["Administrator"])
    require(f.change(binding, "assign", protected, roles["Administrator"], rid) is None, "Active peer administrator assignment accepted")
    f.observer.execute("UPDATE faceaccess.app_user SET is_active=false WHERE organization_id=%s AND user_id=%s", (org, protected))
    users = [fixture_user(f.observer, org, roles["Visitor"]) for _ in range(3)]
    require(f.change(binding, "assign", actor, roles["Administrator"], rid) is None
            and f.change(binding, "assign", protected, roles["Administrator"], rid) is None
            and f.change(binding, "assign", users[0], roles["Visitor"], roles["Administrator"]) is None,
            "Protected/self/peer administrator mutation accepted")
    for user in users[:2]:
        require(f.change(binding, "assign", user, roles["Visitor"], rid) is not None, "Subordinate assignment failed")
    families = [family(f.observer, org, user, method) for user in users[:2] for method in ("PASSWORD", "PASSWORD_TOTP")]
    untouched = family(f.observer, org, users[2], "PASSWORD")
    first = dict(base, capabilities=["view_access_logs"])
    second = dict(base, capabilities=["manual_gate_control"])
    results = f.race(org, lambda: f.change(binding, "update", rid, base, first), lambda: f.change(binding, "update", rid, base, second))
    require(sum(item is not None for item in results) == 1, "Competing role changes did not serialize expected state")
    require(state_is(f.observer, org, families, True) and state_is(f.observer, org, [untouched], False),
            "Role change failed full multi-member family invalidation or affected unrelated user")
    stored = f.spec(org, rid)
    desired = dict(base, capabilities=["manage_locations"])
    results = f.race(org, lambda: f.change(binding, "update", rid, stored, desired),
                     lambda: f.change(binding, "assign", users[2], roles["Visitor"], rid))
    require(all(item is not None for item in results) and f.membership(org, users[2]) == rid
            and f.spec(org, rid) == desired and state_is(f.observer, org, [untouched], True), "Concurrent edit/assignment not serialized")
    # A role that gains a protected capability while an assignment waits must be denied.
    spare = fixture_user(f.observer, org, roles["Visitor"])
    def make_non_delegable():
        f.observer.execute("INSERT INTO faceaccess.role_capability VALUES(%s,%s,'manage_roles')", (org, rid))
    require(f.race(org, lambda: f.change(binding, "assign", spare, roles["Visitor"], rid), before_release=make_non_delegable) == [None],
            "Assignment used stale target permissions")
    require(f.change(binding, "update", rid, dict(desired, capabilities=["manage_locations","manage_roles"]), desired) is None
            and f.change(binding, "assign", users[0], rid, roles["Visitor"]) is None,
            "Caller could modify or move a currently superior role")
    f.observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code='manage_roles'", (org, rid))
    for user in users:
        require(f.change(binding, "assign", user, rid, roles["Authorized User"]) is not None, "Lower seeded assignment failed")
    inactive = fixture_user(f.observer, org, rid)
    f.observer.execute("UPDATE faceaccess.app_user SET is_active=false WHERE organization_id=%s AND user_id=%s", (org, inactive))
    require(f.change(binding, "assign", inactive, rid, roles["Visitor"]) is None and f.change(binding, "delete", rid, desired) is None,
            "Inactive role reference or assignment was ignored")
    f.observer.execute("DELETE FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s", (org, inactive))
    require(f.change(binding, "delete", rid, desired) is not None and f.spec(org, rid) is None, "Unassigned role deletion failed")
    print("45.2 passed: protected hierarchy, empty/invalid/over-delegated roles, replay, real conflicting edits and assignment waits, complete multi-member revocation", flush=True)


def session_boundaries(f, binding, request, token, cookie, signer):
    org, sid, uid, exp = binding
    original = f.observer.execute("SELECT created_at,expires_at,last_seen_at,idle_expires_at,mfa_verified_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s", (org, sid)).fetchone()
    def dates(changes):
        f.observer.execute("UPDATE faceaccess.auth_session SET " + changes + " WHERE organization_id=%s AND session_id=%s", (org, sid))
    def restore():
        f.observer.execute("UPDATE faceaccess.auth_session SET created_at=%s,expires_at=%s,last_seen_at=%s,idle_expires_at=%s,mfa_verified_at=%s WHERE organization_id=%s AND session_id=%s", (*original.values(), org, sid))
    def wait_deadline(expression):
        query = "SELECT " + expression + " <= clock_timestamp() AS expired FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s"
        require(not f.observer.execute(query, (org, sid)).fetchone()["expired"], "Deadline elapsed before observed lock wait")
        while not f.observer.execute(query, (org, sid)).fetchone()["expired"]:
            time.sleep(.02)
    base = {"name": "Boundary " + uuid4().hex, "description": None, "capabilities": []}
    dates("created_at=statement_timestamp()-interval '6 minutes',mfa_verified_at=statement_timestamp()-interval '4 minutes 57 seconds'")
    accepted = f.change(binding, "create", proposed=base)
    require(accepted is not None, "Mutation before five-minute deadline denied")
    # A real waiting mutation crosses the exact sensitive freshness cutoff while blocked.
    result = f.race(org, lambda: f.change(binding, "delete", accepted["target_id"], base),
                    before_release=lambda: wait_deadline("mfa_verified_at+interval '5 minutes'"))
    require(result == [None] and f.list(binding) is not None, "Mutation past five-minute deadline accepted or read denied")
    mfa_before = f.observer.execute("SELECT mfa_verified_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s", (org, sid)).fetchone()["mfa_verified_at"]
    rotated, successor = request("refresh", {"organization": org}, cookie=cookie, status=200)
    new_token_value = rotated["access_token"]
    require(f.observer.execute("SELECT mfa_verified_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s", (org, sid)).fetchone()["mfa_verified_at"] == mfa_before,
            "Refresh renewed MFA freshness")
    request("roles/delete", {"organization": org, "request_id": str(uuid4()), "role_id": accepted["target_id"], "expected": base}, token=new_token_value, status=403)
    restore()
    require(f.change(binding, "delete", accepted["target_id"], base) is not None, "Restored eligible fixture failed")
    for changes, deadline in (
        ("idle_expires_at=statement_timestamp()+interval '2 seconds',last_seen_at=statement_timestamp()", "idle_expires_at"),
        ("expires_at=statement_timestamp()+interval '2 seconds',idle_expires_at=statement_timestamp()+interval '2 seconds',last_seen_at=statement_timestamp()", "expires_at"),
        ("created_at=statement_timestamp()-interval '16 minutes',mfa_verified_at=statement_timestamp()-interval '14 minutes 58 seconds'", "mfa_verified_at+interval '15 minutes'"),
    ):
        dates(changes)
        require(f.list(binding) is not None, "Session denied before deadline")
        require(f.race(org, lambda: f.list(binding), before_release=lambda deadline=deadline: wait_deadline(deadline)) == [None],
                "Session authorized after locked deadline")
        restore()
    dates("mfa_verified_at=statement_timestamp()+interval '1 minute'")
    require(f.list(binding) is None and f.change(binding, "create", proposed=base) is None, "Future MFA timestamp accepted")
    restore()
    # The gateway accepts a short-lived signed token before the lock; PostgreSQL must reject after its signed expiration.
    claims = jwt.decode(token, options={"verify_signature": False})
    expiry = int(time.time())+3
    short = jwt.encode(dict(claims, iat=expiry-3, exp=expiry), signer, algorithm="EdDSA", headers={"typ":"faceaccess-admin+jwt"})
    def wait_jwt():
        require(time.time() < expiry, "JWT expired before observed lock wait")
        while time.time()<expiry:
            time.sleep(.02)
    f.race(org, lambda: request("roles/list", {"organization": org}, token=short, status=403),
           before_release=wait_jwt, application_pattern="runtime_role_admin_%")
    require(f.list((org,sid,uid,int(time.time()))) is None, "Expired signed expiry accepted directly")
    print("45.2 passed: pre/post five-minute MFA, idle/absolute/general-MFA deadlines, future timestamp, refresh non-renewal and gateway JWT expiry during observed wait", flush=True)
    return new_token_value, successor


def authority_changes(f, binding, cookie):
    org, sid, uid, exp = binding
    role = role_ids(f.observer, org)["Administrator"]
    spec = {"name": "Stale " + uuid4().hex, "description": None, "capabilities": []}
    digest = refresh_digest(org, cookie.split("=", 1)[1])
    next_digest = refresh_digest(org, new_token())
    require(f.session("refresh", org, old=digest, new=next_digest) is not None, "Refresh-before-revocation fixture failed")
    def remove_roles():
        f.observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code='manage_roles'", (org, role))
    results = f.race(org, lambda: f.change(binding, "create", proposed=spec),
                     lambda: f.session("refresh", org, old=next_digest, new=secrets.token_bytes(32)), before_release=remove_roles)
    require(results == [None, None] and state_is(f.observer, org, [sid], True), "Capability removal did not revoke rotated family and deny queued requests")
    # Synthetic MFA sessions for the genuinely activated original user isolate the eligibility predicate
    # even when prior sessions were already invalidated by lifecycle triggers.
    for code in ("manage_roles", "manage_users"):
        if code == "manage_users":
            f.observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code=%s", (org, role, code))
        denied_sid = fixture_family(f.observer, org, uid, "PASSWORD_TOTP")
        require(f.change((org, denied_sid, uid, exp), "create", proposed=spec) is None, "Missing management capability accepted")
        f.observer.execute("INSERT INTO faceaccess.role_capability VALUES(%s,%s,%s)", (org, role, code))
    # A recognized operational capability is delegable only while actually held by the actor.
    f.observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code='manage_locations'", (org, role))
    limited = (org, fixture_family(f.observer, org, uid, "PASSWORD_TOTP"), uid, exp)
    require(f.list(limited) is not None and f.change(limited, "create", proposed=dict(spec, capabilities=["manage_locations"])) is None,
            "Actor delegated a recognized capability it did not possess")
    f.observer.execute("INSERT INTO faceaccess.role_capability VALUES(%s,%s,'manage_locations')", (org, role))
    current = (org, fixture_family(f.observer, org, uid, "PASSWORD_TOTP"), uid, exp)
    require(f.race(org, lambda: f.change(current, "create", proposed=spec), before_release=lambda:
                   f.observer.execute("UPDATE faceaccess.app_user SET is_active=false WHERE organization_id=%s AND user_id=%s", (org, uid))) == [None],
            "Suspended original administrator authorized during wait")
    f.observer.execute("UPDATE faceaccess.app_user SET is_active=true WHERE organization_id=%s AND user_id=%s", (org, uid))
    require(f.change(current, "create", proposed=spec) is None, "Old session revived after reactivation")
    # Credential expires by the clock while the role request waits, without a subsequent lifecycle update.
    f.observer.execute("UPDATE faceaccess.user_credential SET expires_at=statement_timestamp()+interval '3 seconds' WHERE organization_id=%s AND credential_type='PASSWORD'", (org,))
    expiring = (org, fixture_family(f.observer, org, uid, "PASSWORD_TOTP"), uid, exp)
    def wait_credential():
        query = "SELECT expires_at<=clock_timestamp() AS expired FROM faceaccess.user_credential WHERE organization_id=%s AND credential_type='PASSWORD'"
        require(not f.observer.execute(query, (org,)).fetchone()["expired"], "Credential expired before observed lock wait")
        while not f.observer.execute(query, (org,)).fetchone()["expired"]:
            time.sleep(.02)
    require(f.race(org, lambda: f.change(expiring, "create", proposed=spec), before_release=wait_credential) == [None], "Expired last administrator still authorized")
    f.observer.execute("UPDATE faceaccess.user_credential SET expires_at=NULL WHERE organization_id=%s AND credential_type='PASSWORD'", (org,))
    lower = fixture_user(f.observer, org, role_ids(f.observer, org)["Visitor"])
    require(f.change((org, fixture_family(f.observer, org, lower, "PASSWORD_TOTP"), lower, exp), "create", proposed=spec) is None,
            "Subordinate MFA session authorized role administration")
    print("45.2 passed: actual refresh vs revocation, removed management capabilities, suspension, non-admin and credential expiry of last administrator", flush=True)


@contextmanager
def fail_revocation(observer, legacy_sid):
    observer.execute("""CREATE FUNCTION faceaccess.test_45_revoke_fail() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'Injected revocation failure'; END; $$""")
    # The 0010 trigger revokes MFA families first; fault the later legacy-family update.
    observer.execute(sql.SQL("CREATE TRIGGER test_45_revoke_fail BEFORE UPDATE OF revoked_at ON faceaccess.auth_refresh_token "
                             "FOR EACH ROW WHEN (OLD.session_id = {}) EXECUTE FUNCTION faceaccess.test_45_revoke_fail()").format(sql.Literal(legacy_sid)))
    try:
        yield
    finally:
        observer.execute("DROP TRIGGER test_45_revoke_fail ON faceaccess.auth_refresh_token")
        observer.execute("DROP FUNCTION faceaccess.test_45_revoke_fail()")


def faults_and_audit(f, binding):
    org, _, uid, _ = binding
    roles = role_ids(f.observer, org)
    user = fixture_user(f.observer, org, roles["Visitor"])
    sids = [family(f.observer, org, user, kind) for kind in ("PASSWORD", "PASSWORD_TOTP")]
    rid = roles["Authorized User"]
    ident = uuid4()
    with connect(f.port, SERVICE_LOGINS["role_admin"], "accept45_rollback") as conn:
        result = api(conn, "admin_role_change", (*binding, ident, "assign", user, Jsonb(roles["Visitor"]), Jsonb(rid)))["admin_role_change"]
        require(result is not None, "Explicit rollback fixture failed to reach success")
        conn.rollback()
    require(f.membership(org, user) == roles["Visitor"] and state_is(f.observer, org, sids, False) and f.success_count(org, ident) == 0,
            "Explicit rollback left mutation, revocation or audit")
    with fail_revocation(f.observer, sids[0]):
        expect_error(lambda: f.change(binding, "assign", user, roles["Visitor"], rid), "P0001")
    require(f.membership(org, user) == roles["Visitor"] and state_is(f.observer, org, sids, False), "Revocation fault partially committed")
    with f.observer.transaction():
        f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (org,))
        expect_error(lambda: f.change(binding, "assign", user, roles["Visitor"], rid), "55P03")
    require(f.membership(org, user) == roles["Visitor"] and state_is(f.observer, org, sids, False), "Lock timeout partially committed")
    require(f.change(binding, "assign", user, roles["Visitor"], rid, request=ident) is not None, "Fresh retry after rollback failed")
    require(state_is(f.observer, org, sids, True) and f.success_count(org, ident) == 1, "Committed assignment missing revocation or receipt")
    assignment = f.observer.execute("SELECT actor_user_id,target_type,target_id,action,outcome,metadata FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s", (org, ident)).fetchone()
    require(assignment == {"actor_user_id": uid, "target_type": "app_user", "target_id": user, "action": "admin_role_assigned",
                           "outcome": "SUCCESS", "metadata": {"previous_role": roles["Visitor"], "new_role": rid, "legacy_sessions_revoked": 1}},
            "Assignment receipt did not match exact committed mutation and legacy revocation")
    receipts = f.observer.execute("SELECT * FROM faceaccess.audit_log WHERE organization_id=%s AND action LIKE %s", (org, "admin_role_%")).fetchall()
    require(receipts and all(row["actor_user_id"] == uid and row["actor_type"] == "USER" and row["request_id"] is not None
                             and row["ip_address"] is None for row in receipts), "Audit actor/correlation/metadata fields invalid")
    for row in receipts:
        meta = row["metadata"]
        if row["outcome"] == "DENIED":
            require(row["target_id"] is None and meta == {"reason": "not_authorized"}, "Denial exposed target or details")
        else:
            keys = ({"previous_role", "new_role", "legacy_sessions_revoked"} if row["action"] == "admin_role_assigned"
                    else {"previous_caps", "new_caps", "legacy_sessions_revoked"})
            require(row["target_id"] > 0 and set(meta) == keys and type(meta["legacy_sessions_revoked"]) is int,
                    "Success audit has incorrect fields")
    # Assume the exact non-login owner only within a rollback-only disposable transaction.
    with connect(f.port, f.observer.info.user, "accept45_audit_owner") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        conn.execute("SET LOCAL ROLE faceaccess_role_admin_owner")
        insert = """INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,request_id,metadata)
            VALUES(%s,'USER',%s,'admin_role_assigned','app_user',%s,'SUCCESS',%s,%s)"""
        good = {"previous_role": roles["Visitor"], "new_role": rid, "legacy_sessions_revoked": 0}
        for bad in (dict(good, secret="invalid"), dict(good, previous_role="42"), dict(good, legacy_sessions_revoked=-1), dict(good, new_role=None)):
            try:
                with conn.transaction():
                    conn.execute(insert, (org, uid, user, uuid4(), Jsonb(bad)))
            except psycopg.errors.InsufficientPrivilege:
                pass
            else:
                raise AssertionError("Malformed reserved audit receipt accepted")
        try:
            with conn.transaction():
                conn.execute(insert, (org, uid, user, ident, Jsonb(good)))
        except psycopg.errors.UniqueViolation:
            pass
        else:
            raise AssertionError("Duplicate protected success receipt accepted")
        conn.rollback()
    # Test the restrictive policies independently of the absence of normal writer grants.
    with connect(f.port, f.observer.info.user, "accept45_audit_guard") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        conn.execute("GRANT SELECT,INSERT,UPDATE,DELETE ON faceaccess.audit_log TO faceaccess_role_admin_owner")
        conn.execute("CREATE POLICY test_45_audit_probe ON faceaccess.audit_log FOR ALL TO faceaccess_role_admin_owner USING (true) WITH CHECK (true)")
        control = conn.execute("INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,outcome) VALUES(%s,'SYSTEM','test_45_control','role','SUCCESS') RETURNING audit_log_id", (org,)).fetchone()["audit_log_id"]
        conn.execute("SET LOCAL ROLE faceaccess_role_admin_owner")
        require(conn.execute("UPDATE faceaccess.audit_log SET metadata='{}'::jsonb WHERE organization_id=%s AND action LIKE %s", (org, "admin_role_%")).rowcount == 0
                and conn.execute("DELETE FROM faceaccess.audit_log WHERE organization_id=%s AND action LIKE %s", (org, "admin_role_%")).rowcount == 0,
                "Protected receipt rewritten or deleted")
        require(conn.execute("DELETE FROM faceaccess.audit_log WHERE organization_id=%s AND audit_log_id=%s", (org, control)).rowcount == 1, "Audit guard control failed")
        conn.rollback()
    with connect(f.port, f.observer.info.user, "accept45_generic_writer") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        conn.execute("SET LOCAL ROLE faceaccess_provisioning_owner")
        conn.execute("INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,outcome) VALUES(%s,'SYSTEM','test_45_generic_control','role','SUCCESS')", (org,))
        expect_error(lambda: conn.execute("INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id) VALUES(%s,'SYSTEM','admin_role_created','role',%s,'SUCCESS',%s)", (org, rid, uuid4())), "42501")
        conn.rollback()
    print("45.2 passed: rollback, revocation fault, real lock timeout, actor/receipt shape, duplicate and unauthorized audit forgery/tamper denial", flush=True)


def run(port, admin, pg_bin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable owner")
    SERVICE_LOGINS.update({role: f"fa_step43_{role}" for role in ("login_password", "login_mfa", "login_session", "role_admin")})
    with ExitStack() as stack:
        observer = stack.enter_context(connect(port, admin, "accept45_observer", autocommit=True))
        target = observer.execute("SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data").fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"], "Unexpected database target")
        root = Path(target["data"]).parent
        for statement in ("ALTER SYSTEM SET log_parameter_max_length TO 0", "ALTER SYSTEM SET log_parameter_max_length_on_error TO 0",
                          "ALTER SYSTEM SET log_min_error_statement TO 'panic'", "ALTER SYSTEM SET log_error_verbosity TO 'terse'"):
            observer.execute(statement)
        observer.execute("SELECT pg_reload_conf()")
        phrase = "Synthetic role acceptance " + secrets.token_urlsafe(20)
        phc = create_password_hash(phrase)
        endpoint, _ = stack.enter_context(custody(AESGCM.generate_key(bit_length=256)))
        fixture = RemoteCustody(PrivateClient(endpoint))
        subjects = [provision(port, phc) for _ in range(2)]
        factors = [activate(port, subject, phrase, fixture) for subject in subjects]
        require(observer.execute("SELECT count(*) AS n FROM faceaccess.auth_session").fetchone()["n"] == 0,
                "Activation unexpectedly created sessions")
        require(observer.execute("""SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS forced
            FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
            WHERE n.nspname='faceaccess' AND relkind='r' AND relname<>'schema_migrations'""").fetchone() == {"n": 23, "forced": True},
                "Application tables or forced RLS changed")
        f = Roles(port, observer, phrase)
        now = [time.monotonic()]
        limiter = SharedAdmission(monotonic=lambda: now[0])
        now[0] += 300
        peer_password, peer_mfa = mp.Pipe()
        logs = [root / f"accept45-{index}.log" for index in range(4)]
        password, ppid = start_worker(stack, port, "login_password", limiter, proof=peer_password, entry=partial(logged_worker, logs[0]))
        mfa, mpid = start_worker(stack, port, "login_mfa", limiter, proof=peer_mfa, key_channel=endpoint, entry=partial(logged_worker, logs[1]))
        sessions, spid = start_worker(stack, port, "login_session", limiter, entry=partial(logged_worker, logs[2]))
        administration, apid = start_worker(stack, port, "role_admin", limiter, entry=partial(logged_worker, logs[3]))
        require(len({ppid, mpid, spid, apid}) == 4, "Worker isolation failed")
        signer = Ed25519PrivateKey.generate()
        build = partial(create_administrator_app, password=PrivateClient(password), mfa=PrivateClient(mfa), sessions=PrivateClient(sessions),
                        administration=PrivateClient(administration), signing_key=signer)
        origin, context = stack.enter_context(tls_server(build, root))

        def request(path, data, **kwargs):
            # Reset only the admission fixture's clock, never the DB or JWT clocks under test.
            now[0] += 300
            payload, cookie = post(origin, context, path, data, **kwargs)
            if kwargs["status"] in (403, 503):
                require(payload == {"status": "denied"} and cookie is None, "Denied request exposed details or credentials")
            return payload, cookie

        tokens = []
        cookies = []
        for subject, factor in zip(subjects, factors):
            response, cookie = request("login", {"organization": subject.organization_id, "username": "admin", "password": phrase,
                                                  "code": factor.now()}, status=200)
            tokens.append(response["access_token"])
            cookies.append(cookie)
        binding, foreign = map(binding_from_token, tokens)
        org = binding[0]
        request("roles/list", {"organization": org}, token=tokens[0], status=200)
        request("roles/list", {"organization": org}, token=tokens[1], status=403)
        request("roles/list", {"organization": org, "user_id": binding[2]}, token=tokens[0], status=403)
        for headers in ({"Origin": "https://wrong.invalid", "X-FaceAccess-Activation": "1"}, {"Origin": origin}):
            headers.update({"Content-Type": "application/json", "Authorization": "Bearer " + tokens[0]})
            try:
                urlopen(Request(origin + "/admin/roles/list", json.dumps({"organization": org}).encode(), headers), context=context, timeout=8)
            except HTTPError as error:
                with error:
                    require(error.code == 403 and json.loads(error.read()) == {"status": "denied"}, "Missing origin/CSRF protection")
            else:
                raise AssertionError("Unprotected request accepted")
        service_checks(f, binding, foreign)
        marker = "Synthetic-role-" + secrets.token_hex(10)
        hierarchy_and_concurrency(f, binding, foreign, marker)
        rotated_token, rotated_cookie = session_boundaries(f, binding, request, tokens[0], cookies[0], signer)
        authority_changes(f, foreign, cookies[1])
        faults_and_audit(f, binding)
        request("probe", {"organization": org}, token=rotated_token, status=204)
        observer.close()
        outage_body = {"organization": org, "request_id": str(uuid4()),
                       "proposed": {"name": marker + "-outage", "description": None, "capabilities": []}}
        change_db(port, admin, pg_bin, target["data"], lambda: request("roles/create", outage_body, token=rotated_token, status=503))
        observer = stack.enter_context(connect(port, admin, "accept45_restarted", autocommit=True))
        require(observer.execute("SELECT count(*) AS n FROM faceaccess.role WHERE organization_id=%s AND name=%s", (org, marker + "-outage")).fetchone()["n"] == 0,
                "Outage created a role")
        request("roles/list", {"organization": org}, token=rotated_token, status=200)
        request("refresh", {"organization": org}, cookie=cookies[0], status=403)
        request("roles/list", {"organization": org}, token=rotated_token, status=403)
        request("refresh", {"organization": org}, cookie=rotated_cookie, status=403)
        canaries = [phrase, phc, marker, *(factor.secret for factor in factors), *tokens, rotated_token,
                    *(cookie.split("=", 1)[1] for cookie in (*cookies, rotated_cookie))]
        audit = observer.execute("SELECT metadata::text FROM faceaccess.audit_log").fetchall()
        absent(canaries, json.dumps(audit) + (root / "postgres.log").read_text(errors="replace") + "".join(path.read_text(errors="replace") for path in logs))
        print("45.2 passed: protected HTTPS, actual database outage/restart, Step 43–44 login/refresh/replay compatibility and sensitive-data redaction", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"45.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"45.2 database SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"45.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
