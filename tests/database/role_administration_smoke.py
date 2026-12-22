"""Focused Step 45.1 implementation checks. Full acceptance belongs to 45.2."""

import multiprocessing as mp
import secrets
import sys
import time
import traceback
from contextlib import ExitStack
from functools import partial
from pathlib import Path
from uuid import uuid4

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, api, connect, require, verify_target_environment
from activation_runtime_integration import custody
from administrator_login_acceptance import audit_failure
from administrator_login_smoke import activate, post, provision, start_worker
from backend.activation_crypto import create_password_hash
from backend.activation_runtime import PrivateClient, RemoteCustody, SharedAdmission
from backend.administrator_auth import create_administrator_app


def fixture_user(observer, org, role):
    # General user onboarding is outside this slice. Use synthetic subordinate records only.
    return observer.execute("""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,is_active,updated_at)
        VALUES(%s,%s,'Synthetic','User',%s,true,clock_timestamp()) RETURNING user_id""",
        (org, role, "test-" + uuid4().hex)).fetchone()["user_id"]


def fixture_family(observer, org, user, method):
    # Both legacy and MFA-marked session families must be invalidated by the same assignment.
    sid = observer.execute("""INSERT INTO faceaccess.auth_session(organization_id,user_id,created_at,expires_at,last_seen_at,
        idle_expires_at,authentication_method,mfa_verified_at)
        VALUES(%s,%s,statement_timestamp(),statement_timestamp()+interval '1 hour',statement_timestamp(),
        statement_timestamp()+interval '15 minutes',%s,CASE WHEN %s='PASSWORD_TOTP' THEN statement_timestamp() END)
        RETURNING session_id""", (org, user, method, method)).fetchone()["session_id"]
    observer.execute("""INSERT INTO faceaccess.auth_refresh_token(organization_id,session_id,token_hash,issued_at,expires_at)
        VALUES(%s,%s,%s,statement_timestamp(),statement_timestamp()+interval '15 minutes')""", (org, sid, secrets.token_bytes(32)))
    return sid


def family_state(observer, org, sid):
    return observer.execute("""SELECT s.revoked_at IS NOT NULL AS session_revoked,
        bool_and(t.revoked_at IS NOT NULL) AS tokens_revoked FROM faceaccess.auth_session s
        JOIN faceaccess.auth_refresh_token t USING (organization_id,session_id)
        WHERE s.organization_id=%s AND s.session_id=%s GROUP BY s.revoked_at""", (org, sid)).fetchone()


def permission_denied(port, role, query, parameters=()):
    with connect(port, SERVICE_LOGINS[role], "role_smoke_acl") as conn:
        try:
            conn.execute(query, parameters)
        except psycopg.errors.InsufficientPrivilege:
            conn.rollback()
        else:
            raise AssertionError("Unauthorized database access succeeded")


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable owner")
    SERVICE_LOGINS.update({role: f"fa_step43_{role}" for role in ("login_password", "login_mfa", "login_session", "role_admin")})
    with ExitStack() as stack:
        observer = stack.enter_context(connect(port, admin, "role_smoke_observer", autocommit=True))
        target = observer.execute("SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data").fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"], "Unexpected database target")
        root = Path(target["data"]).parent
        phrase = "Synthetic role test " + secrets.token_urlsafe(20)
        phc = create_password_hash(phrase)
        endpoint, _ = stack.enter_context(custody(AESGCM.generate_key(bit_length=256)))
        subject, other = provision(port, phc), provision(port, phc)
        org, other_org = subject.organization_id, other.organization_id
        otp = activate(port, subject, phrase, RemoteCustody(PrivateClient(endpoint)))
        require(observer.execute("SELECT count(*) AS n FROM faceaccess.auth_session").fetchone()["n"] == 0,
                "Step 43 created a session")
        roles = {row["name"]: row["role_id"] for row in observer.execute(
            "SELECT name,role_id FROM faceaccess.role WHERE organization_id=%s", (org,)).fetchall()}
        foreign_role = observer.execute("SELECT role_id FROM faceaccess.role WHERE organization_id=%s AND name='Visitor'", (other_org,)).fetchone()["role_id"]
        user = fixture_user(observer, org, roles["Visitor"])
        unrelated = fixture_user(observer, org, roles["Visitor"])
        foreign_user = fixture_user(observer, other_org, foreign_role)
        initial_families = [fixture_family(observer, org, user, kind) for kind in ("PASSWORD", "PASSWORD_TOTP")]
        unaffected = fixture_family(observer, org, unrelated, "PASSWORD")
        foreign_family = fixture_family(observer, other_org, foreign_user, "PASSWORD")

        permission_denied(port, "role_admin", "SELECT secret_hash FROM faceaccess.user_credential")
        permission_denied(port, "role_admin", "UPDATE faceaccess.role SET is_system_role=true")
        permission_denied(port, "login_session", "SELECT faceaccess_api.admin_role_list(%s,1,1,1,0)", (org,))
        permission_denied(port, "role_admin", "SELECT faceaccess.current_tenant_id()")
        permission_denied(port, "role_admin", "SET ROLE faceaccess_role_admin_owner")
        permission_denied(port, "role_admin", "SELECT faceaccess_auth_internal.role_admin_live(%s,1,1,1)", (org,))
        require(observer.execute("""SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS forced
            FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
            WHERE n.nspname='faceaccess' AND relkind='r' AND relname<>'schema_migrations'""").fetchone() == {"n": 23, "forced": True},
            "Table count or forced RLS regressed")

        now = [time.monotonic()]
        limiter = SharedAdmission(monotonic=lambda: now[0])
        now[0] += 300
        peer_password, peer_mfa = mp.Pipe()
        password, ppid = start_worker(stack, port, "login_password", limiter, proof=peer_password)
        mfa, mpid = start_worker(stack, port, "login_mfa", limiter, proof=peer_mfa, key_channel=endpoint)
        sessions, spid = start_worker(stack, port, "login_session", limiter)
        administration, apid = start_worker(stack, port, "role_admin", limiter)
        require(len({ppid, mpid, spid, apid}) == 4, "Administration worker not separated")
        build = partial(create_administrator_app, password=PrivateClient(password), mfa=PrivateClient(mfa),
                        sessions=PrivateClient(sessions), administration=PrivateClient(administration),
                        signing_key=Ed25519PrivateKey.generate())
        origin, context = stack.enter_context(tls_server(build, root))
        request = partial(post, origin, context)
        issued, cookie = request("login", {"organization": org, "username": "admin", "password": phrase, "code": otp.now()}, status=200)
        token = issued["access_token"]
        request("probe", {"organization": org}, token=token, status=204)

        def call(path, status=200, **data):
            # Keep the provisional shared admission window from masking independent focused checks.
            now[0] += 300
            result, _ = request("roles/" + path, dict({"organization": org}, **data), token=token, status=status)
            if status != 200:
                require(result == {"status": "denied"}, "Role failure exposed details")
            return result

        def mutate(path, status=200, **fields):
            return call(path, status, request_id=str(uuid4()), **fields)

        page = call("list", after=0)
        all_roles = page["roles"] + call("list", after=page["next_after"])["roles"]
        require({row["role_id"] for row in all_roles} == set(roles.values()), "Tenant role listing mismatch")
        require(call("user", user_id=user) == {"user_id": user, "role_id": roles["Visitor"]}, "User role lookup failed")
        call("list", 403, organization=other_org)
        call("user", 403, user_id=foreign_user)
        spec = {"name": "Front desk \u00e9", "description": "Synthetic delegated duties", "capabilities": ["view_access_logs"]}
        mutate("create", 403, proposed=dict(spec, name=" administrator "))
        mutate("create", 403, proposed=dict(spec, name="Receptionist\u00a0/ Operator"))
        mutate("create", 403, proposed=dict(spec, capabilities=["manage_roles"]))
        mutate("create", 403, proposed=dict(spec, capabilities=["view_access_logs", "view_access_logs"]))
        custom = mutate("create", proposed=spec)["target_id"]
        protected_spec = next(row for row in all_roles if row["name"] == "Receptionist/Operator")
        protected_spec = {key: protected_spec[key] for key in ("name", "description", "capabilities")}
        mutate("update", 403, role_id=roles["Receptionist/Operator"], expected=protected_spec, proposed=spec)
        mutate("assign", 403, user_id=subject.user_id, expected_role_id=roles["Administrator"], role_id=custom)
        mutate("assign", 403, user_id=user, expected_role_id=roles["Visitor"], role_id=roles["Administrator"])
        mutate("assign", 403, user_id=user, expected_role_id=roles["Visitor"], role_id=foreign_role)

        # Inject a success-audit failure after assignment and revocation have run.
        with audit_failure(observer, "admin_role_assigned"):
            mutate("assign", 503, user_id=user, expected_role_id=roles["Visitor"], role_id=custom)
        require(call("user", user_id=user)["role_id"] == roles["Visitor"], "Failed audit changed role")
        require(all(family_state(observer, org, sid) == {"session_revoked": False, "tokens_revoked": False}
                    for sid in initial_families), "Failed audit left partial revocations")
        mutate("assign", user_id=user, expected_role_id=roles["Visitor"], role_id=custom)
        require(call("user", user_id=user)["role_id"] == custom, "Assignment did not commit")
        require(all(family_state(observer, org, sid) == {"session_revoked": True, "tokens_revoked": True}
                    for sid in initial_families), "Assignment did not revoke both families")
        mutate("delete", 403, role_id=custom, expected=spec)
        edit_families = [fixture_family(observer, org, user, kind) for kind in ("PASSWORD", "PASSWORD_TOTP")]
        updated = dict(spec, description="Updated synthetic duties", capabilities=["manual_gate_control", "view_access_logs"])
        mutate("update", role_id=custom, expected=spec, proposed=updated)
        require(all(family_state(observer, org, sid) == {"session_revoked": True, "tokens_revoked": True}
                    for sid in edit_families), "Capability change did not revoke both families")
        mutate("update", 403, role_id=custom, expected=spec, proposed=updated)
        mutate("assign", user_id=user, expected_role_id=custom, role_id=roles["Receptionist/Operator"])
        mutate("delete", role_id=custom, expected=updated)
        require(observer.execute("SELECT count(*) AS n FROM faceaccess.role WHERE organization_id=%s AND role_id=%s", (org, custom)).fetchone()["n"] == 0,
                "Unassigned role deletion failed")
        require(family_state(observer, org, unaffected) == {"session_revoked": False, "tokens_revoked": False}
                and family_state(observer, other_org, foreign_family) == {"session_revoked": False, "tokens_revoked": False},
                "Unrelated or foreign session revoked")
        print("45.1 passed: tenant reads, role CRUD and assignment, protected roles, delegation denials, atomic family revocation and audit rollback", flush=True)

        # The genuine session remains valid for listing after the sensitive-action window expires.
        sid = int(jwt.decode(token, options={"verify_signature": False})["sid"])
        observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '6 minutes',
            mfa_verified_at=clock_timestamp()-interval '5 minutes 1 second' WHERE organization_id=%s AND session_id=%s""", (org, sid))
        call("list")
        mutate("create", 403, proposed=spec)
        receipts = observer.execute("""SELECT action,outcome,actor_user_id,metadata FROM faceaccess.audit_log
            WHERE organization_id=%s AND action LIKE %s""", (org, "admin_role_%")).fetchall()
        require(sum(row["outcome"] == "SUCCESS" for row in receipts) == 5 and
                all(row["actor_user_id"] == subject.user_id for row in receipts), "Incorrect success or actor audit evidence")
        now[0] += 300
        request("logout", {"organization": org}, cookie=cookie, status=204)
        call("list", 403)
        require(observer.execute("SELECT is_active FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s",
                (org, subject.user_id)).fetchone()["is_active"], "Protected administrator lost eligibility")
        print("45.1 passed: actual non-superuser service restrictions, five-minute freshness, audit actor binding, Step 43 activation and Step 44 login/logout", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"45.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"45.1 database SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"45.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
