"""Consolidated Step 46.2 acceptance using authenticated disposable database roles."""

import json
import secrets
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

import psycopg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.types.json import Jsonb

from activation_concurrency import SERVICE_LOGINS, api, connect, require, verify_target_environment
from activation_end_to_end import absent
from activation_runtime_integration import custody, provision
from administrator_login_acceptance import Fixture, audit_failure
from administrator_login_smoke import activate
from backend.activation_crypto import create_password_hash
from backend.activation_runtime import PrivateClient, RemoteCustody
from role_administration_acceptance import expect_error, family, role_ids, state_is
from role_administration_smoke import fixture_user, permission_denied
from user_management_smoke import UserChecks, revision


class Users(UserChecks):
    def connection(self):
        return connect(self.port, SERVICE_LOGINS["user_admin"], "accept46_service")

    def call(self, name, *arguments):
        with self.connection() as conn:
            return api(conn, "admin_user_" + name, (*self.binding, *arguments))

    def race(self, *operations, before_release=None):
        return Fixture(self.port, self.observer, None).race(
            self.org, *operations, before_release=before_release, application_pattern="accept46_%")

    def receipt(self, request):
        return self.observer.execute("""SELECT actor_user_id,action,target_type,target_id,outcome,metadata
            FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s ORDER BY audit_log_id""",
            (self.org, request)).fetchall()


def roster_and_privileges(users, foreign, visitor, subject, protected, marker):
    org, sid, actor, exp = users.binding
    target = subject["user_id"]
    names = {"create", "list", "get", "profile", "lifecycle", "contact_write", "contact_read"}
    routines = users.observer.execute("""SELECT p.proname, pg_get_userbyid(p.proowner) AS owner, p.prosecdef,
        has_function_privilege('faceaccess_user_admin',p.oid,'EXECUTE') AS allowed,
        EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='faceaccess_api'""").fetchall()
    require({r["proname"] for r in routines if r["allowed"]} == {"admin_user_" + name for name in names}
            and all(r["owner"] == "faceaccess_user_admin_owner" and r["prosecdef"] and not r["public"]
                    for r in routines if r["allowed"]), "Unexpected user-service API grants")
    roles = users.observer.execute("""SELECT rolcanlogin,rolsuper,rolcreaterole,rolbypassrls
        FROM pg_roles WHERE rolname IN ('faceaccess_user_admin','faceaccess_user_admin_owner')""").fetchall()
    require(len(roles) == 2 and not any(any(row.values()) for row in roles), "User-service role can log in or elevate")
    privileges = users.row("""SELECT
        has_column_privilege('faceaccess_user_admin_owner','faceaccess.user_credential','secret_hash','SELECT') AS password,
        has_column_privilege('faceaccess_user_admin_owner','faceaccess.user_credential','mfa_secret_encrypted','SELECT') AS factor,
        has_column_privilege('faceaccess_user_admin_owner','faceaccess.face_data','embedding_encrypted','SELECT') AS template,
        EXISTS (SELECT FROM pg_class WHERE relkind='r' AND pg_get_userbyid(relowner) IN
            ('faceaccess_user_admin','faceaccess_user_admin_owner')) AS table_owner""")
    require(not any(privileges.values()), "User-service owner can access credential/template secrets or owns tables")
    for role, sql in (
        ("user_admin", "SET ROLE faceaccess_user_admin_owner"),
        ("user_admin", "SET ROLE faceaccess_role_admin"),
        ("user_admin", "SELECT faceaccess.set_tenant_context(1)"),
        ("user_admin", "SELECT faceaccess_auth_internal.user_admin_protected(1,1,now())"),
        ("user_admin", "UPDATE faceaccess.app_user SET email_verified_at=now()"),
        ("user_admin", "SELECT secret_hash FROM faceaccess.user_credential"),
        ("role_admin", "SELECT faceaccess_api.admin_user_get(1,1,1,1,1)"),
        ("login_session", "SELECT faceaccess_api.admin_user_get(1,1,1,1,1)"),
    ):
        permission_denied(users.port, role, sql)

    with users.connection() as conn:
        require(api(conn, "admin_user_get", (*users.binding, target))["admin_user_get"] == subject,
                "Authorized profile projection failed")
        conn.commit()
        require(conn.execute("SELECT nullif(current_setting('app.organization_id',true),'') AS org").fetchone()["org"] is None,
                "Transaction context leaked")
        for binding in ((foreign.org, sid, actor, exp), (org, foreign.binding[1], actor, exp),
                        (org, sid, foreign.binding[2], exp)):
            require(api(conn, "admin_user_get", (*binding, target))["admin_user_get"] is None,
                    "Mismatched tenant/session/actor disclosed profile")
            conn.rollback()
        conn.execute("SELECT set_config('app.organization_id',%s,true)", (str(org),))
        conn.execute("SELECT set_config('app.tenant_context_stamp',pg_current_xact_id()::text||':'||%s,true)", (str(org),))
        expect_error(lambda: api(conn, "admin_user_create", (org, foreign.binding[1], actor, exp, uuid4(), visitor,
                     "Synthetic", "Denied", marker)), "42501")
        conn.rollback()
        require(api(conn, "admin_user_list", (*foreign.binding, 0, None, None))["admin_user_list"] is not None,
                "Second eligible tenant failed on reused connection")
    with connect(users.port, users.observer.info.user, "accept46_rls_probe") as conn:
        conn.execute("SET LOCAL ROLE faceaccess_user_admin_owner")
        require(conn.execute("SELECT user_id FROM faceaccess.app_user").fetchall() == [], "Owner bypassed missing context")
        for invalid in ("bad", "9223372036854775808", str(org)):
            conn.execute("SELECT set_config('app.organization_id',%s,true),set_config('app.tenant_context_stamp','0:1',true)", (invalid,))
            require(conn.execute("SELECT user_id FROM faceaccess.app_user").fetchall() == [],
                    "Owner bypassed malformed, overflowing or stale context")
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        visible = conn.execute("SELECT DISTINCT organization_id FROM faceaccess.app_user").fetchall()
        require(visible == [{"organization_id": org}], "Existing forced RLS did not scope owner")
        conn.rollback()
    require(users.value("get", actor) is None and users.value("get", protected) is None
            and users.value("get", foreign.binding[2]) is None, "Protected identity disclosed")
    require(users.write("lifecycle", "SOFT_DELETE", protected,
                        users.row("SELECT updated_at FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s", org, protected)["updated_at"],
                        True) is None, "Protected peer could be deleted")
    require(users.write("create", visitor, " ", "Synthetic", "bad") is None
            and users.write("create", visitor, "Synthetic", "Fixture", "bad\nuser") is None
            and users.write("create", visitor, "x" * 101, "Synthetic", "bad") is None
            and users.value("list", -1, True, None) is None
            and users.value("list", 0, True, "x" * 101) is None, "Malformed roster input accepted")
    for offset in range(51):
        username = f"{marker}_\\{offset:02d}"
        require(users.write("create", visitor, "Synthetic", "Page", username) is not None, "Roster fixture insert failed")
    prefix = marker.upper() + "_\\"
    first = users.value("list", 0, None, prefix)
    second = users.value("list", first["next_after"], True, prefix)
    rows = first["users"] + second["users"]
    ids = [row["user_id"] for row in rows]
    require(len(first["users"]) == 50 and len(second["users"]) == 1 and second["next_after"] is None
            and ids == sorted(set(ids)) and first["next_after"] == ids[49] and all(set(row) == set(subject) for row in rows),
            "Roster cursor, literal prefix or projection is incorrect")
    require(foreign.value("list", 0, True, prefix) == {"users": [], "next_after": None}, "Roster disclosed a foreign tenant")
    print("46.2 passed: bounded roster, literal search, profile fields, protected identities, API and owner privileges, reused tenant context", flush=True)


def contact_checks(users, foreign, profile, contact_marker):
    uid = profile["user_id"]
    key_ref, nonce = b"test.contact", secrets.token_bytes(12)
    custody = AESGCM(AESGCM.generate_key(bit_length=256))
    aad = f"FA_CONTACT_V1|{users.org}|{uid}|EMAIL|".encode() + key_ref
    ciphertext = custody.encrypt(nonce, contact_marker, aad)
    value = bytes((1, len(key_ref))) + key_ref + nonce + ciphertext
    invalid = (b"plaintext", b"\x02" + value[1:], b"\x01\x00" + value[2:],
               b"\x01\x41" + b"x" * 100, b"\x01\x01/" + b"x" * 29, value + b"x" * 1024, value[:31])
    for bad in invalid:
        require(users.write("contact_write", uid, revision(profile), "EMAIL", bad) is None, "Malformed contact envelope accepted")
    require(users.write("contact_write", uid, revision(profile), "SMS", value) is None, "Unsupported channel accepted")
    changed = users.write("contact_write", uid, revision(profile), "EMAIL", value)
    request = uuid4()
    exact = users.call("contact_read", request, uid, "EMAIL")
    require(changed is not None and changed["email_present"] and not changed["email_verified"]
            and exact == {"envelope": value, "verified_at": None}, "Encrypted contact or verification projection altered")
    require(custody.decrypt(nonce, exact["envelope"][2 + len(key_ref) + 12:], aad) == contact_marker,
            "Stored envelope did not round-trip")
    for other_aad in (aad.replace(b"|EMAIL|", b"|WHATSAPP|"),
                      f"FA_CONTACT_V1|{foreign.org}|{uid}|EMAIL|".encode() + key_ref,
                      f"FA_CONTACT_V1|{users.org}|{uid+1}|EMAIL|".encode() + key_ref):
        try:
            custody.decrypt(nonce, ciphertext, other_aad)
        except InvalidTag:
            continue
        raise AssertionError("Synthetic envelope authenticated with different AAD")
    require(users.call("contact_read", request, uid, "EMAIL") is None
            and foreign.call("contact_read", uuid4(), uid, "EMAIL") is None
            and users.write("contact_write", uid, revision(profile), "EMAIL", None) is None, "Contact replay or cross-tenant access succeeded")
    require(users.receipt(request) == [
        {"actor_user_id": users.binding[2], "action": "admin_user_contact_read", "target_type": "app_user",
         "target_id": uid, "outcome": "SUCCESS", "metadata": {"role_id": changed["role_id"], "fields": ["email"],
             "previous_active": True, "active": True, "counts": {}}},
        {"actor_user_id": users.binding[2], "action": "admin_user_contact_read", "target_type": "app_user",
         "target_id": None, "outcome": "DENIED", "metadata": {"reason": "not_authorized"}},
    ], "Exact contact receipt or generic replay denial is incorrect")
    removed = users.write("contact_write", uid, revision(changed), "EMAIL", None)
    require(removed is not None and not removed["email_present"] and
            users.call("contact_read", uuid4(), uid, "EMAIL") == {"envelope": None, "verified_at": None},
            "Explicit contact removal failed")
    print("46.2 passed: ciphertext framing, exact read and removal, local AAD binding, no verification authority, scoped replay denial", flush=True)
    return removed, value


def authorization_boundaries(users, profile, visitor):
    org, sid, actor, _ = users.binding
    target = profile["user_id"]
    fields = "created_at,expires_at,last_seen_at,idle_expires_at,mfa_verified_at"
    where = " WHERE organization_id=%s AND session_id=%s"
    original = users.row("SELECT " + fields + " FROM faceaccess.auth_session" + where, org, sid)

    def dates(changes, *values):
        users.observer.execute("UPDATE faceaccess.auth_session SET " + changes + where, (*values, org, sid))

    def restore():
        dates(",".join(col + "=%s" for col in fields.split(",")), *original.values())

    def wait_deadline(deadline):
        query = "SELECT " + deadline + " <= clock_timestamp() AS expired FROM faceaccess.auth_session" + where
        require(not users.row(query, org, sid)["expired"], "Deadline passed before observed lock wait")
        while not users.row(query, org, sid)["expired"]:
            time.sleep(.02)

    def create():
        return users.write("create", visitor, "Synthetic", "Expiry", uuid4().hex)

    dates("created_at=statement_timestamp()-interval '6 minutes',mfa_verified_at=statement_timestamp()-interval '4 minutes 57 seconds'")
    require(create() is not None and users.call("contact_read", uuid4(), target, "EMAIL") is not None, "Fresh action denied")
    stale = users.race(create, lambda: users.call("contact_read", uuid4(), target, "EMAIL"),
                       before_release=lambda: wait_deadline("mfa_verified_at+interval '5 minutes'"))
    require(stale == [None, None] and users.value("get", target) is not None, "Five-minute cutoff or general read window is wrong")
    restore()
    for changes, deadline in (
        ("idle_expires_at=statement_timestamp()+interval '2 seconds',last_seen_at=statement_timestamp()", "idle_expires_at"),
        ("expires_at=statement_timestamp()+interval '2 seconds',idle_expires_at=statement_timestamp()+interval '2 seconds',last_seen_at=statement_timestamp()", "expires_at"),
        ("created_at=statement_timestamp()-interval '16 minutes',mfa_verified_at=statement_timestamp()-interval '14 minutes 58 seconds'", "mfa_verified_at+interval '15 minutes'"),
    ):
        dates(changes)
        require(users.value("get", target) is not None, "Read denied before session deadline")
        require(users.race(lambda: users.value("get", target), before_release=lambda: wait_deadline(deadline)) == [None],
                "Read survived exact session deadline")
        restore()
    dates("mfa_verified_at=statement_timestamp()+interval '1 minute'")
    require(users.value("get", target) is None and create() is None, "Future MFA authorized operation")
    restore()
    expiry = int(time.time()) + 3
    short = Users(users.port, users.observer, (org, sid, actor, expiry))
    require(short.value("get", target) is not None, "Read denied before trusted gateway expiry")
    require(users.race(lambda: short.value("get", target),
                       before_release=lambda: wait_deadline(f"to_timestamp({expiry})")) == [None], "Trusted gateway expiry ignored")
    print("46.2 passed: pre/post fresh MFA, general MFA, idle, absolute and trusted JWT expiry during real advisory waits", flush=True)


def authority_changes(users, profile, visitor):
    org, sid, actor, exp = users.binding
    target = profile["user_id"]

    def create():
        return users.write("create", visitor, "Synthetic", "Authority", uuid4().hex)

    admin = role_ids(users.observer, org)["Administrator"]
    # The observer changes policy under the same lock while a genuine service call is queued.
    def remove_capability():
        users.observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code='manage_users'",
                               (org, admin))
    require(users.race(create, before_release=remove_capability) == [None], "Waiting write retained removed authority")
    users.observer.execute("INSERT INTO faceaccess.role_capability(organization_id,role_id,capability_code) VALUES(%s,%s,'manage_users')", (org, admin))
    require(users.value("get", target) is None, "Revoked session revived when capability returned")
    # Editing credential expiry revokes the old family. Create a new fixture session while the
    # original credential is still valid so the test isolates time passing from revocation triggers.
    users.observer.execute("""UPDATE faceaccess.user_credential SET expires_at=clock_timestamp()+interval '3 seconds'
        WHERE organization_id=%s AND user_id=%s AND credential_type='PASSWORD'""", (org, actor))
    new_sid = family(users.observer, org, actor, "PASSWORD_TOTP")
    new = Users(users.port, users.observer, (org, new_sid, actor, exp))

    def wait_credential():
        query = """SELECT expires_at<=clock_timestamp() AS expired FROM faceaccess.user_credential
            WHERE organization_id=%s AND user_id=%s AND credential_type='PASSWORD'"""
        require(not users.row(query, org, actor)["expired"], "Credential expired before observed wait")
        while not users.row(query, org, actor)["expired"]:
            time.sleep(.02)

    require(new.value("get", target) is not None, "Live family denied before credential expiry")
    require(users.race(lambda: new.value("get", target), before_release=wait_credential) == [None],
            "Credential expiry during advisory wait did not deny authorization")
    require(users.row("SELECT revoked_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s", org, sid)["revoked_at"] is not None,
            "Capability change failed to revoke the original session")
    print("46.2 passed: capability removal, durable session revocation and exact credential expiry under tenant lock", flush=True)


def audit_and_faults(users, profile, families):
    org, _, actor, _ = users.binding
    target = profile["user_id"]
    request = uuid4()
    args = (request, target, revision(profile), profile["first_name"], profile["last_name"], profile["username"] + "-changed")
    with users.connection() as conn:
        require(api(conn, "admin_user_profile", (*users.binding, *args))["admin_user_profile"] is not None,
                "Explicit rollback fixture failed to stage")
        conn.rollback()
    with audit_failure(users.observer, "admin_user_profile"):
        expect_error(lambda: users.value("profile", *args), "P0001")
    with users.observer.transaction():
        users.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (org,))
        expect_error(lambda: users.value("profile", *args), "55P03")
    require(users.value("get", target) == profile and not users.receipt(request) and
            state_is(users.observer, org, families, False), "Fault left profile, session family or receipt changes")
    require(users.value("profile", *args) is not None and users.value("profile", *args) is None
            and state_is(users.observer, org, families, True), "Safe retry or username family invalidation failed")
    good = {"fields": ["username"], "role_id": profile["role_id"], "previous_active": True, "active": True,
            "counts": {"sessions": 2, "opens": 0}}
    success, denial = users.receipt(request)
    require(success == {"actor_user_id": actor, "target_type": "app_user", "target_id": target,
             "action": "admin_user_profile", "outcome": "SUCCESS", "metadata": good}
            and denial["target_id"] is None and denial["metadata"] == {"reason": "not_authorized"},
            "Mutation receipt or duplicate denial did not match committed state")
    insert = """INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,request_id,metadata)
        VALUES(%s,'USER',%s,'admin_user_profile','app_user',%s,'SUCCESS',%s,%s)"""
    with connect(users.port, users.observer.info.user, "accept46_audit") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        conn.execute("SET LOCAL ROLE faceaccess_user_admin_owner")
        for bad in (dict(good, secret="invalid"), dict(good, role_id="42"), dict(good, counts={"opens": -1})):
            def malformed():
                with conn.transaction():
                    conn.execute(insert, (org, actor, target, uuid4(), Jsonb(bad)))
            expect_error(malformed, "42501")
        expect_error(lambda: conn.execute(insert, (org, actor, target, request, Jsonb(good))), "23505")
        conn.rollback()
    with connect(users.port, users.observer.info.user, "accept46_audit_guard") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        conn.execute("GRANT SELECT,INSERT,UPDATE,DELETE ON faceaccess.audit_log TO faceaccess_provisioning_owner")
        conn.execute("CREATE POLICY test_46_audit_probe ON faceaccess.audit_log FOR ALL TO faceaccess_provisioning_owner USING (true) WITH CHECK (true)")
        conn.execute("SET LOCAL ROLE faceaccess_provisioning_owner")
        conn.execute("""INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,outcome)
            VALUES(%s,'SYSTEM','test_46_control','app_user','SUCCESS')""", (org,))
        require(conn.execute("DELETE FROM faceaccess.audit_log WHERE action='test_46_control'").rowcount == 1 and
                conn.execute("UPDATE faceaccess.audit_log SET metadata='{}' WHERE request_id=%s", (request,)).rowcount == 0 and
                conn.execute("DELETE FROM faceaccess.audit_log WHERE request_id=%s", (request,)).rowcount == 0,
                "Audit tampering allowed or restrictive guard control failed")
        expect_error(lambda: conn.execute(insert, (org, actor, target, uuid4(), Jsonb(good))), "42501")
        conn.rollback()
    print("46.2 passed: explicit rollback, audit failure, real lock timeout, safe correlation retry, typed receipts and forgery/tamper denial", flush=True)
    return users.value("get", target)


def concurrency_and_history(users, foreign, profile, phc):
    org, target = users.org, profile["user_id"]
    roles = role_ids(users.observer, org)

    def change(last, current):
        return users.write("profile", target, revision(current), current["first_name"], last, current["username"])

    def assign():
        with connect(users.port, SERVICE_LOGINS["role_admin"], "accept46_role_admin") as conn:
            return api(conn, "admin_role_change", (*users.binding, uuid4(), "assign", target,
                       Jsonb(roles["Visitor"]), Jsonb(roles["Authorized User"])))["admin_role_change"]

    edits = users.race(lambda: change("First", profile), lambda: change("Second", profile))
    require(sum(edit is not None for edit in edits) == 1, "Competing profile writers both won or lost")
    winner = next(edit for edit in edits if edit is not None)
    role, edit = users.race(assign, lambda: change("Concurrent", winner))
    profile = users.value("get", target)
    require(role == {"target_id": target} and profile["role_id"] == roles["Authorized User"]
            and profile["last_name"] == (winner if edit is None else edit)["last_name"], "Role/profile race left inconsistent state")
    resource = users.dependent_fixture(target, phc)
    point, device, access, face, consent, credential = resource
    historical_grant = users.row("""INSERT INTO faceaccess.permission(organization_id,user_id,zone_id,status,updated_at)
        SELECT organization_id,user_id,zone_id,'REVOKED',updated_at FROM faceaccess.permission
        WHERE organization_id=%s AND user_id=%s RETURNING permission_id,updated_at""", org, target)
    first_families = [family(users.observer, org, target, method) for method in ("PASSWORD", "PASSWORD_TOTP")]
    pending_open = users.command(target, resource)
    egress = users.command(target, resource, "CLOSE", "MANUAL")
    stopped = users.command(target, resource, "STOP", "MANUAL")
    gate_event = users.row("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,device_id,gate_command_id,
        event_id,event_type,severity,occurred_at) VALUES(%s,%s,%s,%s,%s,'EMERGENCY_EGRESS','INFO',clock_timestamp()) RETURNING gate_event_id""",
        org, point, device, egress, uuid4())["gate_event_id"]
    processing = users.job(target, access, "WHATSAPP", "PROCESSING")
    sent = users.job(target, access, "EMAIL", "SENT")
    users.observer.execute("UPDATE faceaccess.notification SET provider_route='test' WHERE organization_id=%s AND notification_id=%s", (org, sent))
    delivery = users.row("""INSERT INTO faceaccess.notification_delivery_event(organization_id,notification_id,channel,provider_route,
        provider_event_key,delivery_status) VALUES(%s,%s,'EMAIL','test',%s,'DELIVERED') RETURNING delivery_event_id""",
        org, sent, uuid4().hex)["delivery_event_id"]
    term = users.row("SELECT start_at,end_at FROM faceaccess.user_access_plan WHERE organization_id=%s AND user_id=%s", org, target)
    control = foreign.value("list", 0, True, None)

    def lifecycle(op, current):
        return users.write("lifecycle", op, target, revision(current), current["is_active"])

    results = users.race(lambda: lifecycle("SUSPEND", profile), lambda: lifecycle("SUSPEND", profile))
    require(sum(result is not None for result in results) == 1, "Concurrent suspensions did not commit exactly once")
    suspended = next(result for result in results if result is not None)
    require(state_is(users.observer, org, first_families, True) and users.command_status(pending_open) == "CANCELLED"
            and users.job_state(processing) == {"status": "CANCELLED", "claim_id": None, "claimed_until": None, "next_attempt_at": None},
            "Suspension left a current authorization or worker lease")
    # Resumed workers use the tenant lock and inspect their prior claims/entry proof after suspension.
    with users.observer.transaction():
        users.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (org,))
        require(users.row("""SELECT u.is_active,p.status AS grant_status,t.status AS term_status
            FROM faceaccess.app_user u JOIN faceaccess.permission p USING (organization_id,user_id)
            JOIN faceaccess.user_access_plan t USING (organization_id,user_id)
            WHERE u.organization_id=%s AND u.user_id=%s AND p.permission_id<>%s FOR UPDATE OF u""",
            org, target, historical_grant["permission_id"])
            == {"is_active": False, "grant_status": "SUSPENDED", "term_status": "SUSPENDED"},
            "Post-lock dependent authorization still eligible")
        require(users.command_status(pending_open) == "CANCELLED" and users.job_state(processing)["claim_id"] is None,
                "Resumed work retained its cancelled authorization")
    restored = lifecycle("REACTIVATE", suspended)
    require(restored is not None and restored["is_active"] and state_is(users.observer, org, first_families, True)
            and users.command_status(pending_open) == "CANCELLED" and users.job_state(processing)["status"] == "CANCELLED",
            "Reactivation renewed old authorization")
    final_open = users.command(target, resource)
    predelete = lifecycle("SUSPEND", restored)
    require(predelete is not None, "Second suspension failed")
    # Stage deletion on an authenticated connection, then queue a reactivation carrying the current
    # pre-deletion revision. It must observe the committed deletion after the lock is released.
    with users.connection() as deleter, users.connection() as reactivator, ThreadPoolExecutor(max_workers=1) as pool:
        deleted = api(deleter, "admin_user_lifecycle", (*users.binding, uuid4(), "SOFT_DELETE", target,
                      revision(predelete), False))["admin_user_lifecycle"]
        future = pool.submit(api, reactivator, "admin_user_lifecycle", (*users.binding, uuid4(), "REACTIVATE", target,
                             revision(predelete), False))
        try:
            deadline = time.monotonic() + 3
            while not users.row("SELECT %s=ANY(pg_blocking_pids(%s)) AS waiting", deleter.info.backend_pid,
                                reactivator.info.backend_pid)["waiting"]:
                require(time.monotonic() < deadline, "Reactivation did not wait for uncommitted deletion")
                time.sleep(.02)
            deleter.commit()
        finally:
            deleter.rollback()
        stale = future.result(timeout=8)["admin_user_lifecycle"]
    require(deleted is not None and deleted["deleted"] and stale is None and users.value("get", target) is None,
            "Terminal deletion from suspension or stale competing reactivation behaved incorrectly")
    require(users.row("""SELECT status,start_at,end_at FROM faceaccess.user_access_plan WHERE organization_id=%s AND user_id=%s""",
                      org, target) == dict(term, status="REVOKED") and
            users.row("""SELECT count(*) AS n,bool_and(status='REVOKED') AS revoked FROM faceaccess.permission
                WHERE organization_id=%s AND user_id=%s""", org, target) == {"n": 2, "revoked": True}
            and users.row("SELECT status,updated_at FROM faceaccess.permission WHERE organization_id=%s AND permission_id=%s",
                          org, historical_grant["permission_id"]) == {"status": "REVOKED", "updated_at": historical_grant["updated_at"]}
            and users.row("SELECT status FROM faceaccess.permission WHERE organization_id=%s AND plan_id IS NOT NULL", org)["status"] == "ACTIVE"
            and users.row("SELECT revoked_at FROM faceaccess.user_credential WHERE organization_id=%s AND credential_id=%s", org, credential)["revoked_at"] is not None,
            "Terminal deletion left authority or changed shared plan and term dates")
    require(users.row("SELECT withdrawal_reason FROM faceaccess.biometric_consent WHERE organization_id=%s AND consent_id=%s", org, consent)
            == {"withdrawal_reason": "ACCOUNT_DELETED"} and
            users.row("SELECT face_data_id FROM faceaccess.face_data WHERE organization_id=%s AND face_data_id=%s", org, face) is None
            and users.row("SELECT status,face_data_id FROM faceaccess.gate_command WHERE organization_id=%s AND gate_command_id=%s", org, final_open)
            == {"status": "CANCELLED", "face_data_id": None}, "Biometric deletion failed or command history not preserved")
    require(users.job_state(sent)["status"] == "SENT" and users.command_status(egress) == "PENDING" and users.command_status(stopped) == "PENDING"
            and users.row("SELECT user_id FROM faceaccess.access_log WHERE organization_id=%s AND access_log_id=%s", org, access) == {"user_id": target}
            and users.row("SELECT gate_command_id FROM faceaccess.gate_event WHERE organization_id=%s AND gate_event_id=%s", org, gate_event) == {"gate_command_id": egress}
            and users.row("SELECT notification_id FROM faceaccess.notification_delivery_event WHERE organization_id=%s AND delivery_event_id=%s", org, delivery) == {"notification_id": sent}
            and foreign.value("list", 0, True, None) == control, "Finalized history, safety command or foreign roster changed")
    permission_denied(users.port, "user_admin", "DELETE FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s", (org, target))
    print("46.2 passed: observed profile, assignment and lifecycle races, stale authorization, full revocation, terminal cleanup, protected history and egress records", flush=True)


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable owner")
    SERVICE_LOGINS.update({role: f"fa_step43_{role}" for role in ("login_password", "login_mfa", "login_session", "role_admin", "user_admin")})
    with ExitStack() as stack:
        observer = stack.enter_context(connect(port, admin, "accept46_observer", autocommit=True))
        target = observer.execute("SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data").fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"], "Unexpected database target")
        for setting in ("log_parameter_max_length=0", "log_parameter_max_length_on_error=0", "log_min_error_statement='panic'", "log_error_verbosity='terse'"):
            observer.execute("ALTER SYSTEM SET " + setting)
        observer.execute("SELECT pg_reload_conf()")
        phrase = "Synthetic user acceptance " + secrets.token_urlsafe(20)
        phc = create_password_hash(phrase)
        marker = "fixture-" + uuid4().hex
        contact_marker = (marker + "@example.invalid").encode()
        endpoint, _ = stack.enter_context(custody(AESGCM.generate_key(bit_length=256)))
        fixtures = []
        for _ in range(2):
            subject = provision(port, phc)
            activate(port, subject, phrase, RemoteCustody(PrivateClient(endpoint)))
            login = Fixture(port, observer, phrase)
            require(login.snapshot(subject.organization_id)["sessions"] == 0, "Step 43 activation minted a session")
            proof = login.proof(subject.organization_id)
            require(login.claim(subject.organization_id, proof) is not None, "Step 44 factor proof failed")
            session = login.finish(subject.organization_id, proof, int(time.time()) // 30)
            require(session is not None and session["user"] == subject.user_id, "Step 44 session creation failed")
            fixtures.append(Users(port, observer, (subject.organization_id, session["sid"], subject.user_id, session["exp"])))
        users, foreign = fixtures
        roles = role_ids(observer, users.org)
        profile = users.write("create", roles["Visitor"], marker, "Synthetic", marker)
        require(profile is not None, "User creation fixture failed")
        protected = fixture_user(observer, users.org, roles["Administrator"])
        roster_and_privileges(users, foreign, roles["Visitor"], profile, protected, marker)
        profile, envelope = contact_checks(users, foreign, profile, contact_marker)
        authorization_boundaries(users, profile, roles["Visitor"])
        families = [family(observer, users.org, profile["user_id"], kind) for kind in ("PASSWORD", "PASSWORD_TOTP")]
        profile = audit_and_faults(users, profile, families)
        authorization_control = users.value("list", 0, True, marker + "_\\")["users"][0]
        concurrency_and_history(users, foreign, profile, phc)
        authority_changes(users, authorization_control, roles["Visitor"])

        count = users.row("""SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS forced
            FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='faceaccess'
            AND relkind='r' AND relname<>'schema_migrations'""")
        require(count == {"n": 23, "forced": True}, "Application relation count or RLS changed")
        audit = json.dumps(observer.execute("SELECT row_to_json(a)::text AS receipt FROM faceaccess.audit_log a").fetchall())
        log = (Path(target["data"]).parent / "postgres.log").read_text(encoding="utf-8", errors="replace")
        absent((phrase, phc, marker, contact_marker.decode(), envelope.hex()), audit + log)
        print("46.2 passed: audit/log canary redaction, 23 forced-RLS tables and live Step 43, 44 and 45 compatibility", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"46.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"46.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"46.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
