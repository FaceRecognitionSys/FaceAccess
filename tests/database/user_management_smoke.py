"""Step 46.1 database implementation checks; consolidated acceptance is 46.2."""

import secrets
import sys
import time
import traceback
from contextlib import ExitStack
from datetime import datetime
from uuid import uuid4

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.types.json import Jsonb

from activation_concurrency import SERVICE_LOGINS, api, connect, require, verify_target_environment
from activation_runtime_integration import custody, provision
from administrator_login_acceptance import Fixture, audit_failure
from administrator_login_smoke import activate
from backend.activation_crypto import create_password_hash
from backend.activation_runtime import PrivateClient, RemoteCustody
from role_administration_smoke import family_state, fixture_family, permission_denied


class UserChecks:
    def __init__(self, port, observer, binding):
        self.port, self.observer, self.binding = port, observer, binding
        self.org = binding[0]

    def call(self, name, *arguments):
        with connect(self.port, SERVICE_LOGINS["user_admin"], "user_smoke_service") as conn:
            return api(conn, "admin_user_" + name, (*self.binding, *arguments))

    def value(self, name, *arguments):
        return self.call(name, *arguments)["admin_user_" + name]

    def write(self, name, *arguments):
        return self.value(name, uuid4(), *arguments)

    def row(self, query, *args):
        return self.observer.execute(query, args).fetchone()

    def dependent_fixture(self, user, phc):
        org = self.org
        location = self.row("""INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
            VALUES(%s,'Fixture','Synthetic','UTC',clock_timestamp()) RETURNING location_id""", org)["location_id"]
        zone = self.row("""INSERT INTO faceaccess.zone(organization_id,location_id,name,updated_at)
            VALUES(%s,%s,'Fixture',clock_timestamp()) RETURNING zone_id""", org, location)["zone_id"]
        point = self.row("""INSERT INTO faceaccess.access_point(organization_id,zone_id,name,type,updated_at)
            VALUES(%s,%s,'Fixture','GATE',clock_timestamp()) RETURNING access_point_id""", org, zone)["access_point_id"]
        device = self.row("""INSERT INTO faceaccess.device(organization_id,access_point_id,name,device_type)
            VALUES(%s,%s,'Fixture','GATE_CONTROLLER') RETURNING device_id""", org, point)["device_id"]
        plan = self.row("""INSERT INTO faceaccess.access_plan(organization_id,name,updated_at)
            VALUES(%s,'Fixture',clock_timestamp()) RETURNING plan_id""", org)["plan_id"]
        self.observer.execute("""INSERT INTO faceaccess.permission(organization_id,user_id,plan_id,zone_id,updated_at)
            VALUES(%s,%s,NULL,%s,clock_timestamp()),(%s,NULL,%s,%s,clock_timestamp())""", (org, user, zone, org, plan, zone))
        self.observer.execute("""INSERT INTO faceaccess.user_access_plan(organization_id,user_id,plan_id,start_at,updated_at)
            VALUES(%s,%s,%s,statement_timestamp(),statement_timestamp())""", (org, user, plan))
        credential = self.row("""INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,secret_hash)
            VALUES(%s,%s,'PASSWORD',%s) RETURNING credential_id""", org, user, phc)["credential_id"]
        consent = self.row("""INSERT INTO faceaccess.biometric_consent(organization_id,user_id,policy_version,policy_document_hash,purpose,collection_method)
            VALUES(%s,%s,'test',%s,'ENTRY','TEST') RETURNING consent_id""", org, user, secrets.token_bytes(32))["consent_id"]
        face = self.row("""INSERT INTO faceaccess.face_data(organization_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,
            encryption_version,model_name,model_version,embedding_dimension,registered_at,updated_at)
            VALUES(%s,%s,%s,%s,'test',1,'synthetic','1',128,statement_timestamp(),statement_timestamp()) RETURNING face_data_id""",
            org, user, consent, secrets.token_bytes(48))["face_data_id"]
        log = self.row("""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
            location_time_zone,result,authentication_method,liveness_result)
            VALUES(%s,%s,%s,%s,clock_timestamp(),'UTC','GRANTED','FACE','PASSED') RETURNING access_log_id""",
            org, user, point, uuid4())["access_log_id"]
        for channel in ("EMAIL", "WHATSAPP"):
            self.observer.execute("""INSERT INTO faceaccess.notification_preference(organization_id,user_id,channel,event_type,
                is_enabled,opt_in_at,consent_revision,policy_version,updated_at)
                VALUES(%s,%s,%s,'ACCESS_GRANTED',true,statement_timestamp(),1,'test',statement_timestamp())""", (org, user, channel))
        return point, device, log, face, consent, credential

    def command(self, user, resource, kind="OPEN", source="AUTOMATIC", status="PENDING", sid=None):
        point, device, log, face, consent, credential = resource
        use_face = source == "AUTOMATIC" and kind == "OPEN"
        return self.row("""INSERT INTO faceaccess.gate_command(organization_id,access_point_id,device_id,access_log_id,
            face_data_id,biometric_consent_id,face_template_revision,password_credential_id,operator_session_id,requested_by,
            command_id,command_type,source,status,requested_at,expires_at)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,statement_timestamp(),statement_timestamp()+interval '10 minutes')
            RETURNING gate_command_id""", self.org, point, device, log if use_face else None,
            face if use_face else None, consent if use_face else None, 1 if use_face else None, credential if use_face else None,
            sid, user if source == "MANUAL" else None, uuid4(), kind, source, status)["gate_command_id"]

    def job(self, user, log, channel, status):
        return self.row("""INSERT INTO faceaccess.notification(organization_id,user_id,access_log_id,channel,event_type,
            event_at,status,sent_at,claim_id,claimed_until,next_attempt_at,consent_revision,idempotency_key)
            SELECT %s,%s,%s,%s,'ACCESS_GRANTED',statement_timestamp(),%s,
                CASE WHEN %s='SENT' THEN statement_timestamp() END,
                CASE WHEN %s='PROCESSING' THEN gen_random_uuid() END,
                CASE WHEN %s='PROCESSING' THEN statement_timestamp()+interval '15 minutes' END,
                CASE WHEN %s='PENDING' THEN statement_timestamp()+interval '1 minute' END,p.consent_revision,%s
            FROM faceaccess.notification_preference p WHERE p.organization_id=%s AND p.user_id=%s AND p.channel=%s
            RETURNING notification_id""", self.org, user, log, channel, status, status, status, status, status,
            str(uuid4()), self.org, user, channel)["notification_id"]

    def command_status(self, command):
        return self.row("SELECT status FROM faceaccess.gate_command WHERE organization_id=%s AND gate_command_id=%s",
                        self.org, command)["status"]

    def job_state(self, job):
        return self.row("""SELECT status,claim_id,claimed_until,next_attempt_at FROM faceaccess.notification
            WHERE organization_id=%s AND notification_id=%s""", self.org, job)


def revision(profile):
    return datetime.fromisoformat(profile["updated_at"])


def contact_envelope(org, user, channel, data):
    key_ref = b"fixture-contact"
    aad = b"|".join((b"FA_CONTACT_V1", str(org).encode(), str(user).encode(), channel.encode(), key_ref))
    nonce = secrets.token_bytes(12)
    return bytes((1, len(key_ref))) + key_ref + nonce + AESGCM(AESGCM.generate_key(bit_length=256)).encrypt(nonce, data, aad)


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable owner")
    SERVICE_LOGINS.update({role: f"fa_step43_{role}" for role in ("login_password", "login_mfa", "login_session", "role_admin", "user_admin")})
    with ExitStack() as stack:
        observer = stack.enter_context(connect(port, admin, "user_smoke_observer", autocommit=True))
        target = observer.execute("SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data").fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"], "Unexpected database target")
        phrase = "Synthetic user lifecycle " + secrets.token_urlsafe(20)
        phc = create_password_hash(phrase)
        primary, foreign = provision(port, phc), provision(port, phc)
        org, actor = primary.organization_id, primary.user_id
        endpoint, _ = stack.enter_context(custody(AESGCM.generate_key(bit_length=256)))
        activate(port, primary, phrase, RemoteCustody(PrivateClient(endpoint)))
        require(observer.execute("SELECT count(*) AS n FROM faceaccess.auth_session").fetchone()["n"] == 0,
                "Step 43 activation created a session")
        login = Fixture(port, observer, phrase)
        proof = login.proof(org)
        require(login.claim(org, proof) is not None, "Step 44 TOTP claim failed")
        session = login.finish(org, proof, int(time.time()) // 30)
        require(session is not None and session["user"] == actor, "Step 44 session proof failed")
        f = UserChecks(port, observer, (org, session["sid"], actor, session["exp"]))
        roles = {r["name"]: r["role_id"] for r in observer.execute("SELECT name,role_id FROM faceaccess.role WHERE organization_id=%s", (org,))}
        foreign_role = f.row("SELECT role_id FROM faceaccess.role WHERE organization_id=%s AND name='Visitor'", foreign.organization_id)["role_id"]
        permission_denied(port, "user_admin", "SELECT secret_hash FROM faceaccess.user_credential")
        permission_denied(port, "user_admin", "SELECT email_encrypted FROM faceaccess.app_user")
        permission_denied(port, "user_admin", "DELETE FROM faceaccess.app_user")
        permission_denied(port, "user_admin", "SELECT embedding_encrypted FROM faceaccess.face_data")
        permission_denied(port, "role_admin", "SELECT faceaccess_api.admin_user_get(1,1,1,1,1)")
        require(f.write("create", roles["Administrator"], "Synthetic", "Protected", "forbidden") is None
                and f.write("create", foreign_role, "Synthetic", "Foreign", "forbidden") is None,
                "Protected/foreign role created a user")
        profile = f.write("create", roles["Visitor"], "  Synthetic  ", "Subordinate", "  TEST%User  ")
        require(profile is not None and profile["username"] == "test%user" and profile["first_name"] == "Synthetic", "Create failed")
        uid = profile["user_id"]
        require(f.write("create", roles["Visitor"], "Synthetic", "Duplicate", "TEST%USER") is None, "Duplicate username accepted")
        require(f.value("get", actor) is None and f.value("get", foreign.user_id) is None, "Protected/foreign profile leak")
        other = f.write("create", roles["Visitor"], "Synthetic", "Control", "test-match")
        require([item["user_id"] for item in f.value("list", 0, True, "TEST%")["users"]] == [uid], "Search wildcard treated as pattern")
        actor_revision = f.row("SELECT updated_at FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s", org, actor)["updated_at"]
        require(f.write("lifecycle", "SUSPEND", actor, actor_revision, True) is None, "Original Administrator suspension accepted")
        name_family = fixture_family(observer, org, uid, "PASSWORD")
        altered = f.write("profile", uid, revision(profile), "Synthetic", "Edited", "Test%User")
        require(altered is not None and altered["last_name"] == "Edited" and revision(altered) > revision(profile), "Profile replacement failed")
        require(f.write("profile", uid, revision(profile), "Synthetic", "Stale", "test%user") is None, "Stale profile accepted")
        require(family_state(observer, org, name_family) == {"session_revoked": False, "tokens_revoked": False},
                "Display-name correction revoked current authorization")
        altered = f.write("profile", uid, revision(altered), "Synthetic", "Edited", "Test%User-Renamed")
        require(altered is not None and altered["username"] == "test%user-renamed"
                and family_state(observer, org, name_family) == {"session_revoked": True, "tokens_revoked": True},
                "Username change failed identity invalidation")
        resource = f.dependent_fixture(uid, phc)
        _, _, log, face, consent, cred = resource
        email = contact_envelope(org, uid, "EMAIL", b"fixture@example.invalid")
        phone = contact_envelope(org, uid, "WHATSAPP", b"+12025550121")
        observer.execute("""UPDATE faceaccess.app_user SET email_encrypted=%s,email_verified_at=clock_timestamp(),
            phone_encrypted=%s,phone_verified_at=clock_timestamp() WHERE organization_id=%s AND user_id=%s""", (email, phone, org, uid))
        email_job = f.job(uid, log, "EMAIL", "PROCESSING")
        phone_job = f.job(uid, log, "WHATSAPP", "PENDING")
        final_job = f.job(uid, log, "EMAIL", "SENT")
        require(f.write("contact_write", uid, revision(altered), "EMAIL", b"") is None, "Malformed envelope accepted")
        replacement = contact_envelope(org, uid, "EMAIL", b"replacement@example.invalid")
        contacted = f.write("contact_write", uid, revision(altered), "EMAIL", replacement)
        require(contacted is not None and not contacted["email_verified"] and contacted["phone_verified"]
                and "email_encrypted" not in contacted, "Contact mutation or projection incorrect")
        exact = f.call("contact_read", uuid4(), uid, "EMAIL")
        require(exact == {"envelope": replacement, "verified_at": None}, "Exact contact projection or verification state changed")
        require(f.job_state(email_job) == {"status": "CANCELLED", "claim_id": None, "claimed_until": None, "next_attempt_at": None}
                and f.job_state(phone_job)["status"] == "PENDING" and f.job_state(final_job)["status"] == "SENT",
                "Contact change did not cancel only active matching jobs")
        prefs = {row["channel"]: (row["is_enabled"], row["consent_revision"]) for row in observer.execute(
            "SELECT channel,is_enabled,consent_revision FROM faceaccess.notification_preference WHERE organization_id=%s AND user_id=%s", (org, uid))}
        require(prefs == {"EMAIL": (False, 2), "WHATSAPP": (True, 1)}, "Preference revision did not isolate channel")

        def families():
            return [fixture_family(observer, org, uid, method) for method in ("PASSWORD", "PASSWORD_TOTP")]

        first_family = families()
        manual = f.command(uid, resource, source="MANUAL", sid=first_family[1])
        automatic = f.command(uid, resource)
        close = f.command(uid, resource, kind="CLOSE", source="MANUAL")
        stop = f.command(uid, resource, kind="STOP", source="MANUAL")
        acknowledged = f.command(uid, resource, source="MANUAL", status="ACKNOWLEDGED")
        with connect(port, SERVICE_LOGINS["role_admin"], "user_smoke_role") as conn:
            role = api(conn, "admin_role_change", (*f.binding, uuid4(), "assign", uid,
                       Jsonb(roles["Visitor"]), Jsonb(roles["Receptionist/Operator"])))["admin_role_change"]
        require(role == {"target_id": uid} and f.command_status(manual) == "CANCELLED" and f.command_status(automatic) == "PENDING",
                "Role change did not isolate manual entry invalidation")
        current = f.value("get", uid)
        suspended_families = families()
        suspended = f.write("lifecycle", "SUSPEND", uid, revision(current), True)
        require(suspended is not None and not suspended["is_active"] and f.value("list", 0, False, "test%user")["users"] == [suspended],
                "Suspension or suspended listing failed")
        require(all(family_state(observer, org, sid) == {"session_revoked": True, "tokens_revoked": True}
                    for sid in (*first_family, *suspended_families)), "Session families survived assignment/suspension")
        require(f.command_status(automatic) == "CANCELLED" and f.command_status(close) == "PENDING"
                and f.command_status(acknowledged) == "ACKNOWLEDGED" and f.job_state(phone_job)["status"] == "CANCELLED",
                "Suspension failed pending work isolation")
        require(f.row("SELECT status FROM faceaccess.permission WHERE organization_id=%s AND user_id=%s", org, uid)["status"] == "SUSPENDED"
                and f.row("SELECT status FROM faceaccess.user_access_plan WHERE organization_id=%s AND user_id=%s", org, uid)["status"] == "SUSPENDED"
                and f.row("SELECT revoked_at FROM faceaccess.user_credential WHERE organization_id=%s AND credential_id=%s", org, cred)["revoked_at"] is None
                and f.row("SELECT withdrawn_at FROM faceaccess.biometric_consent WHERE organization_id=%s AND consent_id=%s", org, consent)["withdrawn_at"] is None,
                "Suspension did not preserve credential/consent while disabling direct access")
        reactivated = f.write("lifecycle", "REACTIVATE", uid, revision(suspended), False)
        require(reactivated is not None and reactivated["is_active"] and f.command_status(automatic) == "CANCELLED"
                and f.row("SELECT status FROM faceaccess.permission WHERE organization_id=%s AND user_id=%s", org, uid)["status"] == "SUSPENDED",
                "Reactivation unexpectedly restored authorization")

        final_open = f.command(uid, resource)
        final_family = families()
        final_pending_job = f.job(uid, log, "WHATSAPP", "PENDING")
        with audit_failure(observer, "admin_user_soft_delete"):
            try:
                f.write("lifecycle", "SOFT_DELETE", uid, revision(reactivated), True)
            except psycopg.Error as error:
                message = error.diag.message_primary or ""
                diagnostic = message if message.startswith("permission denied for ") else error.diag.constraint_name
                require(error.sqlstate == "P0001", f"Unexpected delete fault SQLSTATE {error.sqlstate} ({diagnostic})")
            else:
                raise AssertionError("Soft deletion succeeded with mandatory audit fault")
        require(f.value("get", uid) == reactivated and f.command_status(final_open) == "PENDING"
                and f.job_state(final_pending_job)["status"] == "PENDING"
                and f.row("SELECT face_data_id FROM faceaccess.face_data WHERE organization_id=%s AND face_data_id=%s", org, face) is not None
                and all(family_state(observer, org, sid) == {"session_revoked": False, "tokens_revoked": False} for sid in final_family),
                "Audit failure left partially deleted account or family")
        deleted = f.write("lifecycle", "SOFT_DELETE", uid, revision(reactivated), True)
        require(deleted is not None and deleted["deleted"] and f.value("get", uid) is None
                and f.write("lifecycle", "REACTIVATE", uid, revision(deleted), False) is None
                and f.write("create", roles["Visitor"], "Synthetic", "Reuse", "test%user-renamed") is None,
                "Soft deletion was not terminal or username reservation was lost")
        terminal = f.row("""SELECT is_active,deleted_at,email_encrypted,email_verified_at,phone_encrypted,phone_verified_at
            FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s""", org, uid)
        require(terminal["deleted_at"] is not None and not terminal["is_active"] and all(terminal[k] is None for k in
                ("email_encrypted", "email_verified_at", "phone_encrypted", "phone_verified_at")), "Deleted identity retained usable contact state")
        require(f.row("SELECT revoked_at FROM faceaccess.user_credential WHERE organization_id=%s AND credential_id=%s", org, cred)["revoked_at"] is not None
                and f.row("SELECT status FROM faceaccess.user_access_plan WHERE organization_id=%s AND user_id=%s", org, uid)["status"] == "REVOKED"
                and f.row("SELECT status FROM faceaccess.permission WHERE organization_id=%s AND user_id=%s", org, uid)["status"] == "REVOKED"
                and f.row("SELECT status FROM faceaccess.permission WHERE organization_id=%s AND plan_id IS NOT NULL", org)["status"] == "ACTIVE",
                "Soft deletion mis-scoped dependent entitlement or credential revocation")
        require(f.row("SELECT withdrawn_at FROM faceaccess.biometric_consent WHERE organization_id=%s AND consent_id=%s", org, consent)["withdrawn_at"] is not None
                and f.row("SELECT face_data_id FROM faceaccess.face_data WHERE organization_id=%s AND face_data_id=%s", org, face) is None
                and f.row("""SELECT status,face_data_id,biometric_consent_id,face_template_revision FROM faceaccess.gate_command
                     WHERE organization_id=%s AND gate_command_id=%s""", org, final_open) == {
                        "status": "CANCELLED", "face_data_id": None, "biometric_consent_id": None, "face_template_revision": None},
                "Soft deletion did not close consent, remove template and safely invalidate entry proof")
        require(f.job_state(final_pending_job)["status"] == "CANCELLED" and f.job_state(final_job)["status"] == "SENT"
                and f.command_status(close) == "PENDING" and f.command_status(stop) == "PENDING"
                and f.command_status(acknowledged) == "ACKNOWLEDGED"
                and f.row("SELECT user_id FROM faceaccess.access_log WHERE organization_id=%s AND access_log_id=%s", org, log)["user_id"] == uid
                and f.value("get", other["user_id"]) == other,
                "Lifecycle changed unrelated control or historical records")
        require(f.row("""SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS forced FROM pg_class c
            JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='faceaccess' AND relkind='r'
            AND relname<>'schema_migrations'""") == {"n": 23, "forced": True}, "Application relations or forced RLS changed")
        audit = f.row("""SELECT actor_user_id,metadata FROM faceaccess.audit_log WHERE organization_id=%s AND target_id=%s
            AND action='admin_user_soft_delete' AND outcome='SUCCESS'""", org, uid)
        require(audit is not None and audit["actor_user_id"] == actor and audit["metadata"]["counts"]["templates"] == 1,
                "Missing protected deletion receipt")
        print("46.1 passed: phased user/profile/contact operations, scoped lifecycle, dependent invalidation, history and audit rollback", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"46.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"46.1 database SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"46.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
