"""Focused Step 52.1 acceptance on disposable PostgreSQL and protected HTTPS."""

import json
import multiprocessing as mp
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

import jwt
import psycopg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import process, worker_options
from administrator_login_acceptance import audit_failure
from administrator_login_smoke import start_worker
from backend.activation_crypto import create_password_hash, new_token
from backend.activation_runtime import PrivateClient
from backend.biometric_custody import synthetic_vector, template_aad
from backend.biometric_subject import create_subject_consent_app, run_subject_provider
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture


def subject_post(f, origin, context, operation, fields, token, status):
    f.now[0] += 300
    headers = {"Origin": origin, "Content-Type": "application/json", "X-FaceAccess-Activation": "1",
               "Authorization": "Bearer " + token}
    request = Request(origin + "/biometrics/consents/" + operation, json.dumps(fields).encode(), headers)
    try:
        response = urlopen(request, context=context, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        require(response.status == status and response.headers["Cache-Control"] == "no-store",
                f"Consent {operation} expected {status}, received {response.status}")
        result = json.load(response)
        if status >= 400:
            require(result == {"status": "denied"}, "Consent error exposed details")
        return result


def rows(f, statement, *args):
    return f.observer.execute(statement, args).fetchall()


def change(f, path, status=200, **fields):
    return f.call(path, status, request_id=str(uuid4()), **fields)


def queue(f, subject, consent, template):
    site = change(f, "facilities/locations/create", 201, name=f"Consent fixture {uuid4().hex}", address="Synthetic", time_zone="UTC")
    zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Zone", description=None)
    point = change(f, "facilities/access-points/create", 201, zone_id=zone["zone_id"], name="Point", type="GATE")["access_point_id"]
    device = rows(f, """INSERT INTO faceaccess.device(organization_id,access_point_id,name,device_type)
        VALUES(%s,%s,'Fixture','GATE_CONTROLLER') RETURNING device_id""", f.org, point)[0]["device_id"]
    log_ids = {}
    for method, liveness in (("FACE", "PASSED"), ("PASSWORD", "NOT_APPLICABLE")):
        log_ids[method] = rows(f, """INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,
            occurred_at,location_time_zone,result,authentication_method,liveness_result)
            VALUES(%s,%s,%s,%s,clock_timestamp(),'UTC','GRANTED',%s,%s) RETURNING access_log_id""",
            f.org, subject, point, uuid4(), method, liveness)[0]["access_log_id"]
    commands = {}
    for method, kind, expected in (("FACE", "OPEN", "CANCELLED"), ("PASSWORD", "OPEN", "PENDING"), ("FACE", "STOP", "PENDING")):
        proof = (template, consent, 1) if method == "FACE" and kind == "OPEN" else (None, None, None)
        row = rows(f, """INSERT INTO faceaccess.gate_command(organization_id,access_point_id,device_id,access_log_id,
            face_data_id,biometric_consent_id,face_template_revision,command_id,command_type,source,expires_at)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,'AUTOMATIC',clock_timestamp()+interval '2 minutes') RETURNING gate_command_id""",
            f.org, point, device, log_ids[method], *proof, uuid4(), kind)[0]
        commands[row["gate_command_id"]] = expected
    return commands


def verify_envelope(f, subject, consent, template):
    record = rows(f, """SELECT template_binding_id,embedding_encrypted,encryption_key_ref FROM faceaccess.face_data
        WHERE organization_id=%s AND face_data_id=%s""", f.org, template)[0]
    blob, binding = record["embedding_encrypted"], str(record["template_binding_id"])
    cipher = AESGCM(f.biometric_key)
    aad = template_aad(f.org, subject, consent, binding, record["encryption_key_ref"])
    plaintext = synthetic_vector("basis-0")
    require(cipher.decrypt(blob[:12], blob[12:], aad) == plaintext and plaintext not in blob,
            "Stored template failed authenticated synthetic round trip")
    already_changed = template_aad(f.org, subject, consent, str(uuid4()), record["encryption_key_ref"])
    try:
        cipher.decrypt(blob[:12], blob[12:], already_changed)
    except InvalidTag:
        pass
    else:
        raise AssertionError("Biometric ciphertext accepted a different template binding")


def subject_provider(f, port, identities, *, hashed=False):
    for role in ("bio_evidence", "bio_consent"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    accounts = {name: (f.org, uid, phrase if hashed else create_password_hash(phrase))
                for name, (uid, phrase) in identities.items()}
    browser, browser_peer = mp.Pipe()
    control, control_peer = mp.Pipe()
    f.stack.callback(browser.close)
    f.stack.callback(control.close)
    process_handle = f.stack.enter_context(process(run_subject_provider,
        (browser_peer, control_peer, worker_options(port, "bio_evidence", "521"), accounts)))
    browser_peer.close()
    control_peer.close()
    consent, child = start_worker(f.stack, port, "bio_consent", f.limiter)
    require(child != process_handle.pid, "Subject verification and consent mutation shared a process")
    return PrivateClient(browser), PrivateClient(control), PrivateClient(consent), process_handle


def run(port, admin, *, acceptance=None):
    consolidated = acceptance is not None
    with api_fixture(port, admin, facilities=True, biometrics=True, subscriptions=consolidated,
                     permissions=consolidated, devices=consolidated) as f:
        first, second = [change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                         last_name=name, username=name) for name in ("consent-one", "consent-two")]
        uid, other = first["user_id"], second["user_id"]
        phrase, other_phrase = "Synthetic subject " + new_token(), "Synthetic second subject " + new_token()
        accounts = {"first": (uid, phrase), "second": (other, other_phrase)}
        additional = {}
        if consolidated:
            for name in ("race-one", "race-two"):
                subject = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                                 last_name=name, username=name)
                password = "Synthetic race subject " + new_token()
                accounts[name] = (subject["user_id"], password)
                additional[name] = subject
        browser, control, consent, provider_process = subject_provider(f, port, accounts)
        origin, context = f.stack.enter_context(tls_server(partial(create_subject_consent_app, provider=browser, consent=consent), f.root))
        request = partial(subject_post, f, origin, context)
        require(control.call("authenticate", account="first", password=other_phrase) is None, "Wrong subject credential verified")
        token = control.call("authenticate", account="first", password=phrase)["token"]
        other_token = control.call("authenticate", account="second", password=other_phrase)["token"]

        def evidence(operation, consent_id=None, subject_token=token):
            version = None if operation == "withdraw" else "isolated-v1"
            args = dict(token=subject_token, action=operation, consent_id=consent_id, policy_version=version)
            view = control.call("view", **args)
            require(view["purpose"] == "FACE_ENTRY" and view["term_days"] == (None if version is None else 30)
                    and (version is None or "Password-based" in view["policy"]), "Purpose or term was not displayed")
            challenge = view["challenge"]
            require(control.call("confirm", **args, challenge=challenge, confirmed=False) is None, "Implicit consent produced evidence")
            proof = control.call("confirm", **args, challenge=challenge, confirmed=True)["evidence_id"]
            require(control.call("confirm", **args, challenge=challenge, confirmed=True) is None, "Confirmation replay produced evidence")
            result = dict(request_id=str(uuid4()), evidence_id=proof)
            if version is not None:
                result["policy_version"] = version
            if consent_id is not None:
                result["consent_id"] = consent_id
            return result

        for role, query in (
            ("bio_admin", "SELECT embedding_encrypted FROM faceaccess.face_data"),
            ("bio_consent", "SELECT faceaccess.set_tenant_context(1)"),
            ("bio_evidence", "SELECT faceaccess_api.apply_biometric_consent(1,1,NULL,NULL,'grant',NULL,NULL)"),
            ("bio_consent", "SET ROLE faceaccess_bio_consent_owner"),
        ):
            permission_denied(port, role, query)

        proof = evidence("grant")
        request("grant", proof, other_token, 403)
        request("grant", proof, f.token, 403)
        result = request("grant", proof, token, 201)
        cid = result["consent_id"]
        require(result["purpose"] == "FACE_ENTRY" and result["state"] == "CURRENT" and result["user_id"] == uid,
                "Verified consent projection differs")
        request("grant", {**proof, "request_id": str(uuid4())}, token, 403)
        require(f.call("biometrics/consents/list", user_id=uid)["items"] == [result], "Consent list differs")
        change(f, "biometrics/templates/enroll", 403, user_id=other, consent_id=cid, fixture="basis-0")
        template = change(f, "biometrics/templates/enroll", 201, user_id=uid, consent_id=cid, fixture="basis-0")
        tid = template["template_id"]
        require(template["available"] and f.call("biometrics/templates/list", user_id=uid)["items"] == [template],
                "Template metadata projection differs")
        verify_envelope(f, uid, cid, tid)
        commands = queue(f, uid, cid, tid)
        change(f, "biometrics/templates/remove", 403, user_id=uid, template_id=tid, expected_revision=2)
        change(f, "biometrics/templates/remove", 204, user_id=uid, template_id=tid, expected_revision=1)
        require(f.call("biometrics/templates/list", user_id=uid)["items"] == [], "Removed template appeared in roster")
        for key, expected in commands.items():
            require(rows(f, "SELECT status FROM faceaccess.gate_command WHERE gate_command_id=%s", key)[0]["status"] == expected,
                    "Template removal changed password or safety state")

        f.observer.execute("""UPDATE faceaccess.biometric_consent SET granted_at=clock_timestamp()-interval '2 days',
            expires_at=clock_timestamp()-interval '1 day' WHERE organization_id=%s AND consent_id=%s""", (f.org, cid))
        change(f, "biometrics/templates/enroll", 403, user_id=uid, consent_id=cid, fixture="basis-1")
        renewed = request("renew", evidence("renew", cid), token, 201)
        require(renewed["consent_id"] != cid, "Renewal reused an old consent")
        cid = renewed["consent_id"]
        template = change(f, "biometrics/templates/enroll", 201, user_id=uid, consent_id=cid, fixture="basis-0")
        commands = queue(f, uid, cid, template["template_id"])
        withdraw = evidence("withdraw", cid)
        with audit_failure(f.observer, "bio52_consent_withdraw"):
            request("withdraw", withdraw, token, 503)
        require(f.call("biometrics/templates/list", user_id=uid)["items"] == [template], "Audit failure left a partial withdrawal")
        request("withdraw", withdraw, token, 200)
        for key, expected in commands.items():
            require(rows(f, "SELECT status FROM faceaccess.gate_command WHERE gate_command_id=%s", key)[0]["status"] == expected,
                    "Withdrawal changed password or safety state")
        change(f, "biometrics/templates/enroll", 403, user_id=uid, consent_id=cid, fixture="basis-1")
        require(f.call("biometrics/templates/list", user_id=uid)["items"] == [], "Withdrawal retained templates")

        new = request("grant", evidence("grant"), token, 201)["consent_id"]
        competing = evidence("withdraw", new)
        with connect(port, SERVICE_LOGINS["bio_consent"], "bio521_withdraw") as leader, ThreadPoolExecutor() as pool:
            staged = api(leader, "apply_biometric_consent", (f.org, uid, UUID(competing["request_id"]),
                         UUID(competing["evidence_id"]), "withdraw", new, None))
            require(staged["apply_biometric_consent"]["state"] == "CLOSED", "Concurrent withdrawal failed to stage")
            follower = pool.submit(change, f, "biometrics/templates/enroll", 403, user_id=uid, consent_id=new, fixture="basis-1")
            try:
                deadline = time.monotonic()+3
                while not rows(f, """SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name='runtime_bio_admin_441'
                    AND wait_event='advisory' AND %s=ANY(pg_blocking_pids(pid))) AS waiting""", leader.info.backend_pid)[0]["waiting"]:
                    require(time.monotonic()<deadline, "Enrollment did not wait for withdrawal")
                    time.sleep(.02)
                leader.commit()
            finally:
                leader.rollback()
            follower.result(timeout=8)

        second_consent = request("grant", evidence("grant", subject_token=other_token), other_token, 201)["consent_id"]
        change(f, "biometrics/templates/enroll", 201, user_id=other, consent_id=second_consent, fixture="basis-0")
        change(f, "users/delete", user_id=other, expected_updated_at=second["updated_at"], expected_active=True)
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.face_data WHERE organization_id=%s AND user_id=%s",
                     f.org, other)[0]["n"] == 0, "Existing account cleanup retained a template")
        require(rows(f, "SELECT withdrawal_reason FROM faceaccess.biometric_consent WHERE organization_id=%s AND consent_id=%s",
                     f.org, second_consent)[0]["withdrawal_reason"] == "ACCOUNT_DELETED", "Existing deletion did not close consent")
        expired = evidence("grant")
        f.observer.execute("""UPDATE faceaccess.audit_log SET occurred_at=clock_timestamp()-interval '6 minutes',
            metadata=jsonb_set(metadata,'{expires_at}',to_jsonb(clock_timestamp()-interval '1 minute'))
            WHERE organization_id=%s AND action='bio52_evidence' AND request_id=%s""", (f.org, expired["evidence_id"]))
        request("grant", expired, token, 403)
        fresh_consent = request("grant", evidence("grant"), token, 201)["consent_id"]
        sid = int(jwt.decode(f.token, options={"verify_signature": False})["sid"])
        original = rows(f, """SELECT created_at,mfa_verified_at FROM faceaccess.auth_session
            WHERE organization_id=%s AND session_id=%s""", f.org, sid)[0]
        f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '6 minutes',
            mfa_verified_at=clock_timestamp()-interval '5 minutes 1 second' WHERE organization_id=%s AND session_id=%s""", (f.org, sid))
        f.call("biometrics/consents/list", user_id=uid)
        change(f, "biometrics/templates/enroll", 403, user_id=uid, consent_id=fresh_consent, fixture="basis-1")
        require(rows(f, """SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS rls
            FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' AND relname<>'schema_migrations'""")
                == [{"n": 23, "rls": True}], "Application table count or RLS changed")
        audit = rows(f, "SELECT action,metadata FROM faceaccess.audit_log WHERE organization_id=%s", f.org)
        absent((token, other_token, phrase, other_phrase, f.biometric_key.hex()), json.dumps(audit) +
               (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
        print("52.1 passed: seven protected routes, independent subject proof, consent expiry and renewal, authenticated templates, "
              "withdrawal race, cancellation, account deletion, atomic audit and worker isolation", flush=True)
        if consolidated:
            f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=%s,mfa_verified_at=%s
                WHERE organization_id=%s AND session_id=%s""", (*original.values(), f.org, sid))
            acceptance(f, SimpleNamespace(
                uid=uid, first=first, consent_id=fresh_consent, token=token, credentials=accounts, other_token=other_token,
                additional=additional, request=request, evidence=evidence, control=control,
                provider_process=provider_process,
            ))


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"52.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"52.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"52.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
