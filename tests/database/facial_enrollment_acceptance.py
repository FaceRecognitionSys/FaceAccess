"""Consolidated Step 58.3 acceptance using synthetic subjects and disposable PostgreSQL."""

import base64
import json
import multiprocessing as mp
import secrets
import struct
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import partial
from uuid import UUID, uuid4

import jwt
import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from access_decision_smoke import assert_decision
from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_acceptance import Fixture
from administrator_login_smoke import start_worker
from backend.activation_crypto import create_password_hash, new_token
from backend.activation_runtime import PrivateClient
from backend.biometric_custody import template_aad
from backend.facial_enrollment import create_subject_enrollment_app
from biometric_management_smoke import change, rows, subject_provider
from facial_enrollment_smoke import (
    _ACTION, confirm, enroll_post, run as run_smoke, start_enrollment, verify_template,
)
from permission_management_api_smoke import _UNBOUNDED
from role_administration_smoke import permission_denied
from subscription_management_api_acceptance import wait_for_clock
from terminal_password_smoke import enroll_terminal, post, start_subjects, start_terminal
from tests.vision.synthetic_faces import portrait
from user_management_api_smoke import api_fixture


def recoverable_capture(reads, entered, stalled):
    reads.value += 1
    entered.set()
    # A timed-out child is terminated. It must not leave a shared condition waiting for its acknowledgement.
    while stalled.value:
        time.sleep(.02)
    return portrait()


class Enrollment:
    def __init__(self, f, port):
        self.f, self.port = f, port
        self.users = {name: change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                                   last_name=name, username=name)
                      for name in ("capture-races", "capture-delete-a", "capture-delete-b")}
        self.phrases = {name: "Synthetic capture " + new_token() for name in self.users}
        identities = {name: (user["user_id"], self.phrases[name]) for name, user in self.users.items()}
        _, self.consent_control, _, _ = subject_provider(f, port, identities)
        accounts = {name: (f.org, user, create_password_hash(phrase)) for name, (user, phrase) in identities.items()}
        spawn = mp.get_context("spawn")
        self.reads, self.entered, self.stalled = spawn.RawValue("i", 0), spawn.Event(), spawn.RawValue("b", False)
        self.key = AESGCM.generate_key(bit_length=256)
        self.control, self.enroll, _, self.worker = start_enrollment(
            f, port, accounts, self.key, partial(recoverable_capture, self.reads, self.entered, self.stalled))
        self.consent_tokens = self.tokens(self.consent_control)
        self.enrollment_tokens = self.tokens(self.control)

    def tokens(self, control):
        return {name: control.call("authenticate", account=name, password=phrase)["token"]
                for name, phrase in self.phrases.items()}

    def consent(self, name, operation, consent=None):
        policy = None if operation == "withdraw" else "isolated-v1"
        proof = confirm(self.consent_control, self.consent_tokens[name], operation,
                        consent_id=consent, policy_version=policy)
        return (self.f.org, self.users[name]["user_id"], uuid4(), UUID(proof["evidence_id"]), operation, consent, policy)

    def issue(self, name, consent=None):
        if consent is None:
            consent = self.call("bio_consent", "apply_biometric_consent", self.consent(name, "grant"))["consent_id"]
        token = self.enrollment_tokens[name]
        fields = dict(consent_id=consent, **confirm(self.control, token, "enroll", consent_id=consent))
        proof = rows(self.f, """SELECT audit_log_id,metadata FROM faceaccess.audit_log
            WHERE organization_id=%s AND action='bio58_enrollment_evidence' AND request_id=%s""",
                     self.f.org, fields["evidence_id"])[0]
        binding = (self.f.org, self.users[name]["user_id"], UUID(proof["metadata"]["session_id"]),
                   consent, UUID(fields["request_id"]), UUID(fields["evidence_id"]))
        return token, fields, binding, proof["audit_log_id"]

    def call(self, role, routine, args, suffix="call"):
        with connect(self.port, SERVICE_LOGINS[role], "face583_" + suffix) as conn:
            return api(conn, routine, args)[routine]

    def receipt(self, binding):
        return rows(self.f, """SELECT actor_user_id,target_id,outcome,metadata FROM faceaccess.audit_log
            WHERE organization_id=%s AND action=%s AND request_id=%s""", binding[0], _ACTION, binding[4])

    def payload(self, binding):
        org, user, _, consent, _, _ = binding
        template, nonce = uuid4(), secrets.token_bytes(12)
        aad = template_aad(org, user, consent, str(template), "isolated-capture")
        envelope = nonce + AESGCM(self.key).encrypt(nonce, struct.pack("<128f", 1, *([0]*127)), aad)
        return (*binding, template, envelope, "isolated-capture")


def deadline_checks(c, name, consent):
    f = c.f
    cutoff = rows(f, "SELECT clock_timestamp()+interval '1 minute' AS cutoff")[0]["cutoff"]
    later = cutoff + timedelta(minutes=1)
    original = rows(f, "SELECT expires_at FROM faceaccess.biometric_consent WHERE consent_id=%s", consent)[0]["expires_at"]
    try:
        for field in ("evidence", "session", "consent"):
            _, _, binding, identifier = c.issue(name, consent)
            f.observer.execute("""UPDATE faceaccess.audit_log
                SET metadata=metadata||jsonb_build_object('expires_at',%s::timestamptz,'session_until',%s::timestamptz)
                WHERE audit_log_id=%s""",
                               (cutoff if field == "evidence" else later, cutoff if field == "session" else later, identifier))
            f.observer.execute("UPDATE faceaccess.biometric_consent SET expires_at=%s WHERE consent_id=%s",
                               (cutoff if field == "consent" else later, consent))
            with connect(c.port, f.observer.info.user, "face583_boundary") as conn:
                conn.execute("SELECT faceaccess.set_tenant_context(%s)", (f.org,))
                conn.execute("SET LOCAL ROLE faceaccess_face_enrollment_owner")
                for at, valid in ((cutoff-timedelta(microseconds=1), True), (cutoff, False)):
                    row = conn.execute("""SELECT EXISTS (SELECT FROM
                        faceaccess_auth_internal.bio58_eligible(%s,%s,%s,%s,%s,%s,%s)) AS eligible""",
                                       (*binding, at)).fetchone()
                    require(row["eligible"] is valid, f"Wrong eligibility at the exact {field} boundary")

        expiry = rows(f, """UPDATE faceaccess.audit_log SET
            metadata=jsonb_set(metadata,'{expires_at}',to_jsonb(clock_timestamp()+interval '3 seconds'))
            WHERE audit_log_id=%s RETURNING (metadata->>'expires_at')::timestamptz AS expiry""", identifier)[0]["expiry"]
        payload = c.payload(binding)

        def cross_deadline():
            require(rows(f, "SELECT clock_timestamp()<%s AS fresh", expiry)[0]["fresh"], "Evidence expired before lock wait")
            wait_for_clock(f.observer, expiry)

        result = Fixture(c.port, f.observer, None).race(f.org,
            lambda: c.call("face_enrollment", "persist_facial_enrollment", payload, "expiry"),
            before_release=cross_deadline, application_pattern="face583_expiry")
        require(result == [None] and not c.receipt(binding), "Transaction used evidence that expired while waiting")
    finally:
        f.observer.execute("UPDATE faceaccess.biometric_consent SET expires_at=%s WHERE consent_id=%s", (original, consent))
    print("58.3 passed: exact evidence, session and consent cutoffs and post-lock expiry denial", flush=True)


def one_use(c, name, consent):
    _, _, binding, evidence = c.issue(name, consent)
    args = [c.payload(binding) for _ in range(2)]
    winners = Fixture(c.port, c.f.observer, None).race(c.f.org,
        *(partial(c.call, "face_enrollment", "persist_facial_enrollment", payload, "consume") for payload in args),
        application_pattern="face583_consume")
    templates = [result for result in winners if result is not None]
    require(len(templates) == 1, "Parallel evidence consumption did not commit exactly once")
    template = templates[0]["template_id"]
    require(c.receipt(binding) == [dict(actor_user_id=binding[1], target_id=template, outcome="SUCCESS",
                                        metadata=dict(consent_id=consent, evidence_audit_id=evidence))],
            "Concurrent consumption did not atomically record its protected receipt")
    verify_template(c.f, c.key, binding[1], consent, template)
    print("58.3 passed: one committed template and receipt from two authenticated waiting transactions", flush=True)


def wait_for_follower(c, leader, follower):
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(follower)
        try:
            deadline = time.monotonic() + 3
            while not rows(c.f, """SELECT EXISTS(SELECT FROM pg_stat_activity
                    WHERE application_name='face583_follower' AND wait_event='advisory'
                    AND %s=ANY(pg_blocking_pids(pid))) AS waiting""", leader.info.backend_pid)[0]["waiting"]:
                require(time.monotonic() < deadline, "Follower never waited on the authenticated leader")
                time.sleep(.02)
            leader.commit()
        finally:
            leader.rollback()
        return pending.result(timeout=8)


def lifecycle_order(c, name, operation, enrollment_first, consent=None):
    f = c.f
    _, _, binding, evidence = c.issue(name, consent)
    org, user, _, consent, _, _ = binding
    enroll = ("face_enrollment", "persist_facial_enrollment", c.payload(binding))
    if operation == "delete":
        claims = jwt.decode(f.token, options={"verify_signature": False})
        lifecycle = ("user_admin", "admin_user_lifecycle",
                     (org, int(claims["sid"]), f.subject.user_id, claims["exp"], uuid4(), "SOFT_DELETE", user,
                      datetime.fromisoformat(c.users[name]["updated_at"]), True))
    else:
        lifecycle = ("bio_consent", "apply_biometric_consent", c.consent(name, operation, consent))
    first, second = (enroll, lifecycle) if enrollment_first else (lifecycle, enroll)
    with connect(c.port, SERVICE_LOGINS[first[0]], "face583_leader") as leader:
        initial = api(leader, first[1], first[2])[first[1]]
        require(initial is not None, "Leader did not stage its transition")
        followed = wait_for_follower(c, leader, partial(c.call, *second, "follower"))
    enrolled, changed = (initial, followed) if enrollment_first else (followed, initial)
    require(changed is not None and (enrolled is not None) is enrollment_first, "Wrong outcome in committed lifecycle race")
    require(not rows(f, "SELECT 1 FROM faceaccess.face_data WHERE organization_id=%s AND consent_id=%s", org, consent),
            "Closed consent retained enrollment ciphertext")
    reason = {"withdraw": "WITHDRAWN_BY_SUBJECT", "renew": "RENEWED", "delete": "ACCOUNT_DELETED"}[operation]
    require(rows(f, "SELECT withdrawal_reason FROM faceaccess.biometric_consent WHERE consent_id=%s", consent)
            == [{"withdrawal_reason": reason}], "Consent history did not record the committed lifecycle operation")
    expected = [] if not enrollment_first else [dict(actor_user_id=user, target_id=enrolled["template_id"], outcome="SUCCESS",
                                                      metadata=dict(consent_id=consent, evidence_audit_id=evidence))]
    require(c.receipt(binding) == expected, "Lifecycle changed protected enrollment history")
    if operation == "renew":
        require(changed["consent_id"] != consent and changed["state"] == "CURRENT", "Renewal did not leave a new current consent")
        return changed["consent_id"]
    if operation == "delete":
        require(changed["deleted"], "Account deletion did not commit")
    return None


def privileges(c, binding):
    f = c.f
    service_routines = {
        "face_enrollment": {"preflight_facial_enrollment", "persist_facial_enrollment"},
        "face_enrollment_evidence": {"record_facial_enrollment_evidence"},
    }
    for role, expected in service_routines.items():
        login = SERVICE_LOGINS[role]
        granted = rows(f, """SELECT proname FROM pg_proc WHERE pronamespace='faceaccess_api'::regnamespace
            AND has_function_privilege(%s,oid,'EXECUTE')""", login)
        require({r["proname"] for r in granted} == expected, "Unexpected enrollment service routine permissions")
        for query in (
            "SELECT embedding_encrypted FROM faceaccess.face_data",
            "DELETE FROM faceaccess.audit_log",
            "UPDATE faceaccess.biometric_consent SET withdrawn_at=now()",
            "SELECT faceaccess_auth_internal.bio58_eligible(1,1,NULL,1,NULL,NULL,now())",
        ):
            permission_denied(c.port, role, query)
        role_info = rows(f, """SELECT rolcanlogin,rolbypassrls,rolsuper FROM pg_roles WHERE rolname=%s""",
                         "faceaccess_" + role + "_owner")
        require(role_info == [{"rolcanlogin": False, "rolbypassrls": False, "rolsuper": False}],
                "Enrollment owner can log in or bypass policy")
        permission_denied(c.port, role, "SET ROLE faceaccess_" + role + "_owner")

    foreign = f.foreign.organization_id
    with connect(c.port, SERVICE_LOGINS["face_enrollment"], "face583_reused") as conn:
        for args, expected in ((binding, {"eligible": True}), ((foreign, *binding[1:]), None)):
            require(api(conn, "preflight_facial_enrollment", args)["preflight_facial_enrollment"] == expected,
                    "Reused connection crossed tenant proof binding")
            conn.commit()
            require(conn.execute("SELECT nullif(current_setting('app.organization_id',true),'') IS NULL AS clear")
                    .fetchone()["clear"], "Tenant context leaked across transactions")
    with connect(c.port, f.observer.info.user, "face583_forced_rls") as conn:
        for tenant, visible in ((f.org, True), (foreign, False)):
            conn.execute("SELECT faceaccess.set_tenant_context(%s)", (tenant,))
            conn.execute("SET LOCAL ROLE faceaccess_face_enrollment_owner")
            require(bool(conn.execute("SELECT face_data_id FROM faceaccess.face_data WHERE organization_id=%s",
                                      (f.org,)).fetchall()) is visible, "RLS template visibility differed from tenant context")
            require(bool(conn.execute("""SELECT audit_log_id FROM faceaccess.audit_log
                WHERE organization_id=%s AND request_id=%s""", (f.org, binding[5])).fetchall()) is visible,
                "RLS evidence visibility differed from tenant context")
            conn.commit()
    print("58.3 passed: exact routine permissions, restricted owners, forced RLS and connection reuse", flush=True)


def password_fallback(c, name):
    f, port = c.f, c.port
    user = c.users[name]
    password = "Synthetic fallback " + new_token()
    for role in ("terminal_setup", "terminal_evidence", "terminal_verify", "terminal_proof", "access_decision"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    control, subject_http, _, _ = start_subjects(f, port, {"visitor": (user, c.phrases[name])})
    subject = control.call("authenticate", account="visitor", password=c.phrases[name])["token"]
    intent = dict(token=subject, action="enroll")
    challenge = control.call("view", **intent)["challenge"]
    evidence = control.call("confirm", **intent, challenge=challenge, confirmed=True)["evidence_id"]
    subject_http("/subjects/terminal-password/enroll", dict(request_id=str(uuid4()), evidence_id=evidence, password=password),
                 204, token=subject)
    channel, _ = start_worker(f.stack, port, "access_decision", f.limiter)
    certs, origin, _, _, _ = start_terminal(f, port, access_decision=PrivateClient(channel))
    site = change(f, "facilities/locations/create", 201, name="Capture fixture", address="Synthetic", time_zone="America/New_York")
    zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Zone", description=None)["zone_id"]
    point = change(f, "facilities/access-points/create", 201, zone_id=zone, name="Point", type="GATE")["access_point_id"]
    terminal = enroll_terminal(f, certs, origin, point)
    change(f, "access-permissions/create", 201, zone_id=zone, user_id=user["user_id"], **_UNBOUNDED)

    def authorize():
        request = str(uuid4())
        verified = post(f, origin, terminal.context, "/device/password/verify",
                        dict(request_id=request, username=name, password=password), 200)
        proof = dict(attempt_id=verified["attempt_id"], request_id=request)
        response = post(f, origin, terminal.context, "/device/access/authorize", proof, 200)
        assert_decision(f, response, proof, user["user_id"], terminal.id, point, "GRANTED")

    # The setup evidence UUID is recorded as protected Step 53 audit correlation.
    return authorize, (subject, password)


def recovery(c, name, admin, pg_bin):
    f = c.f
    token, fields, binding, evidence = c.issue(name)
    reads = c.reads.value
    c.entered.clear()
    c.stalled.value = True
    try:
        c.enroll(token, fields, 503)
        require(c.entered.is_set() and c.reads.value == reads+1 and not c.receipt(binding),
                "Timed-out capture persisted a template, skipped capture or failed to stop")
    finally:
        c.stalled.value = False

    f.observer.close()
    change_db(c.port, admin, pg_bin, f.directory, lambda: c.enroll(token, fields, 503))
    f.observer = f.stack.enter_context(connect(c.port, admin, "face583_recovered", autocommit=True))
    require(not c.receipt(binding) and c.reads.value == reads+1, "Database outage consumed evidence or opened capture")

    class LostReply:
        def call(self, operation, **parameters):
            result = c.worker.call(operation, **parameters)
            require(result is not None and result.get("available") is True, "Worker did not commit before reply loss")
            raise OSError("Synthetic reply loss after commit")

    origin, context = f.stack.enter_context(tls_server(
        partial(create_subject_enrollment_app, enrollment=LostReply()), f.root))
    enroll_post(origin, context, token, fields, 503)
    metadata = f.call("biometrics/templates/list", user_id=binding[1])["items"]
    require(len(metadata) == 1 and c.receipt(binding) == [
        dict(actor_user_id=binding[1], target_id=metadata[0]["template_id"], outcome="SUCCESS",
             metadata=dict(consent_id=binding[3], evidence_audit_id=evidence))],
        "Uncertain commit did not reconcile through authorized metadata and protected correlation")
    before_retry = c.reads.value
    c.enroll(token, fields, 403)
    require(c.reads.value == before_retry, "Retry after a committed enrollment attempted another capture")
    plaintext, envelope = verify_template(f, c.key, binding[1], binding[3], metadata[0]["template_id"])
    material = tuple(encoded for value in (plaintext, envelope, c.key)
                     for encoded in (value.hex(), base64.b64encode(value).decode("ascii")))
    print("58.3 passed: timeout, database restart, safe retry and reconciliation after a lost committed reply", flush=True)
    return binding, material


def run(port, admin, pg_bin):
    run_smoke(port, admin)
    with api_fixture(port, admin, facilities=True, devices=True, permissions=True, biometrics=True) as f:
        c = Enrollment(f, port)
        subject = "capture-races"
        authorize, password_canaries = password_fallback(c, subject)
        authorize()
        history = rows(f, "SELECT row_to_json(a)::text AS record FROM faceaccess.access_log a ORDER BY access_log_id")
        session_count = rows(f, "SELECT count(*) AS n FROM faceaccess.auth_session")
        _, _, binding, _ = c.issue(subject)
        consent = binding[3]
        deadline_checks(c, subject, consent)
        one_use(c, subject, consent)
        consent = lifecycle_order(c, subject, "renew", True, consent)
        consent = lifecycle_order(c, subject, "renew", False, consent)
        lifecycle_order(c, subject, "withdraw", True, consent)
        lifecycle_order(c, subject, "withdraw", False)
        lifecycle_order(c, "capture-delete-a", "delete", True)
        lifecycle_order(c, "capture-delete-b", "delete", False)
        print("58.3 passed: both observed committed orderings for withdrawal, renewal and account deletion", flush=True)

        authorize()
        after = rows(f, "SELECT row_to_json(a)::text AS record FROM faceaccess.access_log a ORDER BY access_log_id")
        require(after[:-1] == history and len(after) == len(history)+1, "Facial enrollment changed existing access decisions")
        binding, material = recovery(c, subject, admin, pg_bin)
        _, _, next_binding, _ = c.issue(subject, binding[3])
        privileges(c, next_binding)
        receipts = json.dumps(rows(f, "SELECT metadata FROM faceaccess.audit_log WHERE organization_id=%s", f.org))
        logs = (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace")
        absent((*c.phrases.values(), *c.consent_tokens.values(), *c.enrollment_tokens.values(), *password_canaries, *material),
               receipts + logs)
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.gate_command") == [{"n": 0}]
                and rows(f, "SELECT count(*) AS n FROM faceaccess.auth_session") == session_count,
                "Enrollment or password authorization created a dashboard session or gate command")
        print("58.3 passed: password fallback before and after biometric lifecycle changes, unchanged decisions and redacted logs", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"58.3 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"58.3 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"58.3 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
