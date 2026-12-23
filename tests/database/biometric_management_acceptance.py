"""Consolidated 52.2 acceptance with synthetic subjects and embeddings."""

import hashlib
import json
import secrets
import struct
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from uuid import UUID, uuid4

import jwt
import psycopg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_acceptance import Fixture, audit_failure
from biometric_management_smoke import change, queue, rows, run
from role_administration_smoke import permission_denied
from subscription_management_api_acceptance import wait_for_clock


class Contract:
    def __init__(self, f, subject, port):
        self.f, self.subject, self.port = f, subject, port
        claims = jwt.decode(f.token, options={"verify_signature": False})
        self.binding = (f.org, int(claims["sid"]), f.subject.user_id, claims["exp"])
        self.tokens = [subject.token, subject.other_token]

    def enroll(self, user, consent, status=201):
        return change(self.f, "biometrics/templates/enroll", status, user_id=user, consent_id=consent, fixture="basis-0")

    def stage_enrollment(self, conn, uid, cid):
        binding, nonce = uuid4(), secrets.token_bytes(12)
        fields = ["FA_TEMPLATE_V1", self.f.org, uid, cid, binding, 1, "SFace", "2021dec", 128, "isolated-biometric"]
        aad = "|".join(map(str, fields)).encode("ascii")
        envelope = nonce + AESGCM(self.f.biometric_key).encrypt(nonce, struct.pack("<128f", 1, *([0]*127)), aad)
        result = api(conn, "admin_biometric_template",
                     (*self.binding, "enroll", uuid4(), uid, cid, None, None, binding, envelope, "isolated-biometric"))
        require(result["admin_biometric_template"]["available"], "Independent enrollment did not stage")
        return result["admin_biometric_template"]["template_id"]

    def subject_request(self, op, proof, status=200, token=None):
        return self.subject.request(op, proof, token or self.subject.token, status)

    def complete_handoff(self, leader, role, follower):
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(follower)
            try:
                until = time.monotonic()+3
                while not rows(self.f, """SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name=%s
                    AND wait_event='advisory' AND %s=ANY(pg_blocking_pids(pid))) AS waiting""",
                    "runtime_" + role + "_441", leader.info.backend_pid)[0]["waiting"]:
                    require(time.monotonic()<until, "Competing service did not wait on the leader transaction")
                    time.sleep(.02)
                leader.commit()
            finally:
                leader.rollback()
            return future.result(timeout=8)

    def schedule_wait(self, deadline, role, follower):
        def cross_deadline():
            require(rows(self.f, "SELECT clock_timestamp()<%s AS fresh", deadline)[0]["fresh"],
                    "Deadline passed before the observed lock wait")
            wait_for_clock(self.f.observer, deadline)

        Fixture(self.port, self.f.observer, None).race(self.f.org, follower,
            before_release=cross_deadline, application_pattern="runtime_" + role + "_%")


def validation_and_boundaries(c):
    f, s = c.f, c.subject
    uid, cid = s.uid, s.consent_id
    for path, body in (
        ("consents/list", {"user_id": True}), ("templates/list", {"user_id": uid, "after": 2**63}),
        ("templates/enroll", {"user_id": uid, "consent_id": cid, "request_id": str(uuid4()), "fixture": "unapproved"}),
        ("templates/remove", {"user_id": uid, "template_id": True, "expected_revision": 1, "request_id": str(uuid4())}),
    ):
        f.call("biometrics/" + path, 422, **body)
    c.subject_request("grant", {"evidence_id": str(uuid4()), "request_id": str(uuid4()), "policy_version": "old"}, 422)
    c.subject_request("renew", {"evidence_id": str(uuid4()), "request_id": str(uuid4()), "policy_version": "isolated-v1"}, 422)
    c.subject_request("withdraw", {"evidence_id": str(uuid4()), "request_id": str(uuid4()), "consent_id": cid, "purpose": "OTHER"}, 422)
    f.call("biometrics/consents/list", 403, user_id=uid, organization=f.foreign.organization_id)
    f.call("biometrics/templates/list", 403, user_id=uid, bearer=None)
    proof = s.evidence("renew", cid)
    second_session = s.control.call("authenticate", account="first", password=s.credentials["first"][1])["token"]
    c.tokens.append(second_session)
    c.subject_request("renew", proof, 403, second_session)
    c.subject_request("renew", {**proof, "consent_id": cid+1}, 403)
    c.subject_request("withdraw", {"request_id": str(uuid4()), "evidence_id": proof["evidence_id"], "consent_id": cid}, 403)
    evidence_id = UUID(proof["evidence_id"])
    with connect(c.port, SERVICE_LOGINS["bio_consent"], "accept522_wrong_binding") as conn:
        require(api(conn, "apply_biometric_consent",
                    (f.foreign.organization_id, uid, uuid4(), evidence_id, "renew", cid, "isolated-v1"))
                == {"apply_biometric_consent": None}, "Foreign tenant used a real proof")
        conn.commit()
        require(conn.execute("SELECT nullif(current_setting('app.organization_id',true),'') IS NULL AS clear")
                .fetchone()["clear"], "Tenant context survived scope")
    version = rows(f, """SELECT policy_document_hash,purpose,policy_version,expires_at-granted_at AS term
        FROM faceaccess.biometric_consent WHERE organization_id=%s AND consent_id=%s""", f.org, cid)[0]
    visible = s.control.call("view", token=second_session, action="grant", policy_version="isolated-v1")
    require(version == {"policy_document_hash": hashlib.sha256(visible["policy"].encode()).digest(),
                        "purpose": "FACE_ENTRY", "policy_version": "isolated-v1", "term": timedelta(days=30)},
            "Policy displayed to subject and persisted terms diverged")
    with connect(c.port, SERVICE_LOGINS["bio_evidence"], "accept522_wrong_purpose_binding") as conn:
        require(api(conn, "record_biometric_evidence",
                    (f.org, uid, uuid4(), "renew", cid, "unknown", version["policy_document_hash"], 30))
                == {"record_biometric_evidence": None}, "Evidence accepted a non-catalog policy")
    expiry = rows(f, """UPDATE faceaccess.biometric_consent SET expires_at=clock_timestamp()+interval '4 seconds'
        WHERE organization_id=%s AND consent_id=%s RETURNING expires_at""", f.org, cid)[0]["expires_at"]
    template = c.enroll(uid, cid)
    with connect(c.port, f.observer.info.user, "accept522_exact_cutoff") as projection:
        projection.execute("SELECT faceaccess.set_tenant_context(%s)", (f.org,))
        projection.execute("SET LOCAL ROLE faceaccess_bio_admin_owner")
        for just_before, expected in ((True, ("CURRENT", True)), (False, ("EXPIRED", False))):
            at = expiry-timedelta(microseconds=1) if just_before else expiry
            result = projection.execute("""SELECT
                faceaccess_auth_internal.bio52_consent_record(%s,%s,%s,%s)->>'state' AS state,
                faceaccess_auth_internal.bio52_template_record(%s,%s,%s,%s)->'available' AS available""",
                (f.org, uid, cid, at, f.org, uid, template["template_id"], at)).fetchone()
            require((result["state"], result["available"]) == expected, "Exact consent expiry boundary changed")
    c.schedule_wait(expiry, "bio_admin", lambda: c.enroll(uid, cid, 403))
    # Renew with a new proof only after verifying the first proof expires under a real lock wait.
    proof_expiry = rows(f, """UPDATE faceaccess.audit_log SET
        metadata=jsonb_set(metadata,'{expires_at}',to_jsonb(clock_timestamp()+interval '3 seconds'))
        WHERE action='bio52_evidence' AND request_id=%s RETURNING (metadata->>'expires_at')::timestamptz AS expiry""",
        evidence_id)[0]["expiry"]
    c.schedule_wait(proof_expiry, "bio_consent", lambda: c.subject_request("renew", proof, 403))
    renewed = c.subject_request("renew", s.evidence("renew", cid), 201)
    require(renewed["consent_id"] != cid and f.call("biometrics/templates/list", user_id=uid)["items"] == [],
            "Renewal retained a previous consent template")
    print("52.2 passed: seven strict contracts, subject proof and policy binding, exact upper boundaries and observed expiry waits", flush=True)
    return renewed["consent_id"]


def privileges_and_pagination(c, cid):
    f, uid = c.f, c.subject.uid
    actual = c.enroll(uid, cid)
    row = rows(f, """SELECT template_binding_id,embedding_encrypted,encryption_key_ref FROM faceaccess.face_data
        WHERE organization_id=%s AND face_data_id=%s""", f.org, actual["template_id"])[0]
    fields = ["FA_TEMPLATE_V1", f.org, uid, cid, row["template_binding_id"], 1, "SFace", "2021dec", 128, row["encryption_key_ref"]]
    aad = "|".join(map(str, fields)).encode()
    blob = row["embedding_encrypted"]
    cipher = AESGCM(f.biometric_key)
    require(struct.unpack("<128f", cipher.decrypt(blob[:12], blob[12:], aad)) == (1.0,)+((0.0,)*127),
            "Independent SFace storage verification failed")
    for index, alternate in enumerate(("FA_TEMPLATE_V2", f.foreign.organization_id, uid+1, cid+1, uuid4(), 2,
                                       "OTHER", "other", 127, "other-key")):
        changed = fields.copy()
        changed[index] = alternate
        try:
            cipher.decrypt(blob[:12], blob[12:], "|".join(map(str, changed)).encode())
        except InvalidTag:
            pass
        else:
            raise AssertionError("Authenticated metadata substitution succeeded")
    rows(f, """INSERT INTO faceaccess.face_data(organization_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,
        encryption_version,model_name,model_version,embedding_dimension,updated_at)
        SELECT %s,%s,%s,decode('00','hex'),'legacy-test',1,'SFace','2021dec',128,statement_timestamp()
        FROM generate_series(1,50) RETURNING face_data_id""", f.org, uid, cid)
    f.observer.execute("""INSERT INTO faceaccess.biometric_consent(organization_id,user_id,policy_version,policy_document_hash,
        purpose,collection_method,withdrawn_at) SELECT %s,%s,'legacy',decode(repeat('00',32),'hex'),
        'FACE_ENTRY','TEST',statement_timestamp() FROM generate_series(1,51)""", (f.org, uid))
    for kind, id_field in (("consents", "consent_id"), ("templates", "template_id")):
        before = f.call("biometrics/"+kind+"/list", user_id=uid)
        after = f.call("biometrics/"+kind+"/list", user_id=uid, after=before["next_after"])
        records = before["items"]+after["items"]
        ids = [item[id_field] for item in records]
        require(len(before["items"]) == 50 and len(after["items"]) >= 1 and after["next_after"] is None
                and ids == sorted(set(ids)) and ids[49] == before["next_after"]
                and all(item["user_id"] == uid for item in records), "Pagination or tenant subject projection changed")
        absent(("embedding_encrypted", "encryption_key_ref", "template_binding_id", "evidence_id", blob.hex()), json.dumps(records))
        if kind == "templates":
            require(sum(item["available"] for item in records) == 1, "Legacy template became eligible")
    for role, allowed in (
        ("bio_admin", ["admin_biometric_list", "admin_biometric_template"]),
        ("bio_consent", ["apply_biometric_consent"]),
        ("bio_evidence", ["record_biometric_evidence"]),
    ):
        with connect(c.port, SERVICE_LOGINS[role], "bio522_acl") as conn:
            grants = conn.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid
                WHERE n.nspname='faceaccess_api' AND has_function_privilege(current_user,p.oid,'EXECUTE') ORDER BY p.proname""").fetchall()
            require([item["proname"] for item in grants] == allowed, "Service gained unreviewed routines")
        permission_denied(c.port, role, "SELECT embedding_encrypted FROM faceaccess.face_data")
        permission_denied(c.port, role, "SELECT metadata FROM faceaccess.audit_log")
    print("52.2 passed: independent AES verification, metadata substitution, redacted paging and exact restricted service grants", flush=True)
    return actual["template_id"]


def exact_cancellation(c, cid, tid):
    f, uid = c.f, c.subject.uid
    peer = c.enroll(uid, cid)["template_id"]
    expected = queue(f, uid, cid, tid)
    source = next(command for command, state in expected.items() if state == "CANCELLED")
    other_consent = rows(f, """SELECT min(consent_id) AS id FROM faceaccess.biometric_consent
        WHERE organization_id=%s AND user_id=%s AND withdrawn_at IS NOT NULL""", f.org, uid)[0]["id"]

    def clone(kind="OPEN", source_type="AUTOMATIC", status="PENDING", consent=None, template=None):
        return rows(f, """INSERT INTO faceaccess.gate_command(organization_id,access_point_id,device_id,access_log_id,
            face_data_id,biometric_consent_id,face_template_revision,command_id,command_type,source,status,acknowledged_at,
            requested_by,expires_at)
            SELECT organization_id,access_point_id,device_id,access_log_id,%s,%s,%s,%s,%s,%s,%s,
            CASE WHEN %s='ACKNOWLEDGED' THEN clock_timestamp() END,CASE WHEN %s='MANUAL' THEN %s END,
            clock_timestamp()+interval '2 minutes' FROM faceaccess.gate_command WHERE gate_command_id=%s
            RETURNING gate_command_id""", template, consent, 1 if template else None, uuid4(), kind, source_type,
            status, status, source_type, c.binding[2], source)[0]["gate_command_id"]

    peer_command = clone(consent=cid, template=peer)
    legacy = clone()
    expected.update({
        peer_command: "PENDING", legacy: "PENDING", clone(consent=other_consent): "PENDING",
        clone(source_type="MANUAL"): "PENDING", clone(kind="CLOSE"): "PENDING",
        clone(status="ACKNOWLEDGED", consent=cid, template=peer): "ACKNOWLEDGED",
        clone(status="COMPLETED", consent=cid, template=peer): "COMPLETED",
    })
    event = rows(f, """INSERT INTO faceaccess.gate_event(organization_id,access_point_id,device_id,gate_command_id,event_id,
        event_type,severity,occurred_at) SELECT organization_id,access_point_id,device_id,gate_command_id,%s,
        'EMERGENCY_EGRESS','INFO',clock_timestamp() FROM faceaccess.gate_command WHERE gate_command_id=%s
        RETURNING gate_event_id""", uuid4(), source)[0]["gate_event_id"]

    def verify():
        actual = rows(f, "SELECT gate_command_id,status FROM faceaccess.gate_command WHERE gate_command_id=ANY(%s)",
                      list(expected))
        require({row["gate_command_id"]: row["status"] for row in actual} == expected, "Cancellation scope differs")

    change(f, "biometrics/templates/remove", 204, user_id=uid, template_id=tid, expected_revision=1)
    verify()
    proof = c.subject.evidence("withdraw", cid)
    c.subject_request("withdraw", proof)
    expected[peer_command] = expected[legacy] = "CANCELLED"
    verify()
    require(rows(f, "SELECT gate_command_id FROM faceaccess.gate_event WHERE gate_event_id=%s", event)[0]["gate_command_id"] == source,
            "Emergency egress history was detached")
    print("52.2 passed: exact template and consent cancellation, legacy face proof, preserved password, manual, safety and egress history", flush=True)


def competing_commits(c):
    f, s = c.f, c.subject
    uid = s.uid
    cid = c.subject_request("grant", s.evidence("grant"), 201)["consent_id"]
    proof = s.evidence("withdraw", cid)
    with connect(c.port, SERVICE_LOGINS["bio_admin"], "bio522_enrollment_winner") as leader:
        tid = c.stage_enrollment(leader, uid, cid)
        c.complete_handoff(leader, "bio_consent", lambda: c.subject_request("withdraw", proof))
    require(not rows(f, "SELECT 1 FROM faceaccess.face_data WHERE face_data_id=%s", tid), "Winning enrollment survived later withdrawal")

    for name, subject in s.additional.items():
        token = s.control.call("authenticate", account=name, password=s.credentials[name][1])["token"]
        c.tokens.append(token)
        uid = subject["user_id"]
        grant = s.evidence("grant", subject_token=token)
        cid = c.subject_request("grant", grant, 201, token)["consent_id"]
        revision = subject["updated_at"]
        if name == "race-one":
            with connect(c.port, SERVICE_LOGINS["bio_admin"], "bio522_before_delete") as leader:
                tid = c.stage_enrollment(leader, uid, cid)
                c.complete_handoff(leader, "user_admin", lambda: change(
                    f, "users/delete", user_id=uid, expected_updated_at=revision, expected_active=True))
            require(not rows(f, "SELECT 1 FROM faceaccess.face_data WHERE face_data_id=%s", tid), "Deletion lost the enrollment race")
        else:
            with connect(c.port, SERVICE_LOGINS["user_admin"], "bio522_deletion_winner") as leader:
                result = api(leader, "admin_user_lifecycle",
                             (*c.binding, uuid4(), "SOFT_DELETE", uid, datetime.fromisoformat(revision), True))
                require(result["admin_user_lifecycle"]["deleted"], "Deletion did not stage")
                c.complete_handoff(leader, "bio_admin", lambda: c.enroll(uid, cid, 403))
        require(rows(f, """SELECT withdrawal_reason FROM faceaccess.biometric_consent
            WHERE organization_id=%s AND consent_id=%s""", f.org, cid) == [{"withdrawal_reason": "ACCOUNT_DELETED"}],
            "Deletion left open consent")
    print("52.2 passed: both committed enrollment/withdrawal orders across the package and both enrollment/deletion orders", flush=True)


def time_and_failure(c, admin, pg_bin):
    f, s = c.f, c.subject
    uid = s.uid
    cid = c.subject_request("grant", s.evidence("grant"), 201)["consent_id"]
    org, sid = c.binding[:2]

    def consent_is_current(consent_id):
        page = f.call("biometrics/consents/list", user_id=uid, after=consent_id-1)
        return any(item["consent_id"] == consent_id and item["state"] == "CURRENT" for item in page["items"])

    times = rows(f, """SELECT created_at,mfa_verified_at FROM faceaccess.auth_session
        WHERE organization_id=%s AND session_id=%s""", org, sid)[0]
    for minutes in (5, 15):
        cutoff = rows(f, """UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '16 minutes',
            mfa_verified_at=clock_timestamp()-make_interval(mins=>%s)+interval '3 seconds'
            WHERE organization_id=%s AND session_id=%s RETURNING mfa_verified_at+make_interval(mins=>%s) AS moment""",
            minutes, org, sid, minutes)[0]["moment"]
        follower = (lambda: c.enroll(uid, cid, 403)) if minutes == 5 else (lambda: f.call("biometrics/consents/list", 403, user_id=uid))
        c.schedule_wait(cutoff, "bio_admin", follower)
        f.observer.execute("UPDATE faceaccess.auth_session SET created_at=%s,mfa_verified_at=%s WHERE organization_id=%s AND session_id=%s",
                           (*times.values(), org, sid))

    req = str(uuid4())
    body = dict(user_id=uid, consent_id=cid, fixture="basis-0", request_id=req)
    with audit_failure(f.observer, "bio52_template_enroll"):
        f.call("biometrics/templates/enroll", 503, **body)
    require(f.call("biometrics/templates/list", user_id=uid)["items"] == [], "Injected audit failure committed a template")
    f.call("biometrics/templates/enroll", 201, **body)
    f.call("biometrics/templates/enroll", 403, **body)

    proof = s.evidence("withdraw", cid)
    change_db(c.port, admin, pg_bin, f.directory, lambda: c.subject_request("withdraw", proof, 503))
    f.observer = f.stack.enter_context(connect(c.port, admin, "bio522_reconnected", autocommit=True))
    require(consent_is_current(cid), "Outage committed withdrawal")
    c.subject_request("withdraw", proof)

    cid = c.subject_request("grant", s.evidence("grant"), 201)["consent_id"]
    f.biometric_custody_process.terminate()
    f.biometric_custody_process.join(5)
    require(not f.biometric_custody_process.is_alive(), "Custody process did not stop")
    c.enroll(uid, cid, 503)
    require(f.call("biometrics/templates/list", user_id=uid)["items"] == [], "Custody failure left template state")
    proof = s.evidence("withdraw", cid)
    s.provider_process.terminate()
    s.provider_process.join(5)
    require(not s.provider_process.is_alive(), "Subject provider did not stop")
    c.subject_request("withdraw", proof, 503)
    require(consent_is_current(cid), "Provider loss changed consent")
    f.call("probe", 204)
    for path in ("roles/list", "users/list", "facilities/access-points/list", "access-plans/list", "access-permissions/list", "devices/list"):
        f.call(path)

    def revoke_capability():
        f.observer.execute("""DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s
            AND capability_code='manage_biometrics'""", (org, f.roles["Administrator"]))
    Fixture(c.port, f.observer, None).race(org, lambda: f.call("biometrics/consents/list", 403, user_id=uid),
        before_release=revoke_capability, application_pattern="runtime_bio_admin_%")
    require(rows(f, "SELECT revoked_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s",
                 org, sid)[0]["revoked_at"] is not None, "Capability change left admin session live")
    f.biometric_admin_channel.close()
    f.call("biometrics/templates/list", 503, user_id=uid)
    audit = rows(f, "SELECT action,metadata FROM faceaccess.audit_log WHERE organization_id=%s", org)
    absent((*c.tokens, f.token, f.phc, f.phrase, f.biometric_key.hex(), *(value[1] for value in s.credentials.values())),
           json.dumps(audit)+(f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("52.2 passed: live MFA and capability at lock waits, audit retry, database recovery, provider/custody/worker failure, redaction and Steps 44–51 compatibility", flush=True)


def acceptance(f, subject, port, admin, pg_bin):
    c = Contract(f, subject, port)
    cid = validation_and_boundaries(c)
    tid = privileges_and_pagination(c, cid)
    exact_cancellation(c, cid, tid)
    competing_commits(c)
    time_and_failure(c, admin, pg_bin)


if __name__ == "__main__":
    try:
        port, admin, pg_bin = int(sys.argv[1]), sys.argv[2], sys.argv[3]
        run(port, admin, acceptance=lambda f, subject: acceptance(f, subject, port, admin, pg_bin))
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"52.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"52.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"52.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
