"""Lifecycle observations only. No retention scheduler or physical capture."""
import base64
import json
import time
from datetime import timedelta
from functools import partial
from uuid import uuid4

from activation_concurrency import connect, require
from activation_end_to_end import absent
from administrator_login_acceptance import audit_failure
from backend.activation_crypto import new_token
from backend.biometric_custody import synthetic_vector
from backend.biometric_subject import create_subject_consent_app
from biometric_management_smoke import change, queue, rows, subject_post, subject_provider, verify_envelope
from facial_enrollment_smoke import confirm
from user_management_api_smoke import api_fixture, tls_server


def encrypted(f, uid):
    return rows(f, """SELECT embedding_encrypted FROM faceaccess.face_data
        WHERE organization_id=%s AND user_id=%s""", f.org, uid)


def cohort(f, port, names):
    users = {name: change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                          last_name="Privacy", username=name) for name in names}
    identities = {name: (record["user_id"], new_token()) for name, record in users.items()}
    provider, control, consent, _ = subject_provider(f, port, identities)
    origin, ctx = f.stack.enter_context(tls_server(partial(create_subject_consent_app, provider=provider,
                                                           consent=consent), f.root))
    request = partial(subject_post, f, origin, ctx)
    templates = {}
    for name, (uid, phrase) in identities.items():
        token = control.call("authenticate", account=name, password=phrase)["token"]
        evidence = confirm(control, token, "grant", policy_version="isolated-v1")
        proof = dict(request_id=str(uuid4()), evidence_id=evidence["evidence_id"], policy_version="isolated-v1")
        cid = request("grant", proof, token, 201)["consent_id"]
        record = change(f, "biometrics/templates/enroll", 201, user_id=uid, consent_id=cid, fixture="basis-0")
        tid = record["template_id"]
        verify_envelope(f, uid, cid, tid)
        blob = encrypted(f, uid)[0]["embedding_encrypted"]
        require(len(blob) == 540 and len(synthetic_vector("basis-0")) == 512, "Envelope size")
        require(set(record) == {"template_id","consent_id","user_id","registered_at","updated_at","revision",
                "model_name","model_version","embedding_dimension","available"} and record["available"],
                "Unexpected metadata projection")
        templates[name] = uid, cid, tid, blob, token, proof, users[name]["updated_at"]
    return templates, request, control


def expiry(f, port, admin, case):
    uid, cid, tid, blob, *_ = case
    cutoff = rows(f, """UPDATE faceaccess.biometric_consent SET expires_at=clock_timestamp()+interval '1 second'
        WHERE organization_id=%s AND consent_id=%s RETURNING expires_at""", f.org, cid)[0]["expires_at"]
    with connect(port, admin, "privacy_cutoff") as db:
        db.execute("SELECT faceaccess.set_tenant_context(%s)", (f.org,))
        db.execute("SET LOCAL ROLE faceaccess_recognition_owner")
        for offset in (-1, 0, 1):
            ok = db.execute("""SELECT EXISTS(SELECT FROM faceaccess_auth_internal.bio58_current_consent(
                %s,%s,%s,%s)) AS ok""", (f.org, uid, cid, cutoff+timedelta(microseconds=offset))).fetchone()["ok"]
            require(ok is (offset < 0), "Consent boundary changed")
    time.sleep(1.05)
    metadata = f.call("biometrics/templates/list", user_id=uid)["items"]
    require(len(metadata) == 1 and metadata[0]["template_id"] == tid and not metadata[0]["available"]
            and encrypted(f, uid) == [{"embedding_encrypted": blob}], "Expiry storage and eligibility diverged")


def run(port, admin):
    with (api_fixture(port, admin, biometrics=True, facilities=True) as f,
          api_fixture(port, admin, biometrics=True) as sibling):
        foreign, _, _ = cohort(sibling, port, ["control"])
        subjects, request, control = cohort(f, port, ["control","expiry","removal","renew","withdraw","deletion"])
        from retention_recovery import verify
        verify(f,sibling,port,admin)
        expiry(f, port, admin, subjects["expiry"])
        for name, action in (("removal","bio52_template_remove"), ("renew","bio52_consent_renew"),
                             ("withdraw","bio52_consent_withdraw"), ("deletion","admin_user_soft_delete")):
            uid, cid, tid, blob, token, grant, revision = subjects[name]
            from restriction_ledger import Witness
            archive = uuid4().bytes
            witness = Witness(f.observer,f.org,archive)
            commands = queue(f, uid, cid, tid)
            witness.checkpoint(f.observer)
            def history():
                return rows(f, """SELECT access_log_id,authentication_method,result,occurred_at
                    FROM faceaccess.access_log WHERE organization_id=%s AND user_id=%s ORDER BY access_log_id""", f.org, uid)
            before = history()
            rid = str(uuid4())
            if name == "removal":
                params = dict(request_id=rid, user_id=uid, template_id=tid, expected_revision=1)
                with audit_failure(f.observer, action):
                    f.call("biometrics/templates/remove", 503, **params)
                assert not rows(f,"SELECT 1 FROM dry152.removed")
                assert witness.matches(f.observer,archive)
                require(encrypted(f, uid) == [{"embedding_encrypted": blob}] and
                        all(row["status"] == "PENDING" for row in rows(f, """SELECT status FROM faceaccess.gate_command
                            WHERE organization_id=%s AND gate_command_id=ANY(%s)""", f.org, list(commands))) and
                        not rows(f, "SELECT 1 FROM faceaccess.audit_log WHERE request_id=%s", rid), "Partial removal")
                f.call("biometrics/templates/remove", 204, **params)
                f.call("biometrics/templates/remove", 403, **params)
            elif name == "deletion":
                f.call("users/delete", request_id=rid, user_id=uid, expected_updated_at=revision, expected_active=True)
                f.call("users/get", 403, user_id=uid)
            else:
                scope = {"consent_id": cid}
                if name == "renew":
                    scope["policy_version"] = "isolated-v1"
                proof = confirm(control, token, name, **scope)
                body = dict(scope, request_id=rid, evidence_id=proof["evidence_id"])
                request(name, body, token, 201 if name == "renew" else 200)
                request(name, dict(body, request_id=str(uuid4())), token, 403)
            request("grant", dict(grant, request_id=str(uuid4())), token, 403)
            require(not encrypted(f, uid) and history() == before and len(before) == 2, "History or deletion mismatch")
            require(len(rows(f, """SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s
                AND action=%s AND outcome='SUCCESS'""", f.org, rid, action)) == 1, "Scoped receipt missing")
            assert rows(f,"SELECT generation FROM dry152.removed WHERE org=%s AND template=%s AND consent=%s",
                        f.org,tid,cid)==[{"generation":1}]
            assert not witness.matches(f.observer,archive)
            witness.checkpoint(f.observer)
            with f.observer.transaction(force_rollback=True):
                f.observer.execute("UPDATE dry152.removed SET generation=2 WHERE org=%s AND template=%s",
                                   (f.org,tid))
                assert not witness.matches(f.observer,archive)
            assert witness.matches(f.observer,archive)
            states = rows(f, """SELECT g.gate_command_id,g.status,g.command_type,a.authentication_method
                FROM faceaccess.gate_command g JOIN faceaccess.access_log a USING(organization_id,access_log_id)
                WHERE g.organization_id=%s AND a.user_id=%s""", f.org, uid)
            require(len(states) == 3, "Command history lost")
            for row in states:
                expected = commands[row["gate_command_id"]]
                if name == "deletion" and row["command_type"] == "OPEN":
                    expected = "CANCELLED"
                require(row["status"] == expected, "Unexpected cancellation scope " + name)
            for fixture, data in ((f, subjects), (sibling, foreign)):
                user, _, _, original, *_ = data["control"]
                require(encrypted(fixture, user) == [{"embedding_encrypted": original}], "Unrelated template altered")

        canaries = [f.biometric_key, synthetic_vector("basis-0"), *(item[3] for item in subjects.values())]
        surfaces = (f.root / "postgres.log").read_text(errors="replace")
        for table in ("audit_log", "notification"):
            surfaces += json.dumps(rows(f, f"SELECT to_jsonb(t)::text FROM faceaccess.{table} t WHERE organization_id=%s", f.org))
        absent([encoded for v in canaries for encoded in (v.hex(), base64.b64encode(v).decode())], surfaces)
        print("152 passed: seven encrypted templates, three cutoff instants, four lifecycle operations, rollback and two controls", flush=True)
