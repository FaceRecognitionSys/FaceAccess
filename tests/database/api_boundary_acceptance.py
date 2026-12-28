"""Focused Step 151 HTTPS and service-role checks for the disposable harness."""
import json
from functools import partial
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from activation_concurrency import SERVICE_LOGINS, require
from activation_end_to_end import absent
from administrator_login_smoke import post
from backend.activation_crypto import new_token
from backend.administrator_auth import create_administrator_app
from backend.biometric_subject import create_subject_consent_app
from backend.initial_admin_activation import _ROUTINES
from biometric_management_smoke import change, rows, subject_provider
from history_smoke import window
from terminal_password_smoke import enroll_terminal, start_terminal
from user_management_api_smoke import api_fixture, tls_server


class Observed:
    def __init__(self, client):
        self.client, self.calls, self.offline = client, 0, False

    def call(self, *args, **kwargs):
        self.calls += 1
        if self.offline:
            raise OSError("synthetic-private-diagnostic")
        return self.client.call(*args, **kwargs)


def sizes(f, worker, origin, context, path, token, bodies, limit, success):
    headers = {"Content-Type": "application/json"}
    if token:
        headers.update({"Origin": origin, "X-FaceAccess-Activation": "1", "Authorization": "Bearer " + (token[0] if isinstance(token, list) else token)})

    def send(payload, status, split=False, index=0):
        if isinstance(token, list):
            headers["Authorization"] = "Bearer " + token[index]
        f.now[0] += 300
        before = worker.calls
        data = iter((payload[:limit], payload[limit:])) if split else payload
        request = Request(origin + path, data, headers)
        try:
            response = urlopen(request, context=context, timeout=8)
        except HTTPError as failure:
            response = failure
        with response:
            require(response.status == status and response.headers["Cache-Control"] == "no-store",
                    f"{path} expected {status}, got {response.status}")
            result = json.load(response)
            require(worker.calls - before == int(status == success), "Unexpected dispatch count")
            if status != success:
                require(result == {"status": "denied"}, "Unredacted error")
            return result

    for i, (size, status) in enumerate(((limit-1, success), (limit, success), (limit+1, 413), (limit+1, 413))):
        payload = json.dumps(bodies[i]).encode()
        require(len(payload) < limit, "Body fixture exceeds boundary")
        send(payload.ljust(size), status, i == 3, i)
    for bad in (b"{", b"[]", json.dumps(dict(bodies[-1], extra="synthetic-private-input")).encode()):
        send(bad, 422)


def privileges(f):
    require(rows(f, """SELECT count(*) AS n, bool_and(relrowsecurity AND relforcerowsecurity) AS forced
        FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind IN ('r','p')
        AND relname<>'schema_migrations'""") == [{"n": 23, "forced": True}], "Forced RLS or table count changed")
    for role in ("history_reader", "user_admin", "bio_consent", "bio_evidence", "device_identity"):
        login = SERVICE_LOGINS[role]
        actual = rows(f, """SELECT p.proname FROM pg_proc p WHERE p.pronamespace='faceaccess_api'::regnamespace
            AND has_function_privilege(%s,p.oid,'EXECUTE')""", login)
        require(sorted(item["proname"] for item in actual) == sorted(_ROUTINES[role]), "Routine mismatch " + role)
        denied = rows(f, """SELECT c.relname FROM pg_class c JOIN pg_roles r ON r.rolname=%s
            WHERE c.relnamespace='faceaccess'::regnamespace AND c.relkind IN ('r','p')
            AND (r.rolsuper OR r.rolbypassrls OR pg_has_role(r.oid,c.relowner,'MEMBER')
              OR has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
              OR has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))""", login)
        require(not denied, "Unexpected direct rights " + role + str(denied))


def run(port, admin):
    with api_fixture(port, admin, history=True, facilities=True, devices=True, operator=True) as f:
        people = [change(f, "users/create", 201, first_name="Twin", last_name="Fixture", username=name,
                         role_id=f.roles["Visitor"]) for name in ("lit%one", "lit_one", "lit'one", "lit.one")]
        for user in people:
            require(f.call("users/list", prefix=user["username"][:4])["users"] == [user], "Prefix was not literal")
        visitor = people[0]
        action = dict(request_id=str(uuid4()), user_id=visitor["user_id"], expected_updated_at=visitor["updated_at"],
                      first_name="Edited", last_name="Fixture", username=visitor["username"])
        saved = f.call("users/profile", **action)
        f.call("users/profile", 403, **action)
        op = f.operators[0]
        operator, _ = post(f.origin, f.context, "login", dict(organization=f.org, username=op.username,
                           password=op.password, code=op.otp.now()), status=200, operator=True)
        f.call("users/profile", 403, bearer=operator["access_token"],
               **dict(action, request_id=str(uuid4()), expected_updated_at=saved["updated_at"], first_name="Denied"))
        require(f.call("users/get", user_id=saved["user_id"]) == saved
                and all(f.call("users/get", user_id=p["user_id"]) == p for p in people[1:]), "Unexpected mutation")
        require(len(rows(f, """SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s
            AND action='admin_user_profile' AND outcome='SUCCESS'""", f.org)) == 1, "Mutation receipts mismatch")

        history = Observed(f.clients["history"])
        app = partial(create_administrator_app, **dict(f.clients, history=history))
        origin, ctx = f.stack.enter_context(tls_server(app, f.root))
        query = dict(organization=f.org, **window())
        sizes(f, history, origin, ctx, "/admin/access-history/list", f.token, [query]*4, 4096, 200)
        history.offline = True
        result, _ = post(origin, ctx, "access-history/list", query, token=f.token, status=503)
        require(result == {"status": "denied"}, "Diagnostic escaped")
        history.offline = False
        post(origin, ctx, "access-history/list", query, token=f.token, status=200)
        require(len(rows(f, """SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s
            AND action='admin_access_history_read'""", f.org)) == 3, "Unexpected history success")

        phrase = new_token()
        provider, control, consent, _ = subject_provider(f, port, {f"visitor{i}": (v["user_id"], phrase) for i,v in enumerate(people)})
        subject = Observed(provider)
        origin, ctx = f.stack.enter_context(tls_server(partial(create_subject_consent_app,
            provider=subject, consent=consent), f.root))
        tokens, bodies = [], []
        for i in range(4):
            token = control.call("authenticate", account=f"visitor{i}", password=phrase)["token"]
            tokens.append(token)
            args = dict(token=token, action="grant", consent_id=None, policy_version="isolated-v1")
            challenge = control.call("view", **args)["challenge"]
            proof = control.call("confirm", **args, challenge=challenge, confirmed=True)
            bodies.append(dict(request_id=str(uuid4()), evidence_id=proof["evidence_id"], policy_version="isolated-v1"))
        sizes(f, subject, origin, ctx, "/biometrics/consents/grant", tokens, bodies, 2048, 201)
        require(len(rows(f, "SELECT 1 FROM faceaccess.biometric_consent WHERE organization_id=%s", f.org)) == 2,
                "Unexpected consent count")

        for key in ("terminal_verify", "terminal_proof"):
            SERVICE_LOGINS[key] = "fa_step43_" + key
        device = Observed(f.device_identity)
        f.device_identity = device
        certs, origin, *_ = start_terminal(f, port)
        site = change(f, "facilities/locations/create", 201, name="Api", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, name="Zone", location_id=site["location_id"], description=None)
        point = change(f, "facilities/access-points/create", 201, name="Point", type="GATE", zone_id=zone["zone_id"])
        peer = enroll_terminal(f, certs, origin, point["access_point_id"])
        sizes(f, device, origin, peer.context, "/device/identity", None, [{}]*4, 1024, 200)
        privileges(f)
        audit = rows(f, "SELECT metadata::text FROM faceaccess.audit_log WHERE organization_id=%s", f.org)
        absent([phrase, f.token, *tokens, peer.enrollment_secret, "synthetic-private-input", "synthetic-private-diagnostic"],
               json.dumps(audit) + (f.root / "postgres.log").read_text(errors="replace"))
        print("151 passed: 21 HTTPS boundary cases, literal prefixes, replay, recovery, five worker ACLs", flush=True)
