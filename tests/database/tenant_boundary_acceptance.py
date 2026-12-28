"""Paired synthetic controls across worker, HTTPS, custody and browser boundaries."""

import base64
import hmac
import json
import secrets
from dataclasses import replace
from datetime import datetime
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from activation_concurrency import api, require
from activation_runtime_integration import worker_options
from administrator_web_acceptance import browser
from backend.administrator_auth import AdminTokens
from backend.biometric_custody import synthetic_vector, template_aad
from backend.notification_delivery import NotificationDelivery, create_local_receipt_app
from backend.recognition_custody import _RecognitionCustody
from biometric_management_smoke import rows
from history_smoke import window
from notification_provider_workflow_acceptance import provider_fixture
from user_management_api_smoke import api_fixture, tls_server


def paired_vectors(subjects):
    reference = "paired"
    keys = {(s.organization_id, reference): secrets.token_bytes(32) for s in subjects}
    custody = _RecognitionCustody(keys)
    vector = synthetic_vector("basis-0")
    candidates = []
    for index, subject in enumerate(subjects, 1):
        org, uid = subject.organization_id, subject.user_id
        binding, nonce = str(uuid4()), secrets.token_bytes(12)
        aad = template_aad(org, uid, index, binding, reference)
        sealed = nonce + AESGCM(keys[org, reference]).encrypt(nonce, vector, aad)
        candidates.append(dict(template_id=index, org=org, subject=uid, consent=index, binding=binding,
                               revision=1, key_ref=reference, encryption_version=1, model_name="SFace",
                               model_version="2021dec", dimension=128, envelope=base64.b64encode(sealed).decode()))
    for local, other in (candidates, reversed(candidates)):
        def match(candidate):
            return custody("match", org=local["org"], query_embedding=base64.b64encode(vector).decode(),
                           templates=[candidate])

        for field in ("envelope", "consent"):
            expected = {"outcome": "MATCH", "subject_id": local["subject"]}
            require(match(local) == expected, "Local recognition control failed")
            try:
                match({**local, field: other[field]})
            except InvalidTag:
                pass
            else:
                raise AssertionError("Foreign binding produced usable recognition")
            require(match(local) == expected, "Failed swap contaminated local match")


def paired_api(port, f):
    scope = window()
    path = "access-history/list"
    tenants = [f.org, f.foreign.organization_id]
    sessions, args, points, profiles, cursors = {}, {}, {}, {}, {}
    for org, otp in zip(tenants, (f.otp, f.second_otp)):
        token = f.call("login", bearer=None, organization=org, username="admin", password=f.phrase,
                       code=otp.now())["access_token"]
        sessions[org] = AdminTokens(f.clients["signing_key"]).validate("Bearer " + token, org, include_expiry=True)
        args[org] = dict(organization=org, bearer=token)

        def create(route, **params):
            return f.call(route, 201, request_id=str(uuid4()), **args[org], **params)

        site = create("facilities/locations/create", name="Twin", address="Synthetic", time_zone="UTC")
        zone = create("facilities/zones/create", name="Twin", location_id=site["location_id"], description=None)
        points[org] = create("facilities/access-points/create", name="Twin", type="GATE",
                             zone_id=zone["zone_id"])["access_point_id"]
        role = rows(f, "SELECT role_id FROM faceaccess.role WHERE organization_id=%s AND name='Visitor'", org)[0]
        profiles[org] = create("users/create", **role, first_name="Twin", last_name="Visitor", username="twin")
        f.observer.execute("""INSERT INTO faceaccess.access_log(organization_id,access_point_id,request_id,
            occurred_at,location_time_zone,result,authentication_method,liveness_result,reason_code,user_anonymized_at)
            SELECT %s,%s,gen_random_uuid(),clock_timestamp(),'UTC','DENIED','PASSWORD','NOT_APPLICABLE',
            'NO_EFFECTIVE_PERMISSION',clock_timestamp() FROM generate_series(1,51)""", (org, points[org]))
        page = f.call(path, **args[org], **scope)
        require(len(page["items"]) == 50 and all(i["access_point_id"] == points[org] for i in page["items"]),
                "Mixed first page")
        cursors[org] = page["next_cursor"]

    def receipts(org):
        return rows(f, """SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s
            AND action='admin_access_history_read' AND outcome='SUCCESS'""", org)[0]["n"]

    for org, other in (tenants, reversed(tenants)):
        local, foreign = profiles[org], profiles[other]
        require(f.call("users/get", **args[org], user_id=local["user_id"]) == local, "Local read failed")
        f.call("users/get", 403, **args[org], user_id=foreign["user_id"])
        f.call("users/profile", 403, request_id=str(uuid4()), **args[org], user_id=foreign["user_id"], expected_updated_at=foreign["updated_at"],
               first_name="Changed", last_name="Visitor", username="twin")
        f.call(path, 403, organization=other, bearer=args[org]["bearer"], **scope)
        f.call(path, 403, **args[org], **scope, cursor=cursors[other])
        require(receipts(org) == 1 and f.call("users/get", **args[other], user_id=foreign["user_id"]) == foreign,
                "Cross-tenant effects")
        tail = f.call(path, **args[org], **scope, cursor=cursors[org])
        require([r["access_point_id"] for r in tail["items"]] == [points[org]] and not tail["next_cursor"],
                "Local cursor did not resume")

    a, b = tenants
    options = dict(worker_options(port, "history_reader", "paired"), row_factory=dict_row)
    with ConnectionPool(kwargs=options, min_size=0, max_size=1, timeout=2, open=True) as pool:
        pids = set()
        for org, principal, rollback in ((a,a,False), (a,a,True), (None,a,False), (b,a,False),
                                         (b,b,False), (a,b,False), (a,a,False)):
            with pool.connection() as db:
                pids.add(db.info.backend_pid)
                with db.transaction(force_rollback=rollback):
                    result = api(db, "admin_access_history", (org, *sessions[principal],
                        datetime.fromisoformat(scope["from_at"]), datetime.fromisoformat(scope["to_at"]),
                        None, None, None, None, None, None))["admin_access_history"]
                    if org == principal:
                        require(len(result["items"]) == 50 and all(r["access_point_id"] == points[org]
                                for r in result["items"]), "Pooled reader mixed rows")
                    else:
                        require(result is None, "Missing or foreign session admitted")
                state = db.execute("""SELECT current_setting('app.organization_id',true) AS tenant,
                    current_setting('app.tenant_context_stamp',true) AS stamp""").fetchone()
                require(not any(state.values()), "Tenant context leaked outside transaction")
        require(len(pids) == 1 and (receipts(a), receipts(b)) == (4, 3), "Unexpected connection or receipts")
    for org in tenants:
        require(rows(f, """SELECT count(*) AS n FROM faceaccess.access_log WHERE organization_id=%s""", org)
                == [{"n": 51}] and not rows(f, "SELECT 1 FROM faceaccess.gate_command WHERE organization_id=%s", org),
                "Unexpected decision or command")


def paired_callbacks(port, admin):
    with provider_fixture(port, admin) as a, provider_fixture(port, admin) as b:
        tenants = a, b
        routes, jobs, mapping = {}, {}, {}
        for i, n in enumerate(tenants):
            n.routes["WHATSAPP"] = replace(n.routes["WHATSAPP"], route=f"paired-wa-{i}")
            routes[n.routes["WHATSAPP"].route] = (n.f.org, "WHATSAPP", secrets.token_bytes(32))
            mapping[n.f.org] = n
            n.recipient = n.configure(i, ("WHATSAPP",))

        class Contacts:
            def call(self, operation, **fields):
                return mapping[fields["org"]].custody.call(operation, **fields)

        delivery = NotificationDelivery(a.db, {n.f.org: n.routes for n in tenants}, Contacts(), a.receipts)
        for n in tenants:
            source = n.source(n.recipient)
            require(delivery.tick(n.f.org) == 1, "Local send missing")
            jobs[n] = n.jobs(source)["WHATSAPP"]
            n.event = source
        require(delivery.tick(a.f.org) == 0, "Unexpected redelivery")

        with tls_server(lambda _: create_local_receipt_app(routes, a.receipts), a.f.root) as (origin, context):
            for n, foreign in (tenants, reversed(tenants)):
                def post(target, signer, occurrence, status):
                    route = target.routes["WHATSAPP"].route
                    key = routes[signer.routes["WHATSAPP"].route][2]
                    data = json.dumps(dict(correlation=jobs[occurrence]["idempotency_key"],
                        message_id=jobs[n]["provider_message_id"], event_id="delivered", status="DELIVERED")).encode()
                    request = Request(f"{origin}/notification-receipts/{route}", data,
                                      {"X-Hub-Signature-256": "sha256=" + hmac.digest(key, data, "sha256").hex()})
                    try:
                        response = urlopen(request, context=context, timeout=8)
                    except HTTPError as failure:
                        response = failure
                    with response:
                        require(response.status == status, "Wrong callback authorization")
                        return json.load(response) if status == 200 else None

                before = [t.jobs(t.event)["WHATSAPP"] for t in tenants]
                post(foreign, foreign, n, 403)
                post(n, n, foreign, 403)
                post(n, foreign, n, 403)
                require(before == [t.jobs(t.event)["WHATSAPP"] for t in tenants], "Foreign receipt mutated a job")
                for expected in (True, False):
                    require(post(n, n, n, 200) == {"recorded": expected}, "Callback did not reconcile once")
        for i, n in enumerate(tenants):
            require([c["to"] for c in n.wa.calls] == [f"1202555015{i}"]
                    and n.jobs(n.event)["WHATSAPP"]["status"] == "DELIVERED", "Misrouted notification")


def verify_isolation(port, admin):
    with api_fixture(port, admin, facilities=True, history=True, login=False, second_login=True) as f:
        paired_vectors((f.subject, f.foreign))
        paired_api(port, f)
    print("149 passed: paired custody, API and one pooled backend", flush=True)
    paired_callbacks(port, admin)
    print("149 passed: paired delivery and callbacks", flush=True)
    verify_browser(port, admin)


def verify_browser(port, admin):
    with api_fixture(port, admin, facilities=True, history=True, login=False, second_login=True) as f:
        f.observer.execute("""DELETE FROM faceaccess.role_capability WHERE organization_id=%s
            AND capability_code='manage_locations'""", (f.foreign.organization_id,))
        for subject, marker in ((f.subject, "FirstScope"), (f.foreign, "SecondScope")):
            f.observer.execute("""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,
                username,updated_at) SELECT organization_id,role_id,%s,'Visitor','twin',clock_timestamp()
                FROM faceaccess.role WHERE organization_id=%s AND name='Visitor'""", (marker, subject.organization_id))
        f.observer.execute("""INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
            VALUES (%s,'Twin','Synthetic','UTC',now())""", (f.org,))
        f.observer.execute("""INSERT INTO faceaccess.zone(organization_id,location_id,name,updated_at)
            SELECT organization_id,location_id,'Twin',now() FROM faceaccess.location WHERE organization_id=%s""", (f.org,))
        f.observer.execute("""INSERT INTO faceaccess.access_point(organization_id,zone_id,name,type,updated_at)
            SELECT organization_id,zone_id,'Twin','GATE',now() FROM faceaccess.zone WHERE organization_id=%s""", (f.org,))
        f.observer.execute("""INSERT INTO faceaccess.access_log(organization_id,access_point_id,request_id,
            occurred_at,location_time_zone,result,authentication_method,liveness_result,reason_code,user_anonymized_at)
            SELECT organization_id,access_point_id,gen_random_uuid(),clock_timestamp(),'UTC','DENIED','PASSWORD',
            'NOT_APPLICABLE','NO_EFFECTIVE_PERMISSION',clock_timestamp() FROM faceaccess.access_point
            CROSS JOIN generate_series(1,51) WHERE organization_id=%s""", (f.org,))
        browser(f, 149)
        require(not rows(f, "SELECT 1 FROM faceaccess.location WHERE organization_id=%s", f.foreign.organization_id),
                "Restricted location mutation crossed boundary")
