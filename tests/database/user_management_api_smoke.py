"""Focused HTTPS and PostgreSQL implementation checks for Step 47.1."""

import json
import multiprocessing as mp
import secrets
import sys
import time
import traceback
from contextlib import ExitStack, contextmanager
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, connect, require, verify_target_environment
from activation_end_to_end import absent
from activation_runtime_integration import custody, process
from administrator_login_smoke import activate, post, provision, start_worker
from backend.activation_crypto import create_password_hash
from backend.activation_runtime import HISTORY_RESPONSE_LIMIT, PrivateClient, RemoteCustody, SharedAdmission, USER_ADMIN_RESPONSE_LIMIT
from backend.administrator_auth import create_administrator_app
from backend.contact_custody import contact_key_provider
from backend.biometric_custody import biometric_key_provider
from role_administration_smoke import permission_denied


@contextmanager
def api_fixture(port, admin, *, facilities=False, subscriptions=False, permissions=False, devices=False,
                biometrics=False, history=False, statistics=False, manual_gate=False, gate_history=False, omit_capability=None,
                login=True, realtime=False, operator=False, second_login=False, admission=None, before_workers=None):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable login")
    SERVICE_LOGINS.update({role: f"fa_step43_{role}" for role in ("login_password", "login_mfa", "login_session", "role_admin", "user_admin")})
    with ExitStack() as stack:
        observer = stack.enter_context(connect(port, admin, "api471_observer", autocommit=True))
        target = observer.execute("SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data").fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"], "Unexpected database target")
        root = Path(target["data"]).parent
        phrase = "Synthetic API test " + secrets.token_urlsafe(20)
        phc = create_password_hash(phrase)
        subject, foreign = provision(port, phc), provision(port, phc)
        org = subject.organization_id
        mfa_keys, _ = stack.enter_context(custody(AESGCM.generate_key(bit_length=256)))
        otp = activate(port, subject, phrase, RemoteCustody(PrivateClient(mfa_keys)))
        second_otp = activate(port, foreign, phrase, RemoteCustody(PrivateClient(mfa_keys))) if second_login else None
        roles = {row["name"]: row["role_id"] for row in observer.execute(
            "SELECT name,role_id FROM faceaccess.role WHERE organization_id=%s", (org,))}

        if before_workers:
            before_workers(stack, observer, org, foreign.organization_id)
        operators = []
        if operator:
            from operator_acceptance import provision_operator
            for i in range(9):
                operators.append(provision_operator(observer, org, roles["Receptionist/Operator"],
                                                   RemoteCustody(PrivateClient(mfa_keys)), i))

        if omit_capability is not None:
            observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code=%s",
                             (org, roles["Administrator"], omit_capability))

        now = [time.monotonic()]
        initial = now[0]
        limiter = admission if admission is not None else SharedAdmission(monotonic=(lambda: time.monotonic()+now[0]-initial) if realtime else (lambda: now[0]))
        now[0] += 300
        peer_password, peer_mfa = mp.Pipe()
        password, ppid = start_worker(stack, port, "login_password", limiter, proof=peer_password)
        mfa, mpid = start_worker(stack, port, "login_mfa", limiter, proof=peer_mfa, key_channel=mfa_keys)
        sessions, spid = start_worker(stack, port, "login_session", limiter)
        administration, apid = start_worker(stack, port, "role_admin", limiter)
        key = AESGCM.generate_key(bit_length=256)
        key_ref = "fixture-contact"
        contact, provider = mp.Pipe()
        key_process = stack.enter_context(process(contact_key_provider, (provider, key, key_ref)))
        provider.close()
        worker, wpid = start_worker(stack, port, "user_admin", limiter, key_channel=contact)
        require(len({ppid, mpid, spid, apid, wpid, key_process.pid}) == 6, "Worker isolation regressed")
        clients = dict(password=PrivateClient(password), mfa=PrivateClient(mfa), sessions=PrivateClient(sessions),
                       administration=PrivateClient(administration),
                       user_management=PrivateClient(worker, response_limit=USER_ADMIN_RESPONSE_LIMIT),
                       signing_key=Ed25519PrivateKey.generate())
        if operator:
            clients["enable_operator"] = True
        channels = {}
        existing = {ppid, mpid, spid, apid, wpid, key_process.pid}
        for enabled, kind in ((facilities, "facility"), (subscriptions, "subscription"), (permissions, "permission"), (devices, "device")):
            if enabled:
                role = f"{kind}_admin"
                SERVICE_LOGINS[role] = f"fa_step43_{role}"
                channel, pid = start_worker(stack, port, role, limiter)
                require(pid not in existing, "Management worker not isolated")
                existing.add(pid)
                channels[kind] = channel
                clients[f"{kind}_management"] = PrivateClient(channel, response_limit=USER_ADMIN_RESPONSE_LIMIT)
        identity = identity_channel = None
        if devices:
            SERVICE_LOGINS["device_identity"] = "fa_step43_device_identity"
            identity_channel, pid = start_worker(stack, port, "device_identity", limiter)
            require(pid not in existing, "Device identity worker was not isolated")
            identity = PrivateClient(identity_channel)
        biometric_key = biometric_custody_process = biometric_admin_channel = None
        if biometrics:
            SERVICE_LOGINS["bio_admin"] = "fa_step43_bio_admin"
            biometric_key = AESGCM.generate_key(bit_length=256)
            custody_client, custody_endpoint = mp.Pipe()
            biometric_custody_process = stack.enter_context(process(biometric_key_provider,
                (custody_endpoint, biometric_key, "isolated-biometric")))
            custody_endpoint.close()
            biometric_admin_channel, pid = start_worker(stack, port, "bio_admin", limiter, key_channel=custody_client)
            require(len({*existing, pid, biometric_custody_process.pid}) == len(existing)+2, "Biometric workloads overlap")
            clients["biometric_management"] = PrivateClient(biometric_admin_channel, response_limit=USER_ADMIN_RESPONSE_LIMIT)
        history_channel = None
        if history or statistics:
            SERVICE_LOGINS["history_reader"] = "fa_step43_history_reader"
            history_channel, pid = start_worker(stack, port, "history_reader", limiter)
            require(pid not in existing, "History worker was not isolated")
            history_client = PrivateClient(history_channel, response_limit=HISTORY_RESPONSE_LIMIT)
            if history:
                clients["history"] = history_client
            if statistics:
                clients["access_statistics"] = history_client
        manual_channel = None
        if manual_gate:
            SERVICE_LOGINS["manual_gate"] = "fa_step43_manual_gate"
            manual_channel, pid = start_worker(stack, port, "manual_gate", limiter)
            require(pid not in existing, "Manual gate worker was not isolated")
            clients["manual_gate"] = PrivateClient(manual_channel)
        gate_history_channel = None
        if gate_history:
            SERVICE_LOGINS["gate_history"] = "fa_step43_gate_history"
            gate_history_channel, _ = start_worker(stack, port, "gate_history", limiter)
            clients["gate_history"] = PrivateClient(gate_history_channel, response_limit=HISTORY_RESPONSE_LIMIT)
        origin, context = stack.enter_context(tls_server(partial(create_administrator_app, **clients), root))
        request = partial(post, origin, context)
        token = refresh = None
        if login:
            issued, refresh = request("login", {"organization": org, "username": "admin", "password": phrase, "code": otp.now()}, status=200)
            token = issued["access_token"]
            request("probe", {"organization": org}, token=token, status=403 if omit_capability == "view_audit_logs" else 204)

        def call(path, status=200, *, bearer=token, **fields):
            now[0] += 300
            result, _ = request(path, dict({"organization": org}, **fields), token=bearer, status=status)
            if status >= 400:
                require(result == {"status": "denied"}, "API error exposed details")
            return result

        yield SimpleNamespace(
            second_otp=second_otp, operators=operators, observer=observer, stack=stack, root=root, directory=target["data"], org=org, subject=subject, foreign=foreign,
            roles=roles, phc=phc, phrase=phrase, key=key, key_ref=key_ref, key_process=key_process, worker=worker,
            clients=clients, origin=origin, context=context, request=request, call=call, token=token, refresh=refresh, otp=otp,
            limiter=limiter, now=now, manual_gate_channel=manual_channel, gate_history_channel=gate_history_channel,
            facility_channel=channels.get("facility"), subscription_channel=channels.get("subscription"),
            permission_channel=channels.get("permission"),
            device_identity=identity,
            device_admin_channel=channels.get("device"),
            device_identity_channel=identity_channel,
            biometric_key=biometric_key,
            biometric_custody_process=biometric_custody_process,
            biometric_admin_channel=biometric_admin_channel, history_channel=history_channel,
        )


def run(port, admin):
    with api_fixture(port, admin) as f:
        observer, org, roles, call = f.observer, f.org, f.roles, f.call

        def mutate(path, status=200, **fields):
            return call(path, status, request_id=str(uuid4()), **fields)

        permission_denied(port, "user_admin", "SELECT email_encrypted FROM faceaccess.app_user")
        permission_denied(port, "user_admin", "SET ROLE faceaccess_user_admin_owner")
        permission_denied(port, "role_admin", "SELECT faceaccess_api.admin_user_get(1,1,1,1,1)")
        call("users/list", 403, organization=f.foreign.organization_id)
        call("users/get", 422, user_id=True)
        mutate("users/create", 403, role_id=roles["Administrator"], first_name="Synthetic", last_name="User", username="denied")
        admit = f.limiter.bind("user_admin", "user_admin")
        require(admit("reserve", stage="user_admin", source="127.0.0.1", organization=org), "Admission fixture failed")
        try:
            call("users/list", 429)
        finally:
            admit("release")

        profile = mutate("users/create", 201, role_id=roles["Visitor"], first_name=" Synthetic ", last_name="User", username=" Api%User ")
        uid = profile["user_id"]
        require(profile["username"] == "api%user" and profile["first_name"] == "Synthetic"
                and call("users/get", user_id=uid) == profile
                and call("users/list", prefix="API%")["users"] == [profile], "Create, retrieve or literal search failed")
        initial_revision = profile["updated_at"]
        profile = mutate("users/profile", user_id=uid, expected_updated_at=initial_revision,
                         first_name="Synthetic", last_name="Updated", username="api%user")
        require(profile["last_name"] == "Updated", "Profile mutation failed")
        mutate("users/profile", 403, user_id=uid, expected_updated_at=initial_revision, first_name="Denied", last_name="Stale", username="api%user")
        mutate("roles/assign", user_id=uid, expected_role_id=roles["Visitor"], role_id=roles["Receptionist/Operator"])
        profile = call("users/get", user_id=uid)
        require(profile["role_id"] == roles["Receptionist/Operator"], "Existing assignment did not update roster")

        local = "Canary" + uuid4().hex
        destination = local + "@example.invalid"
        mutate("users/contact/write", 422, user_id=uid, expected_updated_at=profile["updated_at"], channel="EMAIL",
               value=destination, verified=True)
        profile = mutate("users/contact/write", user_id=uid, expected_updated_at=profile["updated_at"], channel="EMAIL",
                         value=f" {local}@EXAMPLE.INVALID ")
        require(profile["email_present"] and not profile["email_verified"], "Contact write exposed or marked verification")
        flags = mutate("users/contact/read", user_id=uid, channel="EMAIL")
        require(flags == {"channel": "EMAIL", "present": True, "verified": False}, "Incorrect protected contact projection")
        stored = observer.execute("SELECT email_encrypted FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s", (org, uid)).fetchone()["email_encrypted"]
        start = len(f.key_ref) + 2
        require(stored[:start] == bytes((1, len(f.key_ref))) + f.key_ref.encode("ascii"), "Incorrect contact envelope header")
        aad = f"FA_CONTACT_V1|{org}|{uid}|EMAIL|{f.key_ref}".encode("ascii")
        require(AESGCM(f.key).decrypt(stored[start:start + 12], stored[start + 12:], aad).decode() == destination, "Incorrect stored ciphertext")
        profile = mutate("users/contact/write", user_id=uid, expected_updated_at=profile["updated_at"], channel="EMAIL", value=None)
        require(not profile["email_present"], "Contact removal failed")
        profile = mutate("users/suspend", user_id=uid, expected_updated_at=profile["updated_at"])
        require(not profile["is_active"] and call("users/list", active=False)["users"] == [profile], "Suspension failed")
        profile = mutate("users/reactivate", user_id=uid, expected_updated_at=profile["updated_at"])
        require(profile["is_active"], "Reactivation failed")
        deleted = mutate("users/delete", user_id=uid, expected_updated_at=profile["updated_at"], expected_active=True)
        require(deleted["deleted"] and deleted["user_id"] == uid, "Soft deletion failed")
        call("users/get", 403, user_id=uid)

        # A full page of legal wide profiles exceeds the default IPC frame size.
        observer.execute("""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
            SELECT %s,%s,repeat('誕',100),repeat('生',100),'page-'||g||repeat('日',92),clock_timestamp()
            FROM generate_series(1,51) g""", (org, roles["Visitor"]))
        page = call("users/list", prefix="page-")
        require(len(page["users"]) == 50 and len(call("users/list", prefix="page-", after=page["next_after"])["users"]) == 1,
                "Wide roster exceeded IPC bound or lost pagination")
        sid = int(jwt.decode(f.token, options={"verify_signature": False})["sid"])
        observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '6 minutes',
            mfa_verified_at=clock_timestamp()-interval '5 minutes 1 second' WHERE organization_id=%s AND session_id=%s""", (org, sid))
        call("users/list")
        mutate("users/contact/read", 403, user_id=page["users"][0]["user_id"], channel="EMAIL")
        f.now[0] += 300
        f.request("logout", {"organization": org}, cookie=f.refresh, status=204)
        call("users/list", 403)
        receipts = observer.execute("""SELECT action,metadata::text FROM faceaccess.audit_log WHERE organization_id=%s
            AND outcome='SUCCESS' AND action LIKE 'admin_user_%%'""", (org,)).fetchall()
        require(len(receipts) == 8, "Unexpected successful user-management audit count")
        absent((destination, local, f.phc, f.phrase, stored.hex()), json.dumps([profile, flags, receipts]) +
               (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
        print("47.1 passed: protected HTTPS lifecycle, assignment, restricted worker and admission, wide roster, contact AEAD, audit, MFA and redaction", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"47.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"47.1 database SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"47.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
