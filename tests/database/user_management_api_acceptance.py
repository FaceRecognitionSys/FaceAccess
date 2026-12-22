"""Step 47.2 API acceptance with the existing isolated HTTPS and PostgreSQL fixtures."""

import json
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

import jwt
import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.types.json import Jsonb

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_acceptance import Fixture, audit_failure
from role_administration_acceptance import family, state_is
from role_administration_smoke import fixture_user, permission_denied
from user_management_api_smoke import api_fixture
from user_management_smoke import UserChecks


def raw_denial(f, status, body, **headers):
    request = Request(f.origin + "/admin/users/list", body, headers)
    try:
        with urlopen(request, context=f.context, timeout=10):
            raise AssertionError("Invalid HTTPS request succeeded")
    except HTTPError as response:
        require(response.code == status and response.headers["Cache-Control"] == "no-store"
                and json.load(response) == {"status": "denied"}, "Incorrect redacted HTTPS denial")


def roster(f, port):
    headers = {"Origin": f.origin, "Content-Type": "application/json", "X-FaceAccess-Activation": "1",
               "Authorization": "Bearer " + f.token}
    body = json.dumps({"organization": f.org}).encode()
    raw_denial(f, 403, body, **dict(headers, Origin="https://different.example.invalid"))
    raw_denial(f, 403, body, **{name: value for name, value in headers.items() if name != "X-FaceAccess-Activation"})
    raw_denial(f, 422, b'{"invalid":', **headers)
    raw_denial(f, 413, b" " * 8193, **headers)
    f.call("users/list", 403, bearer=None)
    f.call("users/list", 403, bearer="malformed")
    for fields in ({"after": -1}, {"after": 2**63}, {"active": "true"}, {"prefix": " "}, {"prefix": "x"*101}, {"actor": f.subject.user_id}):
        f.call("users/list", 422, **fields)
    for value in (0, True, "1", 2**63):
        f.call("users/get", 422, user_id=value)

    foreign_role = f.observer.execute("SELECT role_id FROM faceaccess.role WHERE organization_id=%s AND name='Visitor'",
                                     (f.foreign.organization_id,)).fetchone()["role_id"]
    foreign_user = fixture_user(f.observer, f.foreign.organization_id, foreign_role)
    f.call("users/list", 403, organization=f.foreign.organization_id)
    for target in (foreign_user, f.subject.user_id):
        f.call("users/get", 403, user_id=target)
        f.call("users/contact/read", 403, request_id=str(uuid4()), user_id=target, channel="EMAIL")
    current = f.observer.execute("SELECT updated_at FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s",
                                 (f.org, f.subject.user_id)).fetchone()["updated_at"].isoformat()
    f.call("users/delete", 403, request_id=str(uuid4()), user_id=f.subject.user_id, expected_updated_at=current, expected_active=True)
    permission_denied(port, "user_admin", "SELECT secret_hash FROM faceaccess.user_credential")
    permission_denied(port, "user_admin", "SET ROLE faceaccess_user_admin_owner")
    permission_denied(port, "user_admin", "SELECT faceaccess_api.admin_role_list(1,1,1,1,0)")
    permission_denied(port, "role_admin", "SELECT faceaccess_api.admin_user_get(1,1,1,1,1)")

    fields = {"role_id": f.roles["Visitor"], "first_name": " Synthetic ", "last_name": "User", "username": " API%Target "}
    for extras, status in (({"role_id": foreign_role}, 403), ({"role_id": f.roles["Administrator"]}, 403),
                           ({"request_id": "00000000-0000-0000-0000-000000000000"}, 422), ({"first_name": "Bad\nName"}, 422)):
        f.call("users/create", status, **dict({"request_id": str(uuid4()), **fields}, **extras))
    profile = f.call("users/create", 201, request_id=str(uuid4()), **fields)
    require(set(profile) == {"user_id", "role_id", "first_name", "last_name", "username", "is_active", "updated_at",
                             "email_present", "email_verified", "phone_present", "phone_verified"}
            and profile["first_name"] == "Synthetic" and profile["username"] == "api%target"
            and f.call("users/get", user_id=profile["user_id"]) == profile
            and f.call("users/list", prefix="API%") == {"users": [profile], "next_after": None},
            "Roster projection or literal search differs from the contract")
    f.observer.execute("""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
        SELECT %s,%s,repeat('誕',100),repeat('生',100),'page-'||g||repeat('日',92),clock_timestamp()
        FROM generate_series(1,51) g""", (f.org, f.roles["Visitor"]))
    first = f.call("users/list", prefix="page-")
    second = f.call("users/list", prefix="page-", after=first["next_after"])
    ids = [row["user_id"] for row in first["users"] + second["users"]]
    require(len(first["users"]) == 50 and len(second["users"]) == 1 and second["next_after"] is None
            and ids == sorted(set(ids)) and first["next_after"] == ids[49], "Bounded roster lost stable pagination")
    print("47.2 passed: HTTPS request guards, validation, exact roster shape, bounded pagination, protected identities and tenant/worker isolation", flush=True)
    return profile


def authorization_and_race(f, port, profile):
    claims = jwt.decode(f.token, options={"verify_signature": False})
    sid, uid = int(claims["sid"]), profile["user_id"]
    race = Fixture(port, f.observer, None).race
    edit = {"user_id": uid, "expected_updated_at": profile["updated_at"], "first_name": "Synthetic",
            "last_name": "Concurrent", "username": profile["username"], "request_id": str(uuid4())}
    f.call("users/profile", 422, **dict(edit, expected_updated_at="2020-01-01T00:00:00"))
    f.call("users/profile", 422, **dict(edit, expected_updated_at=0))
    f.call("users/profile", **edit)
    f.call("users/profile", 403, **edit)
    current = f.call("users/get", user_id=uid)
    # An independent authenticated role transaction owns the tenant lock until it commits.
    with connect(port, SERVICE_LOGINS["role_admin"], "accept472_assignment") as leader, ThreadPoolExecutor() as pool:
        assigned = api(leader, "admin_role_change", (f.org, sid, f.subject.user_id, claims["exp"], uuid4(), "assign", uid,
                       Jsonb(profile["role_id"]), Jsonb(f.roles["Authorized User"])))["admin_role_change"]
        require(assigned == {"target_id": uid}, "Concurrent assignment fixture did not stage")
        pending = pool.submit(f.call, "users/profile", 403,
                              **dict(edit, expected_updated_at=current["updated_at"], request_id=str(uuid4()), last_name="Stale"))
        try:
            limit = time.monotonic() + 3
            while not f.observer.execute("""SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name='runtime_user_admin_441'
                AND wait_event='advisory' AND %s=ANY(pg_blocking_pids(pid))) AS waiting""",
                (leader.info.backend_pid,)).fetchone()["waiting"]:
                require(time.monotonic() < limit, "HTTPS writer did not wait for changed role")
                time.sleep(.02)
            leader.commit()
        finally:
            leader.rollback()
        pending.result(timeout=8)
    current = f.call("users/get", user_id=uid)
    require(current["role_id"] == f.roles["Authorized User"] and current["last_name"] == "Concurrent", "Concurrent stale profile committed")
    f.call("roles/assign", request_id=str(uuid4()), user_id=uid, expected_role_id=current["role_id"], role_id=f.roles["Visitor"])

    dates = ("created_at", "mfa_verified_at")
    before = f.observer.execute("SELECT created_at,mfa_verified_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s",
                                (f.org, sid)).fetchone()
    for minutes, endpoint, fields in (
        (5, "users/contact/read", {"request_id": str(uuid4()), "user_id": uid, "channel": "EMAIL"}),
        (15, "users/list", {}),
    ):
        f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '16 minutes',
            mfa_verified_at=clock_timestamp()-make_interval(mins=>%s)+interval '2 seconds'
            WHERE organization_id=%s AND session_id=%s""", (minutes, f.org, sid))
        if minutes == 5:
            f.call(endpoint, **dict(fields, request_id=str(uuid4())))
        else:
            f.call(endpoint)

        def cross_deadline():
            deadline = f.observer.execute("""SELECT mfa_verified_at+make_interval(mins=>%s) AS deadline,
                clock_timestamp() AS observed FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s""",
                (minutes, f.org, sid)).fetchone()
            remaining = (deadline["deadline"] - deadline["observed"]).total_seconds()
            require(0 < remaining < 3, "MFA deadline did not cross during observed advisory wait")
            time.sleep(remaining + .05)

        race(f.org, lambda: f.call(endpoint, 403, **fields), before_release=cross_deadline,
             application_pattern="runtime_user_admin_%")
        f.observer.execute("UPDATE faceaccess.auth_session SET created_at=%s,mfa_verified_at=%s WHERE organization_id=%s AND session_id=%s",
                           (*(before[name] for name in dates), f.org, sid))
    expired = int(time.time()) - 1
    previous = jwt.encode(dict(claims, iat=expired-30, exp=expired), f.clients["signing_key"],
                          algorithm="EdDSA", headers={"typ": "faceaccess-admin+jwt"})
    f.call("users/list", 403, bearer=previous)
    print("47.2 passed: observed competing writes, existing role assignment, stale requests, expired JWT and live MFA cutoffs", flush=True)
    return f.call("users/get", user_id=uid)


def contacts_and_rollback(f, profile, checks):
    uid = profile["user_id"]
    values = {"EMAIL": "Canary" + uuid4().hex + "@example.invalid", "WHATSAPP": "+12025550164"}
    encrypted = {}

    def write(channel, value, **kwargs):
        return f.call("users/contact/write", request_id=str(uuid4()), user_id=uid, expected_updated_at=profile["updated_at"],
                      channel=channel, value=value, **kwargs)

    def contact(channel, status=200):
        return f.call("users/contact/read", status, request_id=str(uuid4()), user_id=uid, channel=channel)

    f.call("users/contact/write", 422, request_id=str(uuid4()), user_id=uid, expected_updated_at=profile["updated_at"], channel="EMAIL")
    write("WHATSAPP", "202-555-0164", status=422)
    for channel, value in values.items():
        profile = write(channel, value)
        require(contact(channel) == {"channel": channel, "present": True, "verified": False}, "Contact API leaked data or set verification")
    row = checks.row("SELECT email_encrypted,phone_encrypted FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s", f.org, uid)
    for channel, envelope in zip(values, row.values()):
        encrypted[channel] = envelope
        start = 2 + len(f.key_ref)
        aad = f"FA_CONTACT_V1|{f.org}|{uid}|{channel}|{f.key_ref}".encode()
        require(AESGCM(f.key).decrypt(envelope[start:start+12], envelope[start+12:], aad).decode() == values[channel],
                "Stored contact failed exact AAD authentication")
    resource = checks.dependent_fixture(uid, f.phc)
    _, _, log_id, face, _, _ = resource
    jobs = {channel: checks.job(uid, log_id, channel, "PROCESSING") for channel in values}
    f.observer.execute("""UPDATE faceaccess.app_user SET email_verified_at=clock_timestamp(),phone_verified_at=clock_timestamp()
        WHERE organization_id=%s AND user_id=%s""", (f.org, uid))
    profile = write("EMAIL", None)
    require(contact("EMAIL") == {"channel": "EMAIL", "present": False, "verified": False}
            and contact("WHATSAPP") == {"channel": "WHATSAPP", "present": True, "verified": True}
            and checks.job_state(jobs["EMAIL"])["status"] == "CANCELLED" and checks.job_state(jobs["WHATSAPP"])["status"] == "PROCESSING",
            "Email change altered the other channel or left its own claim")
    profile = write("WHATSAPP", None)
    require(contact("WHATSAPP") == {"channel": "WHATSAPP", "present": False, "verified": False}
            and checks.job_state(jobs["WHATSAPP"])["claim_id"] is None, "WhatsApp removal retained verification or claim")
    profile = write("EMAIL", values["EMAIL"])
    command = checks.command(uid, resource)
    families = [family(f.observer, f.org, uid, method) for method in ("PASSWORD", "PASSWORD_TOTP")]
    request = str(uuid4())
    delete = {"request_id": request, "user_id": uid, "expected_updated_at": profile["updated_at"], "expected_active": True}
    with audit_failure(f.observer, "admin_user_soft_delete"):
        f.call("users/delete", 503, **delete)
    require(f.call("users/get", user_id=uid) == profile and state_is(f.observer, f.org, families, False)
            and checks.command_status(command) == "PENDING"
            and checks.row("SELECT face_data_id FROM faceaccess.face_data WHERE organization_id=%s AND face_data_id=%s", f.org, face)
            and not checks.row("SELECT audit_log_id FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s", f.org, request),
            "Mandatory audit failure left a partial deletion or receipt")
    suspended = f.call("users/suspend", request_id=str(uuid4()), user_id=uid, expected_updated_at=profile["updated_at"])
    require(not suspended["is_active"] and f.call("users/list", active=False)["users"] == [suspended]
            and state_is(f.observer, f.org, families, True), "HTTPS suspension failed or left active descendants")
    profile = f.call("users/reactivate", request_id=str(uuid4()), user_id=uid, expected_updated_at=suspended["updated_at"])
    resumed = dict(delete, expected_updated_at=profile["updated_at"])
    require(f.call("users/delete", **resumed)["deleted"], "Authorized deletion retry failed")
    f.call("users/delete", 403, **resumed)
    f.call("users/get", 403, user_id=uid)
    receipts = f.observer.execute("SELECT outcome,actor_user_id,target_id,metadata FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s ORDER BY audit_log_id",
                                  (f.org, request)).fetchall()
    require(len(receipts) == 2 and receipts[0]["outcome"] == "SUCCESS" and receipts[0]["actor_user_id"] == f.subject.user_id
            and receipts[0]["target_id"] == uid and receipts[0]["metadata"]["counts"]["templates"] == 1
            and receipts[1]["target_id"] is None and receipts[1]["metadata"] == {"reason": "not_authorized"},
            "Protected deletion receipts failed integrity or duplication checks")
    require(checks.row("SELECT user_id FROM faceaccess.access_log WHERE organization_id=%s AND access_log_id=%s", f.org, log_id)["user_id"] == uid,
            "Soft deletion discarded historical access")
    print("47.2 passed: both contact channels, channel-scoped cancellation, terminal lifecycle, audit rollback and one successful receipt", flush=True)
    return (*values.values(), *(value.hex() for value in encrypted.values()))


def outages(f, port, admin, pg_bin, checks):
    profile = f.call("users/create", 201, request_id=str(uuid4()), role_id=f.roles["Visitor"], first_name="Synthetic",
                     last_name="Fault", username="fault-fixture")
    uid = profile["user_id"]
    canary = "Fault" + uuid4().hex + "@example.invalid"
    initial = {"request_id": str(uuid4()), "user_id": uid, "expected_updated_at": profile["updated_at"],
               "channel": "EMAIL", "value": canary}
    profile = f.call("users/contact/write", **initial)
    successor = dict(initial, request_id=str(uuid4()), expected_updated_at=profile["updated_at"], value=None)
    change_db(port, admin, pg_bin, f.directory, lambda: f.call("users/contact/write", 503, **successor))
    checks.observer = f.stack.enter_context(connect(port, admin, "accept472_reconnect", autocommit=True))
    require(f.call("users/get", user_id=uid) == profile and
            not checks.row("SELECT audit_log_id FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s", f.org, successor["request_id"]),
            "Database outage left a mutation or success receipt")
    f.key_process.terminate()
    f.key_process.join(5)
    require(not f.key_process.is_alive(), "Key service did not stop")
    f.call("users/contact/read", 503, request_id=str(uuid4()), user_id=uid, channel="EMAIL")
    f.call("users/contact/write", 503, **dict(successor, value=canary))
    require(f.call("users/get", user_id=uid) == profile, "Key failure altered the contact")
    require(not f.call("users/contact/write", **successor)["email_present"], "Key outage prevented explicit contact removal")
    f.worker.close()
    f.call("users/get", 503, user_id=uid)
    f.call("probe", 204)
    f.request("logout", {"organization": f.org}, cookie=f.refresh, status=204)
    f.call("probe", 403)
    print("47.2 passed: actual database stop/restart, key outage, closed worker channel and independent session continuity", flush=True)
    return canary


def run(port, admin, pg_bin):
    with api_fixture(port, admin) as f:
        profile = roster(f, port)
        profile = authorization_and_race(f, port, profile)
        claims = jwt.decode(f.token, options={"verify_signature": False})
        checks = UserChecks(port, f.observer, (f.org, int(claims["sid"]), f.subject.user_id, claims["exp"]))
        contact_canaries = contacts_and_rollback(f, profile, checks)
        failure_canary = outages(f, port, admin, pg_bin, checks)
        audit = checks.observer.execute("SELECT row_to_json(a)::text AS receipt FROM faceaccess.audit_log a").fetchall()
        absent((*contact_canaries, failure_canary, f.phc, f.phrase, f.token, f.refresh.split("=", 1)[1]),
               json.dumps(audit) + (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
        print("47.2 passed: database log and audit redaction, Step 43 activation, Step 44 sessions, Step 45 role and Step 46 lifecycle compatibility", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"47.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"47.2 database SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"47.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
