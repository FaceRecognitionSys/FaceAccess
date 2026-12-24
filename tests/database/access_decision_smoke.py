"""Focused Step 54.1 checks on disposable PostgreSQL and real mutual TLS."""

import json
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from types import SimpleNamespace
from urllib.error import URLError
from uuid import uuid4

import jwt
import psycopg

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from administrator_login_acceptance import Fixture, audit_failure
from administrator_login_smoke import start_worker
from backend.activation_crypto import new_token
from backend.activation_runtime import PrivateClient
from biometric_management_smoke import change, rows
from permission_management_api_smoke import _UNBOUNDED
from role_administration_smoke import permission_denied
from subscription_management_api_acceptance import wait_for_clock
from terminal_password_smoke import counts, enroll_terminal, post, start_subjects, start_terminal
from user_management_api_smoke import api_fixture

_PATH = "/device/access/authorize"


def enrollment(f, port):
    user = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                  last_name="Entry", username="access-visitor")
    identity_password, password = ("Synthetic fixture " + new_token() for _ in range(2))
    control, subject_http, _, _ = start_subjects(f, port, {"visitor": (user, identity_password)})
    subject = control.call("authenticate", account="visitor", password=identity_password)["token"]
    intent = dict(token=subject, action="enroll")
    challenge = control.call("view", **intent)["challenge"]
    evidence = control.call("confirm", **intent, challenge=challenge, confirmed=True)["evidence_id"]
    subject_http("/subjects/terminal-password/enroll",
                 dict(request_id=str(uuid4()), evidence_id=evidence, password=password), 204, token=subject)
    return user, password, (subject, identity_password, password)


def assert_decision(f, response, proof, uid, did, point, expected, *, zone="America/New_York", reason=None):
    require(response["result"] == expected and set(response) == {"result", "decision_id"},
            "Terminal received the wrong result or private metadata")
    decision_id = response["decision_id"]
    require(decision_id not in (proof["request_id"], proof["attempt_id"]), "A client UUID became a decision ID")
    reason = reason or ("EFFECTIVE_PERMISSION" if expected == "GRANTED" else "NO_EFFECTIVE_PERMISSION")
    decision = rows(f, """SELECT user_id,device_id,access_point_id,result,location_time_zone,
        authentication_method,liveness_result,reason_code FROM faceaccess.access_log
        WHERE organization_id=%s AND request_id=%s""", f.org, decision_id)
    expected_rows = [] if zone is None else [dict(
        user_id=uid, device_id=did, access_point_id=point, result=expected, location_time_zone=zone,
        authentication_method="PASSWORD", liveness_result="NOT_APPLICABLE", reason_code=reason)]
    require(decision == expected_rows, "Stored access decision lost verified provenance")
    receipt = rows(f, """SELECT outcome,metadata FROM faceaccess.audit_log WHERE organization_id=%s
        AND action='step54_access_decision' AND request_id=%s""", f.org, decision_id)
    require(receipt == [dict(outcome="SUCCESS" if expected == "GRANTED" else "DENIED",
                            metadata=dict(reason=reason, terminal_id=did, proof_attempt=proof["attempt_id"]))],
            "Protected decision audit differed")
    require(len(rows(f, """SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s
        AND action='term53_consumed' AND request_id=%s""", f.org, proof["attempt_id"])) == 1,
        "Decision did not consume exactly its original proof")


def run(port, admin, *, acceptance=None):
    for role in ("terminal_setup", "terminal_evidence", "terminal_verify", "terminal_proof", "access_decision"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    with api_fixture(port, admin, facilities=True, devices=True, subscriptions=True, permissions=True,
                     biometrics=acceptance is not None) as f:
        user, password, canaries = enrollment(f, port)
        uid = user["user_id"]
        channel, _ = start_worker(f.stack, port, "access_decision", f.limiter)
        certs, origin, private_consumer, _, _ = start_terminal(f, port, access_decision=PrivateClient(channel))
        site = change(f, "facilities/locations/create", 201, name="Entry fixture", address="Synthetic", time_zone="America/New_York")
        zid = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Zone", description=None)["zone_id"]
        point = change(f, "facilities/access-points/create", 201, zone_id=zid, name="Point", type="GATE")["access_point_id"]
        terminal = enroll_terminal(f, certs, origin, point)
        context, did = terminal.context, terminal.id
        baseline = counts(f)

        def proof():
            request_id = str(uuid4())
            verified = post(f, origin, context, "/device/password/verify",
                            dict(request_id=request_id, username="access-visitor", password=password), 200)
            return dict(attempt_id=verified["attempt_id"], request_id=request_id)

        def authorize(value, status=200):
            return post(f, origin, context, _PATH, value, status)

        def decide(expected):
            value = proof()
            response = authorize(value)
            assert_decision(f, response, value, uid, did, point, expected)
            return value

        for role, statement in (
            ("access_decision", "SELECT secret_hash FROM faceaccess.user_credential"),
            ("access_decision", "SELECT * FROM faceaccess.access_log"),
            ("access_decision", "INSERT INTO faceaccess.gate_command DEFAULT VALUES"),
            ("access_decision", "SELECT faceaccess_auth_internal.claim_terminal_password(1,1,NULL,now(),NULL,1,NULL)"),
            ("terminal_proof", "SELECT faceaccess_api.authorize_terminal_access(1,1,NULL,now(),NULL,NULL)"),
        ):
            permission_denied(port, role, statement)

        denied = proof()
        try:
            post(f, origin, certs.context(), _PATH, denied, 403)
        except (URLError, OSError):
            pass
        else:
            raise AssertionError("Access decision endpoint accepted a connection without a client certificate")
        authorize({**denied, "access_point_id": point}, 422)
        authorize({**denied, "request_id": str(uuid4())}, 403)
        assert_decision(f, authorize(denied), denied, uid, did, point, "DENIED")
        authorize(denied, 403)

        direct = change(f, "access-permissions/create", 201, zone_id=zid, user_id=uid, **_UNBOUNDED)
        decide("GRANTED")
        plan_id = change(f, "access-plans/create", 201, name="Entry plan", description=None,
                         duration_days=None, price=None, currency_code=None)["plan_id"]
        plan_grant = change(f, "access-permissions/create", 201, zone_id=zid, plan_id=plan_id, **_UNBOUNDED)
        change(f, "subscriptions/create", 201, plan_id=plan_id, user_id=uid)
        change(f, "access-permissions/revoke", permission_id=direct["permission_id"], expected_updated_at=direct["updated_at"])
        decide("GRANTED")

        late = proof()
        claims = jwt.decode(f.token, options={"verify_signature": False})
        args = (f.org, int(claims["sid"]), f.subject.user_id, claims["exp"], "revoke", uuid4(),
                plan_grant["permission_id"], datetime.fromisoformat(plan_grant["updated_at"]),
                None, None, None, None, None, None, None)
        with connect(port, SERVICE_LOGINS["permission_admin"], "access541_revoke_leader") as leader, ThreadPoolExecutor() as pool:
            revoked = api(leader, "admin_permission_change", args)["admin_permission_change"]
            require(revoked is not None and revoked["status"] == "REVOKED", "Permission revocation did not stage")
            follower = pool.submit(authorize, late)
            try:
                deadline = time.monotonic()+3
                while not rows(f, """SELECT EXISTS (SELECT FROM pg_stat_activity
                    WHERE application_name='runtime_access_decision_441' AND wait_event='advisory'
                    AND %s=ANY(pg_blocking_pids(pid))) AS waiting""", leader.info.backend_pid)[0]["waiting"]:
                    require(time.monotonic()<deadline, "Decision did not wait for concurrent permission revocation")
                    time.sleep(.02)
                leader.commit()
            finally:
                leader.rollback()
            assert_decision(f, follower.result(timeout=8), late, uid, did, point, "DENIED")

        at_boundary = proof()
        end = rows(f, "SELECT clock_timestamp()+interval '3 seconds' AS end_at")[0]["end_at"]
        expired_grant = change(f, "access-permissions/create", 201, zone_id=zid, user_id=uid,
                               **dict(_UNBOUNDED, end_at=end.isoformat()))
        def cross_expiry():
            require(rows(f, "SELECT clock_timestamp()<%s AS active", end)[0]["active"], "Grant expired before the observed wait")
            wait_for_clock(f.observer, end)
        result = Fixture(port, f.observer, None).race(f.org, lambda: authorize(at_boundary),
            before_release=cross_expiry, application_pattern="runtime_access_decision_%")[0]
        assert_decision(f, result, at_boundary, uid, did, point, "DENIED")
        change(f, "access-permissions/revoke", permission_id=expired_grant["permission_id"],
               expected_updated_at=expired_grant["updated_at"])

        schedule = rows(f, """SELECT timezone('America/New_York',clock_timestamp()-interval '1 hour')::time AS begins,
            timezone('America/New_York',clock_timestamp()+interval '1 hour')::time AS ends""")[0]
        local_grant = change(f, "access-permissions/create", 201, zone_id=zid, user_id=uid,
            **dict(_UNBOUNDED, start_time=schedule["begins"].isoformat(), end_time=schedule["ends"].isoformat()))
        decide("GRANTED")

        retry = proof()
        access_count = counts(f)["access_decisions"]
        with audit_failure(f.observer, "step54_access_decision"):
            authorize(retry, 503)
        require(counts(f)["access_decisions"] == access_count and not rows(f, """SELECT 1 FROM faceaccess.audit_log
            WHERE organization_id=%s AND action='term53_consumed' AND request_id=%s""", f.org, retry["attempt_id"]),
            "Audit rollback left a grant or spent the proof")
        assert_decision(f, authorize(retry), retry, uid, did, point, "GRANTED")
        change(f, "access-permissions/revoke", permission_id=local_grant["permission_id"],
               expected_updated_at=local_grant["updated_at"])

        f.observer.execute("UPDATE faceaccess.location SET time_zone='EST' WHERE organization_id=%s AND location_id=%s",
                           (f.org, site["location_id"]))
        invalid_zone = proof()
        assert_decision(f, authorize(invalid_zone), invalid_zone, uid, did, point, "DENIED", zone=None,
                        reason="INVALID_LOCATION_TIME_ZONE")
        replay = proof()
        binding = dict(org=f.org, device=did, fingerprint=terminal.fingerprint,
                       certificate_expiry=terminal.until, attempt_id=replay["attempt_id"], request_id=replay["request_id"], point=point)
        legacy = private_consumer.call("consume", **binding)
        require(legacy is not None and set(legacy) == {"organization_id","user_id","credential_id","device_id","access_point_id","attempt_id"},
                "Step 53 proof-only result changed")
        authorize(replay, 403)

        if acceptance is not None:
            f.observer.execute("UPDATE faceaccess.location SET time_zone='America/New_York' WHERE organization_id=%s AND location_id=%s",
                               (f.org, site["location_id"]))
            acceptance(f, SimpleNamespace(user=user, password=password, canaries=canaries, certs=certs,
                       origin=origin, point=point, zone=zid, channel=channel))
        else:
            stale = proof()
            change(f, "users/suspend", user_id=uid, expected_updated_at=user["updated_at"])
            authorize(stale, 403)
            channel.close()
            authorize(stale, 503)
        current = counts(f)
        require(current["sessions"] == baseline["sessions"] and current["commands"] == baseline["commands"],
                "Decision path created a session or gate command")
        require(rows(f, """SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS rls
            FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' AND relname<>'schema_migrations'""")
            == [{"n": 23, "rls": True}], "Application table or forced RLS baseline changed")
        absent((*canaries, terminal.enrollment_secret),
               json.dumps(rows(f, "SELECT action,metadata FROM faceaccess.audit_log WHERE organization_id=%s", f.org))+
               (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
        print("54.1 passed: mutual TLS, atomic proof and decisions, direct and plan grants, post-lock revocation and expiry, "
              "audit rollback, restricted roles, Step 53 compatibility and fail-closed worker loss", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"54.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"54.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"54.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
