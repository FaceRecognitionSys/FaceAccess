"""Real-browser acceptance with independently authenticated disposable workers."""

import base64
import json
import multiprocessing as mp
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from hashlib import sha256
from http.client import HTTPSConnection
from threading import Event
from urllib.parse import urlsplit
from functools import partial
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import SERVICE_LOGINS, connect, require
from administrator_login_acceptance import audit_failure
from biometric_management_smoke import queue, rows, subject_provider
from device_management_smoke import device_call, queue_fixture
from gate_outcome_acceptance import harness_simulation
from manual_gate_acceptance import ManualFixture
from role_administration_acceptance import family, state_is
from user_management_api_smoke import api_fixture, tls_server
from user_management_smoke import UserChecks
from backend.activation_crypto import VerificationUnavailable, create_password_hash, new_token
from backend.administrator_web import create_administrator_web
from backend.subject_web import create_subject_web


FRONTEND = Path(__file__).resolve().parents[2] / "frontend"


def certificate_pin(certificate):
    key = x509.load_pem_x509_certificate(certificate.encode("ascii")).public_key()
    return base64.b64encode(sha256(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode("ascii")


def browser(f, step, *, clients=None, scenario=None, enable_console=False):
    services = f.clients if clients is None else clients

    def app(origin):
        return create_administrator_web(origin,FRONTEND / "dist",enable_gate_console=enable_console,**services)

    with tls_server(app,f.root,export_cert=True) as (origin,certificate):
        pin = certificate_pin(certificate)
        remaining = 30 - time.time() % 30
        if remaining < 8:
            time.sleep(remaining+.1)
        counter = int(time.time())//30
        codes = {f.otp.generate_otp(counter+offset) for offset in range(-1,3)}
        invalid_code = next(f"{value:06d}" for value in range(10) if f"{value:06d}" not in codes)
        data = dict(origin=origin, organization=f.org, foreign=f.foreign.organization_id, password=f.phrase,
                    code=f.otp.generate_otp(counter), invalid_code=invalid_code, step=step, scenario=scenario or {}, certificate_pin=pin)
        if step in (121, 149):
            data.update(second_code=f.second_otp.generate_otp(counter))
        if step == 120 and scenario:
            op = f.operators[7 if scenario.get('expiry') else 0]
            data.update(username=op.username, password=op.password, code=op.otp.generate_otp(counter))
        env = {key:value for key,value in os.environ.items() if key not in {"PGPASSFILE","PGPASSWORD"}}
        result = subprocess.run(["node","tests/browser.mjs"],input=json.dumps(data),text=True,env=env,
                                cwd=FRONTEND,timeout=125 if step in (74,77,123) else 90)
        require(result.returncode == 0,f"Browser acceptance failed at Step {step}")


def receptionist_boundary(port, admin):
    with api_fixture(port, admin, history=True, statistics=True, gate_history=True,
                     facilities=True, devices=True, manual_gate=True, operator=True) as f:
        role = f.roles["Receptionist/Operator"]
        require(rows(f, """SELECT capability_code FROM faceaccess.role_capability
            WHERE organization_id=%s AND role_id=%s""", f.org, role) == [{"capability_code":"view_access_logs"}],
            "Unexpected receptionist authority")
        fixture = ManualFixture(f, port, admin)
        now = datetime.now(timezone.utc)
        window = dict(from_at=(now-timedelta(hours=1)).isoformat(), to_at=now.isoformat())
        reports = ("access-history/list", "gate-history/commands/list", "gate-history/events/list")
        for path in reports:
            f.call(path, **window)
        from operator_acceptance import verify_operator
        verify_operator(f, fixture, port, admin, browser)
        before = rows(f, "SELECT count(*) AS n FROM faceaccess.auth_session WHERE organization_id=%s", f.org)
        # Simulate losing the admin role on a disposable identity with valid factors and an existing JWT.
        changed = rows(f, """UPDATE faceaccess.app_user SET role_id=%s
            WHERE organization_id=%s AND user_id=%s RETURNING role_id""", role, f.org, f.subject.user_id)
        require(changed == [{"role_id":role}], "Synthetic role change failed")
        for path in (*reports, "audit-history/list"):
            f.call(path, 403, **window)
            f.call(path, 403, organization=f.foreign.organization_id, **window)
        f.call("access-statistics/summary", 403, from_date="2026-01-01", to_date="2026-01-02")
        f.call("users/list", 403)
        f.call("roles/list", 403, after=0)
        f.call("facilities/locations/list", 403)
        f.call("devices/list", 403)
        f.call("gate-commands/manual", 403, **fixture.request())
        f.now[0] += 300
        browser(f, 120)
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.auth_session WHERE organization_id=%s", f.org)
                == before, "Unexpected session issuance")
        require(not rows(f, "SELECT 1 FROM faceaccess.gate_command WHERE organization_id=%s", f.org),
                "Unexpected command")
        print("120 passed: seeded role, stale admin token, local and foreign denials, no new session or command", flush=True)


def organization_context(port, admin):
    with api_fixture(port,admin,facilities=True,login=False,second_login=True) as f:
        sites = rows(f,"""INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
            VALUES (%s,'Shared site','First street','UTC',now()),(%s,'Shared site','Second street','Asia/Beirut',now())
            RETURNING organization_id,location_id""",f.org,f.foreign.organization_id)
        class Locations:
            def call(self, operation, **fields):
                f.now[0] += 30
                if operation=="organization:update" and fields.get("name")=="Rollback test":
                    with audit_failure(f.observer,"profile121_update"):
                        return f.clients["facility_management"].call(operation,**fields)
                if fields.get("prefix")=="disable-test":
                    f.observer.execute("UPDATE faceaccess.organization SET is_active=false WHERE organization_id=%s",
                                       (f.foreign.organization_id,))
                return f.clients["facility_management"].call(operation,**fields)
        browser(f,121,clients=f.clients | {"facility_management":Locations()},scenario={"sites":sites})
        require(rows(f,"""SELECT action FROM faceaccess.audit_log WHERE organization_id=%s
            AND starts_with(action,'admin_facility_') AND outcome='SUCCESS' ORDER BY audit_log_id""",f.org)
            ==[{"action":"admin_facility_"+op} for op in ("create","update","deactivate")],"Location receipts")
        require(rows(f,"SELECT name,address FROM faceaccess.location WHERE organization_id=%s",f.foreign.organization_id)
                ==[{"name":"Shared site","address":"Second street"}],"Foreign location changed")
        require(rows(f,"SELECT name FROM faceaccess.organization WHERE organization_id=%s",f.org)
                ==[{"name":"Updated synthetic organization"}],"Profile mismatch")
        require(len(rows(f,"SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s AND action='profile121_update'",f.org))==1,
                "Profile receipt mismatch")
        print("121 passed: tenant switch, late result, receipts, inactive tenant and protected locations",flush=True)


def run(port, admin, step):
    if step == 121:
        from lifecycle_acceptance import verify_barrier
        SERVICE_LOGINS["manual_gate_simulator"] = "fa_step43_manual_gate_simulator"
        verify_barrier(port, admin)
        organization_context(port,admin)
        return
    if step == 120:
        receptionist_boundary(port, admin)
        return
    if step == 132:
        from frontend_design_checkpoint import verify_layout
        verify_layout(port,admin)
        return
    if step == 115:
        from local_demo import application
        from local_demo_acceptance import verify_frontend_foundation

        with application(port,admin) as (f,listeners,state):
            verify_frontend_foundation(f,listeners,state)
        return
    if step in (66,133):
        with api_fixture(port,admin,login=False) as f:
            browser(f,66)
        return
    if step in (69,122):
        people(port,admin,step)
        if step==122:
            with api_fixture(port,admin,omit_capability="manage_roles",login=False) as f:
                user=rows(f,"""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
                    VALUES(%s,%s,'Synthetic','Restricted','restricted',now()) RETURNING user_id""",f.org,f.roles["Visitor"])[0]
                browser(f,122,scenario={"restricted":True,"roles":f.roles,**user})
                require(not rows(f,"SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s AND outcome='SUCCESS' AND action IN ('admin_role_assigned','admin_user_create')",f.org),"Unprivileged write")
        return
    if step in (70,124):
        facilities(port,admin,step)
        return
    if step in (71,125,126):
        entitlements(port,admin,step)
        return
    if step == 72:
        roles(port,admin)
        return
    if step == 73:
        devices(port,admin)
        return
    if step in (74,123):
        biometrics(port,admin,step)
        return
    if step in (75,129):
        from notification_preferences_acceptance import run as notifications
        notifications(port,admin,checkpoint=step,browser=browser,provide_operator=provide_test_operator,build=FRONTEND/"dist",
                      certificate_pin=certificate_pin)
        return
    if step == 76:
        from notification_delivery_acceptance import run as delivery
        delivery(port,admin,provide_test_operator)
        return
    if step == 77:
        from terminal_web_acceptance import run as terminal
        terminal(port,admin,browser=browser,provide_operator=provide_test_operator,build=FRONTEND/"dist",
                 certificate_pin=certificate_pin)
        return
    if step in (78,130):
        from facial_terminal_acceptance import run as facial_terminal
        facial_terminal(port,admin,checkpoint=step,browser=browser,build=FRONTEND/"dist",certificate_pin=certificate_pin)
        return
    for role in ("manual_gate_simulator","gate_outcome"):
        SERVICE_LOGINS[role] = "fa_step43_"+role
    if step in (68,131):
        if step == 131:
            with api_fixture(port,admin,facilities=True,devices=True,manual_gate=True,gate_history=True,
                             login=False,omit_capability="manual_gate_control") as f:
                fixture = provision_reports(f,port,admin)
                browser(f,68,enable_console=True,scenario={"no_control":True,"point":fixture.point})
                require(not rows(f,"SELECT 1 FROM faceaccess.gate_command WHERE organization_id=%s",f.org),
                        "Missing manual capability created a command")
        gate_console(port,admin)
        return
    if step == 127:
        with api_fixture(port,admin,facilities=True,devices=True,manual_gate=True,gate_history=True,
                         history=True,statistics=True,login=False) as f:
            fixture = provision_reports(f,port,admin)
            ids = rows(f,"""INSERT INTO faceaccess.access_log(organization_id,user_id,user_anonymized_at,
                access_point_id,request_id,occurred_at,location_time_zone,result,authentication_method,liveness_result,reason_code)
                SELECT %s,CASE WHEN n<>51 THEN %s::bigint END,CASE WHEN n=51 THEN now() END,%s,gen_random_uuid(),
                '2026-03-01 10:00Z'::timestamptz + CASE WHEN n=52 THEN interval '1 hour' ELSE interval '0' END,
                'UTC','DENIED','PASSWORD','NOT_APPLICABLE','NO_EFFECTIVE_PERMISSION' FROM generate_series(1,52) n RETURNING access_log_id""",
                f.org,f.subject.user_id,fixture.point)
            browser(f,step,scenario={"ids":sorted((x["access_log_id"] for x in ids),reverse=True)[1:],
                                     "point":fixture.point,"user":f.subject.user_id})
            require(len(rows(f,"SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s AND action='admin_access_history_read' AND outcome='SUCCESS'",f.org))==4,"Read receipts")
            print("127 passed: 51 tied decisions, anonymization, cursor binding, filters and four receipts")
        return
    require(step in (67,128),"Browser checkpoint is unavailable")
    with api_fixture(port,admin,facilities=True,devices=True,manual_gate=True,gate_history=True,
                     history=True,statistics=True,login=False) as f:
        fixture = provision_reports(f,port,admin)
        now = datetime.now(timezone.utc)
        instant = now.replace(hour=13,minute=0,second=0,microsecond=0)
        rows(f,"""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
            location_time_zone,result,reason_code,authentication_method,liveness_result)
            SELECT %s,%s,%s,gen_random_uuid(),%s,'America/New_York',CASE WHEN n=52 THEN 'DENIED' ELSE 'GRANTED' END,
                CASE WHEN n=52 THEN 'NO_EFFECTIVE_PERMISSION' ELSE 'EFFECTIVE_PERMISSION' END,'PASSWORD','NOT_APPLICABLE'
            FROM generate_series(1,52) n RETURNING access_log_id""",f.org,f.subject.user_id,fixture.point,instant)
        if step==128:
            f.observer.execute("""UPDATE faceaccess.access_log SET occurred_at='2026-03-08 04:30Z'
                WHERE organization_id=%s""",(f.org,))
            browser(f,128,scenario={"point":fixture.point})
        if step == 67:
            verify_reports(f,port,fixture,instant,step)
    with api_fixture(port,admin,history=True,statistics=True,gate_history=True,omit_capability="view_access_logs",login=False) as f:
        browser(f,step,scenario={"without_capability":True})
    if step==128:
        return
    with api_fixture(port,admin,history=True,statistics=True,omit_capability="view_audit_logs",login=False) as f:
        browser(f,step,scenario={"no_audit":True})
    print("119 passed: independent audit and access navigation, direct denials and stale MFA", flush=True)


def verify_reports(f,port,fixture,instant,step):
    rows(f,"""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,event_id,event_type,severity,occurred_at)
        SELECT %s,%s,gen_random_uuid(),'GATE_FAULT','WARNING',%s FROM generate_series(1,51) RETURNING gate_event_id""",
        f.org,fixture.point,instant)
    command = fixture.http(fixture.request())
    require(fixture.invoke(fixture.ack_call(command)) == "ACKNOWLEDGED","Browser dashboard fixture failed to acknowledge")
    advance, model = harness_simulation(port,fixture.controller)
    require(model.begin(UUID(command["command_id"]))[0] and model.record(advance()) == "COMPLETED",
            "Browser dashboard fixture could not record a simulated outcome")
    service = f.clients["gate_history"]

    class ExpiryScenario:
        def call(self, operation, **fields):
            # This otherwise empty fixture filter schedules a server-side MFA expiry for the browser session.
            if fields.get("device_id") == 999999:
                f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '10 minutes',
                    mfa_verified_at=clock_timestamp()-interval '5 minutes' WHERE organization_id=%s AND session_id=%s""",
                    (f.org,fields["sid"]))
            return service.call(operation,**fields)

    counts = """SELECT (SELECT count(*) FROM faceaccess.gate_command) AS commands,
        (SELECT count(*) FROM faceaccess.gate_event) AS events,(SELECT count(*) FROM faceaccess.auth_session) AS sessions"""
    before = rows(f,counts)[0]
    browser(f,step,clients=f.clients|{"gate_history":ExpiryScenario()},scenario={"point":fixture.point,
        "day":instant.date().isoformat(),"next_day":(instant.date()+timedelta(days=1)).isoformat(),"command":command["command_id"]})
    require(rows(f,counts) == [before|{"sessions":before["sessions"]+1}],"Dashboard reads created commands, events or sessions")


def provide_test_operator(f):
    # Use a separate privileged test session for seeding. The browser signs in with the existing TOTP flow.
    from backend.administrator_auth import AdminTokens

    helper = ManualFixture.__new__(ManualFixture)
    helper.f,helper.actor,helper.issuer = f,f.subject.user_id,AdminTokens(f.clients["signing_key"])
    _,token = helper.session()
    initial_call = f.call
    def call(path, status=200, *, bearer=token, **fields):
        return initial_call(path,status,bearer=bearer,**fields)
    f.call = call


def provision_reports(f, port, admin):
    provide_test_operator(f)
    return ManualFixture(f,port,admin)


def people(port, admin, step=69):
    with api_fixture(port,admin,facilities=True,devices=True,login=False) as f:
        fixture = provision_reports(f,port,admin)
        rows(f,"""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
            SELECT %s,%s,'Synthetic','Roster','browser-list-'||n,clock_timestamp() FROM generate_series(1,51) n
            RETURNING user_id""",f.org,f.roles["Visitor"])
        service = f.clients["user_management"]
        exercised = []

        class PeopleFailures:
            def call(self, operation, **fields):
                # Pace the synthetic operator across the existing admission window.
                f.now[0] += 15
                if operation == "list" and fields.get("prefix") == "offline-browser":
                    raise VerificationUnavailable("Synthetic unavailable read")
                if operation == "create" and fields.get("username") == "expired-browser":
                    f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '10 minutes',
                        mfa_verified_at=clock_timestamp()-interval '5 minutes' WHERE organization_id=%s AND session_id=%s""",
                        (f.org,fields["sid"]))
                if operation == "delete":
                    before = rows(f,"""SELECT email_encrypted,phone_encrypted,email_verified_at,phone_verified_at
                        FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s""",f.org,fields["user_id"])[0]
                    require(before["email_encrypted"] is None and before["phone_encrypted"] is not None
                            and b"+15550102030" not in bytes(before["phone_encrypted"])
                            and before["email_verified_at"] is None and before["phone_verified_at"] is None,
                            "Contact removal, encryption, or unverified channel isolation failed")
                result = service.call(operation,**fields)
                if operation == "create" and result is not None:
                    rows(f,"""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
                        location_time_zone,result,reason_code,authentication_method,liveness_result)
                        VALUES (%s,%s,%s,gen_random_uuid(),clock_timestamp(),'UTC','DENIED','NO_EFFECTIVE_PERMISSION',
                            'PASSWORD','NOT_APPLICABLE') RETURNING access_log_id""",f.org,result["user_id"],fixture.point)
                if operation == "profile" and fields.get("last_name") == "Reply Lost" and result is not None:
                    exercised.append("lost")
                    raise VerificationUnavailable("Synthetic response loss after commit")
                return result

        operator = rows(f,"SELECT user_id,updated_at FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s",
                        f.org,f.subject.user_id)[0]
        browser(f,step,clients=f.clients|{"user_management":PeopleFailures()},scenario={"roles":f.roles,
                "foreign_user":f.foreign.user_id,"operator":operator["user_id"],"operator_revision":operator["updated_at"].isoformat()})
        require(exercised == ["lost"],"An uncertain profile update was retried")
        audits = rows(f,"""SELECT action,metadata::text AS detail FROM faceaccess.audit_log WHERE organization_id=%s
            AND outcome='SUCCESS' AND action IN ('admin_user_create','admin_user_profile','admin_user_suspend','admin_user_reactivate',
                'admin_user_soft_delete','admin_user_contact_read','admin_user_contact_write','admin_role_assigned')""",f.org)
        expected = {"admin_user_create":1,"admin_user_profile":2,"admin_role_assigned":1,"admin_user_contact_read":3,
                    "admin_user_contact_write":3,"admin_user_suspend":1,"admin_user_reactivate":1,"admin_user_soft_delete":1}
        require(all(sum(record["action"]==action for record in audits)==count for action,count in expected.items()),
                "Protected People receipt counts differed")
        require(all("browser@example.test" not in record["detail"] and "+15550102030" not in record["detail"]
                    for record in audits),"People audit leaked a contact destination")
        require(rows(f,"SELECT count(*) AS n FROM faceaccess.access_log WHERE organization_id=%s",f.org)==[{"n":1}],
                "Soft deletion lost permitted access history")
        print("69 passed: protected People mutations, uncertain commit, contact encryption and history preservation",flush=True)


def facilities(port, admin, step=70):
    with api_fixture(port,admin,facilities=True,login=False) as f:
        f.observer.execute("""INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
            SELECT %s,'Browser page '||n,'Synthetic','UTC',clock_timestamp() FROM generate_series(1,51) n""",(f.org,))
        foreign = rows(f,"""INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
            VALUES (%s,'Foreign browser site','Synthetic','UTC',clock_timestamp()) RETURNING location_id""",f.foreign.organization_id)[0]["location_id"]
        checks = UserChecks(port,f.observer,(f.org,))
        service = f.clients["facility_management"]
        evidence = {}

        other = {}
        def seed_policy(point):
            if point["name"]=="Browser gate B":
                other.update(evidence)
                evidence.clear()
            device = checks.row("""INSERT INTO faceaccess.device(organization_id,access_point_id,name,device_type)
                VALUES(%s,%s,'Synthetic controller','GATE_CONTROLLER') RETURNING device_id""",f.org,point["access_point_id"])["device_id"]
            access = checks.row("""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
                location_time_zone,result,reason_code,authentication_method,liveness_result)
                VALUES(%s,%s,%s,gen_random_uuid(),clock_timestamp(),'America/New_York','GRANTED','EFFECTIVE_PERMISSION',
                    'PASSWORD','NOT_APPLICABLE') RETURNING access_log_id""",f.org,f.subject.user_id,point["access_point_id"])["access_log_id"]
            resource = (point["access_point_id"],device,access,None,None,None)
            evidence.update(point=point["access_point_id"],opening=checks.command(f.subject.user_id,resource),
                close=checks.command(f.subject.user_id,resource,kind="CLOSE",source="MANUAL"),
                stop=checks.command(f.subject.user_id,resource,kind="STOP",source="MANUAL"),access=access)
            checks.row("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,device_id,event_id,event_type,severity,occurred_at)
                VALUES(%s,%s,%s,gen_random_uuid(),'EMERGENCY_EGRESS','INFO',clock_timestamp()) RETURNING gate_event_id""",
                f.org,point["access_point_id"],device)
            f.observer.execute("""INSERT INTO faceaccess.permission(organization_id,user_id,zone_id,start_time,end_time,status,updated_at)
                VALUES(%s,%s,%s,'22:00','06:00','SUSPENDED',clock_timestamp())""",(f.org,f.subject.user_id,point["zone_id"]))

        class FacilityScenarios:
            def call(self, operation, **fields):
                f.now[0] += 15
                if fields.get("prefix") == "offline-browser":
                    raise VerificationUnavailable("Synthetic facility read outage")
                if fields.get("name") == "Expired facility":
                    f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '10 minutes',
                        mfa_verified_at=clock_timestamp()-interval '5 minutes' WHERE organization_id=%s AND session_id=%s""",(f.org,fields["sid"]))
                result = service.call(operation,**fields)
                if operation == "access_point:create" and result is not None:
                    try:
                        seed_policy(result)
                    except Exception as error:
                        print(f"Step 70 command fixture rejected ({type(error).__name__})",flush=True)
                        raise
                return result

        browser(f,step,clients=f.clients|{"facility_management":FacilityScenarios()},scenario={"foreign_location":foreign})
        if step==124:
            require(checks.command_status(evidence["opening"])=="PENDING","Sibling OPEN affected")
            require(all(checks.command_status(evidence[key])=="PENDING" for key in ("close","stop")),"Sibling safety changed")
            evidence=other
            print("124 passed: separate branch retained pending OPEN and safety commands",flush=True)
        require(checks.command_status(evidence["opening"])=="CANCELLED"
                and all(checks.command_status(evidence[key])=="PENDING" for key in ("close","stop")),
                "Facility deactivation did not isolate the automatic OPEN from safety commands")
        require(rows(f,"SELECT result FROM faceaccess.access_log WHERE organization_id=%s AND access_log_id=%s",f.org,evidence["access"])==[{"result":"GRANTED"}]
                and rows(f,"SELECT event_type FROM faceaccess.gate_event WHERE organization_id=%s AND access_point_id=%s",f.org,evidence["point"])==
                [{"event_type":"EMERGENCY_EGRESS"}],"Facility history or independent egress record was lost")
        counts = rows(f,"""SELECT action,count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND outcome='SUCCESS'
            AND starts_with(action,'admin_facility_') GROUP BY action""",f.org)
        require({row["action"]:row["n"] for row in counts}=={"admin_facility_create":6 if step==124 else 3,"admin_facility_update":4,
                "admin_facility_deactivate":3},"Unexpected successful facility receipts")
        print("70 passed: exact facilities receipts, automatic OPEN cancellation, safety commands and history",flush=True)
    if step==124:
        return
    with api_fixture(port,admin,facilities=True,omit_capability="manage_locations",login=False) as f:
        browser(f,70,scenario={"without_capability":True})


def entitlements(port, admin, step=71):
    with api_fixture(port,admin,facilities=True,subscriptions=True,permissions=True,login=False) as f:
        checks=UserChecks(port,f.observer,(f.org,))
        f.observer.execute("""INSERT INTO faceaccess.access_plan(organization_id,name,updated_at)
            SELECT %s,'Entitlement page '||n,clock_timestamp() FROM generate_series(1,51) n""",(f.org,))
        users=rows(f,"""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
            SELECT %s,%s,'Synthetic','Entitlement',name,clock_timestamp() FROM unnest(ARRAY['entitlement-user','entitlement-other']) name
            RETURNING user_id,username""",f.org,f.roles["Visitor"])
        users={user["username"]:user["user_id"] for user in users}
        site=checks.row("""INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
            VALUES(%s,'Entitlement site','Synthetic','America/New_York',clock_timestamp()) RETURNING location_id""",f.org)["location_id"]
        zone=checks.row("""INSERT INTO faceaccess.zone(organization_id,location_id,name,updated_at)
            VALUES(%s,%s,'Entitlement zone',clock_timestamp()) RETURNING zone_id""",f.org,site)["zone_id"]
        point=checks.row("""INSERT INTO faceaccess.access_point(organization_id,zone_id,name,type,updated_at)
            VALUES(%s,%s,'Entitlement point','GATE',clock_timestamp()) RETURNING access_point_id""",f.org,zone)["access_point_id"]
        device=checks.row("""INSERT INTO faceaccess.device(organization_id,access_point_id,name,device_type)
            VALUES(%s,%s,'Entitlement controller','GATE_CONTROLLER') RETURNING device_id""",f.org,point)["device_id"]
        commands={}
        lost=[]

        def receipt(user):
            log=checks.row("""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
                location_time_zone,result,reason_code,authentication_method,liveness_result)
                VALUES(%s,%s,%s,gen_random_uuid(),clock_timestamp(),'America/New_York','GRANTED','EFFECTIVE_PERMISSION',
                    'PASSWORD','NOT_APPLICABLE') RETURNING access_log_id""",f.org,user,point)["access_log_id"]
            return (point,device,log,None,None,None)

        lost_renewals=[]
        class EntitlementScenarios:
            def __init__(self,service):
                self.service=service

            def call(self,operation,**fields):
                f.now[0]+=15
                if fields.get("prefix")=="offline-entitlements":
                    raise VerificationUnavailable("Synthetic entitlements read outage")
                if fields.get("name")=="Expired entitlements":
                    f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '10 minutes',
                        mfa_verified_at=clock_timestamp()-interval '5 minutes' WHERE organization_id=%s AND session_id=%s""",(f.org,fields["sid"]))
                result=self.service.call(operation,**fields)
                if step==125 and operation=="term:renew" and result and not fields.get("close_open_term"):
                    lost_renewals.append(result["user_access_plan_id"])
                    raise VerificationUnavailable("Synthetic lost renewal reply")
                if operation=="plan:update" and fields.get("name")=="Browser flexible reconciled" and result is not None:
                    lost.append(fields["request_id"])
                    raise VerificationUnavailable("Synthetic lost reply after commit")
                if operation=="create" and fields.get("zone_id")==zone and fields.get("user_id")==users["entitlement-user"] and result is not None:
                    subject=users["entitlement-user"]
                    source=receipt(subject)
                    other=users["entitlement-other"]
                    commands.update(automatic=checks.command(subject,source),manual=checks.command(subject,source,source="MANUAL"),
                        close=checks.command(subject,source,kind="CLOSE",source="MANUAL"),other=checks.command(other,receipt(other)))
                return result

        clients=f.clients|{name:EntitlementScenarios(f.clients[name]) for name in
                           ("subscription_management","permission_management","facility_management","user_management")}
        browser(f,step,clients=clients,scenario={"user":users["entitlement-user"],"zone":zone,"foreign_user":f.foreign.user_id})
        require(len(lost)==1,"Uncertain plan edit was repeated")
        if step==125:
            require(len(lost_renewals)==1,"Uncertain renewal repeated")
            terms=rows(f,"""SELECT * FROM faceaccess.user_access_plan WHERE organization_id=%s
                ORDER BY user_access_plan_id""",f.org)
            require(len(terms)==4 and terms[1]["user_access_plan_id"]==lost_renewals[0]
                    and terms[0]["end_at"]==terms[1]["start_at"] and terms[2]["end_at"]==terms[3]["start_at"]
                    and [t["status"] for t in terms]==["REVOKED","REVOKED","ACTIVE","ACTIVE"],"Term history mismatch")
            term=terms[2]
            for instant,state in ((term["start_at"]-timedelta(microseconds=1),"SCHEDULED"),(term["start_at"],"CURRENT"),
                                  (term["end_at"]-timedelta(microseconds=1),"CURRENT"),(term["end_at"],"EXPIRED")):
                result=rows(f,"""SELECT derived_state,payload FROM faceaccess_auth_internal.entitlement_rows(
                    %s,'user_access_plan',%s) WHERE id=%s""",f.org,instant,term["user_access_plan_id"])[0]
                require(result["derived_state"]==state and result["payload"]["status"]=="ACTIVE"
                        and datetime.fromisoformat(result["payload"]["updated_at"])==term["updated_at"],"Boundary mismatch")
            print("125 passed: four exact term boundaries, unchanged revision and one renewal after lost reply",flush=True)
        require(commands and checks.command_status(commands["automatic"])=="CANCELLED" and all(
            checks.command_status(commands[label])=="PENDING" for label in ("manual","close","other")),"Grant change cancelled the wrong commands")
        successful=rows(f,"""SELECT action,count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND outcome='SUCCESS'
            AND (starts_with(action,'admin_entitlement_') OR starts_with(action,'admin_permission_')) GROUP BY action""",f.org)
        receipts={row["action"]:row["n"] for row in successful}
        require(receipts=={"admin_entitlement_plan_create":2,"admin_entitlement_plan_update":2,"admin_entitlement_plan_retire":1,
            "admin_entitlement_term_create":2,"admin_entitlement_term_renew":2,"admin_entitlement_term_suspend":1,
            "admin_entitlement_term_revoke":2,"admin_permission_create":2,"admin_permission_update":1,
            "admin_permission_suspend":1,"admin_permission_revoke":2},"Unexpected protected entitlement receipt counts")
        print("71 passed: exact entitlement audit receipts, one reconciled write and scoped automatic OPEN cancellation",flush=True)
    if step==126:
        for capability in ("manage_users","manage_locations","manage_access_plans"):
            with api_fixture(port,admin,facilities=True,subscriptions=True,permissions=True,omit_capability=capability,login=False) as f:
                browser(f,126,scenario={"selector":capability})
    if step==125:
        for capability in ("manage_subscriptions","manage_access_plans"):
            with api_fixture(port,admin,subscriptions=True,omit_capability=capability,login=False) as f:
                browser(f,125,scenario={"missing":capability})
        return
    with api_fixture(port,admin,facilities=True,subscriptions=True,permissions=True,omit_capability="manage_access_permissions",login=False) as f:
        browser(f,71,scenario={"without_capability":True})


def roles(port, admin):
    with api_fixture(port,admin,login=False) as f:
        user = rows(f,"""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
            VALUES(%s,%s,'Synthetic','Role member','role-member',clock_timestamp()) RETURNING user_id""",
            f.org,f.roles["Visitor"])[0]["user_id"]
        foreign_role = rows(f,"SELECT role_id FROM faceaccess.role WHERE organization_id=%s ORDER BY role_id LIMIT 1",
                            f.foreign.organization_id)[0]["role_id"]
        service = f.clients["administration"]
        lost = []
        sessions = []

        class RoleScenarios:
            def call(self, operation, **fields):
                f.now[0] += 15
                proposed = fields.get("proposed")
                name = proposed.get("name") if isinstance(proposed,dict) else None
                if name == "Expired browser role":
                    f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '10 minutes',
                        mfa_verified_at=clock_timestamp()-interval '5 minutes' WHERE organization_id=%s AND session_id=%s""",
                        (f.org,fields["sid"]))
                if operation == "assign" and fields["target"] == user:
                    sessions.append(family(f.observer,f.org,user,"PASSWORD_TOTP"))
                result = service.call(operation,**fields)
                if operation == "update" and name == "Browser role committed" and result is not None:
                    lost.append(fields["request_id"])
                    raise VerificationUnavailable("Synthetic lost role reply after commit")
                return result

        browser(f,72,clients=f.clients|{"administration":RoleScenarios()},
                scenario={"roles":f.roles,"foreign_role":foreign_role,"user":user})
        require(len(lost)==1 and len(sessions)==2 and state_is(f.observer,f.org,sessions,True),
                "Role repeat or affected session family revocation differed")
        receipts = rows(f,"""SELECT action,count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND outcome='SUCCESS'
            AND action IN ('admin_role_created','admin_role_updated','admin_role_deleted','admin_role_assigned') GROUP BY action""",f.org)
        require({row["action"]:row["n"] for row in receipts}==
                {"admin_role_created":1,"admin_role_updated":1,"admin_role_deleted":1,"admin_role_assigned":2},
                "Unexpected successful role receipts")
        print("72 passed: exact role receipts, affected session family revocation and one committed lost reply",flush=True)
    with api_fixture(port,admin,omit_capability="manage_roles",login=False) as f:
        browser(f,72,scenario={"without_capability":True})


def devices(port, admin):
    from facial_recognition_smoke import camera_listener
    with api_fixture(port,admin,facilities=True,devices=True,login=False) as f:
        def site(org, active):
            location = rows(f,"""INSERT INTO faceaccess.location(organization_id,name,address,time_zone,is_active,updated_at)
                VALUES(%s,%s,'Synthetic','UTC',%s,clock_timestamp()) RETURNING location_id""",org,
                "Device site" if active else "Inactive device site",active)[0]["location_id"]
            zone = rows(f,"""INSERT INTO faceaccess.zone(organization_id,location_id,name,updated_at)
                VALUES(%s,%s,'Device zone',clock_timestamp()) RETURNING zone_id""",org,location)[0]["zone_id"]
            return rows(f,"""INSERT INTO faceaccess.access_point(organization_id,zone_id,name,type,updated_at)
                VALUES(%s,%s,'Browser device point','GATE',clock_timestamp()) RETURNING access_point_id""",org,zone)[0]["access_point_id"]

        point, inactive, foreign = site(f.org,True),site(f.org,False),site(f.foreign.organization_id,True)
        f.observer.execute("""INSERT INTO faceaccess.device(organization_id,access_point_id,device_type,name)
            SELECT %s,%s,'CAMERA','Browser camera page '||n FROM generate_series(1,51) n""",(f.org,point))
        did = rows(f,"""INSERT INTO faceaccess.device(organization_id,access_point_id,device_type,name)
            VALUES(%s,%s,'TERMINAL','Browser terminal') RETURNING device_id""",f.org,point)[0]["device_id"]
        certs, origin, _ = camera_listener(f)
        client, fingerprint = certs.client(f.org,did)
        substituted, _ = certs.client(f.org,did)
        target=urlsplit(origin)
        service=f.clients["device_management"]
        grants=[]
        commands={}

        with closing(HTTPSConnection(target.hostname,target.port,context=client,timeout=8)) as tls:
            def live(expected):
                f.now[0]+=300
                tls.request("POST","/device/identity",body=b"{}",headers={"Content-Type":"application/json"})
                reply=tls.getresponse()
                data=json.loads(reply.read())
                require(reply.status==expected and reply.headers["Cache-Control"]=="no-store","Existing device connection returned wrong status")
                return data

            class DeviceScenarios:
                def call(self,operation,**fields):
                    f.now[0]+=15
                    if fields.get("name")=="Expired device":
                        f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '10 minutes',
                            mfa_verified_at=clock_timestamp()-interval '5 minutes' WHERE organization_id=%s AND session_id=%s""",
                            (f.org,fields["sid"]))
                    result=service.call(operation,**fields)
                    if operation=="authorize-enrollment" and result is not None:
                        grants.append(fields["request_id"])
                        payload={"enrollment_secret":result["enrollment_secret"]}
                        if len(grants)==1:
                            f.observer.execute("""UPDATE faceaccess_auth_internal.device_enrollment SET expires_at=created_at+interval '1 microsecond'
                                WHERE organization_id=%s AND device_id=%s AND state='OPEN'""",(f.org,did))
                            device_call(f,origin,client,"enroll",403,payload)
                            raise VerificationUnavailable("Synthetic lost enrollment authorization reply")
                        device_call(f,origin,substituted,"enroll",403,payload)
                        device_call(f,origin,client,"enroll",204,payload)
                        device_call(f,origin,client,"enroll",403,payload)
                        require(live(200)["device_id"]==did and tls.sock.version()=="TLSv1.3","Browser grant did not authorize its bound device")
                        commands.update(queue_fixture(f,point,did))
                    if operation=="retire" and fields.get("device_id")==did and result is not None:
                        connection=tls.sock
                        require(live(403)=={"status":"denied"} and tls.sock is connection,"Device retirement failed on the established TLS connection")
                    return result

            browser(f,73,clients=f.clients|{"device_management":DeviceScenarios()},scenario={
                "point":point,"inactive":inactive,"foreign_point":foreign,"device":did,"fingerprint":fingerprint,
            })
        require(len(grants)==2 and commands,"One-time authorization or queue fixture count differed")
        checks=UserChecks(port,f.observer,(f.org,))
        require(all(checks.command_status(key)==expected for key,expected in commands.items()),"Device retirement changed the wrong commands")
        receipts=rows(f,"""SELECT action,count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND outcome='SUCCESS'
            AND (starts_with(action,'admin_device_') OR action='device_enrollment_consumed') GROUP BY action""",f.org)
        require({row["action"]:row["n"] for row in receipts}=={"admin_device_register":1,"admin_device_update":1,
                "admin_device_authorize-enrollment":2,"admin_device_retire":1,"device_enrollment_consumed":1},
                "Unexpected device audit receipts")
        require(rows(f,"SELECT count(*) AS n FROM faceaccess.access_log WHERE organization_id=%s AND device_id=%s",f.org,did)==[{"n":1}],
                "Retirement discarded access history")
        print("73 passed: actual TLS 1.3 redemption and revocation, protected receipts, scoped cancellation and history",flush=True)
    with api_fixture(port,admin,facilities=True,devices=True,omit_capability="manage_devices",login=False) as f:
        browser(f,73,scenario={"without_capability":True})


def browser_frame(reads, fail):
    with reads.get_lock():
        reads.value+=1
    from tests.vision.synthetic_faces import portrait
    frame=portrait()
    if fail.is_set():
        frame[:]=0
    return frame


def biometrics(port, admin, step=74):
    from facial_enrollment_smoke import start_enrollment, verify_template
    with api_fixture(port,admin,facilities=True,biometrics=True,login=False) as f:
        provide_test_operator(f)
        subjects = rows(f,"""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
            SELECT %s,%s,'Synthetic','Biometrics',name,clock_timestamp() FROM unnest(ARRAY['browser-subject','browser-peer']) name
            RETURNING user_id,username""",f.org,f.roles["Visitor"])
        ids={user["username"]:user["user_id"] for user in subjects}
        uid=ids["browser-subject"]
        phrases={account:"Synthetic subject "+new_token() for account in ids}
        identities={account:(user,phrases[account]) for account,user in ids.items()}
        resolver,control,consent_worker,_=subject_provider(f,port,identities)
        accounts={account:(f.org,user,create_password_hash(phrase)) for account,(user,phrase) in identities.items()}
        mp_context=mp.get_context("spawn")
        reads,fail=mp_context.Value("i",0),mp_context.Event()
        key=AESGCM.generate_key(bit_length=256)
        enrollment_control,_,custody,enrollment_worker=start_enrollment(f,port,accounts,key,partial(browser_frame,reads,fail))
        faults={}
        issued=[]
        persisted=[]
        commands={}

        class ControlScenarios:
            def __init__(self, client, enrollment=False):
                self.client,self.enrollment=client,enrollment

            def call(self, operation, **params):
                if operation=="authenticate" and params.get("account")=="provider-unavailable":
                    raise VerificationUnavailable("Synthetic provider outage")
                result=self.client.call(operation,**params)
                if self.enrollment and operation=="confirm" and result is not None:
                    modes=("clean","capture","audit","lost","custody")
                    mode=modes[len(issued)]
                    issued.append(mode)
                    faults[result["request_id"]]=mode
                return result

        class EnrollmentScenarios:
            def call(self, operation, **params):
                mode=faults.pop(params["request_id"],None)
                if mode=="capture":
                    fail.set()
                before=reads.value
                try:
                    if mode=="audit":
                        with audit_failure(f.observer,"bio58_template_enroll"):
                            return enrollment_worker.call(operation,**params)
                    if mode=="custody":
                        custody.terminate()
                        custody.join(5)
                    result=enrollment_worker.call(operation,**params)
                finally:
                    fail.clear()
                if mode is None:
                    require(before==reads.value,"Unexpected proof reached capture")
                if result and "template_id" in result:
                    verify_template(f,key,uid,result["consent_id"],result["template_id"])
                    persisted.append(result["template_id"])
                    if mode=="lost":
                        commands.update(queue(f,uid,result["consent_id"],result["template_id"]))
                        raise VerificationUnavailable("Synthetic lost enrollment reply after commit")
                return result

        class Paced:
            def __init__(self, client):
                self.client=client

            def call(self, operation, **params):
                f.now[0]+=15
                return self.client.call(operation,**params)

        clients=f.clients|{name:Paced(f.clients[name]) for name in ("user_management","biometric_management")}
        def app(origin):
            return create_subject_web(origin,FRONTEND/"dist",consent_control=ControlScenarios(control),
                consent_provider=resolver,consent_worker=Paced(consent_worker),enrollment_control=ControlScenarios(enrollment_control,True),
                enrollment_worker=EnrollmentScenarios())
        with tls_server(app,f.root,export_cert=True) as (origin,certificate):
            browser(f,step,clients=clients,scenario={"subject_origin":origin,"subject_pin":certificate_pin(certificate),
                "accounts":phrases,"user":uid,"foreign_user":f.foreign.user_id})
        require(issued==["clean","capture","audit","lost","custody"] and len(persisted)==2 and reads.value==5,
                "Unexpected enrollment proof, capture or persistence count")
        require(commands and all(UserChecks(port,f.observer,(f.org,)).command_status(command)==expected
                                 for command,expected in commands.items()),"Biometric withdrawal changed the wrong commands")
        require(rows(f,"SELECT count(*) AS n FROM faceaccess.face_data WHERE organization_id=%s AND user_id=%s",f.org,uid)==[{"n":0}],
                "Removal or withdrawal left a usable template")
        actions=rows(f,"""SELECT action,count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND outcome='SUCCESS'
            AND action IN ('bio58_template_enroll','bio52_template_remove','bio52_consent_grant','bio52_consent_renew','bio52_consent_withdraw') GROUP BY action""",f.org)
        require({item["action"]:item["n"] for item in actions}=={"bio58_template_enroll":2,"bio52_template_remove":1,
                "bio52_consent_grant":1,"bio52_consent_renew":1,"bio52_consent_withdraw":1},"Unexpected protected biometric audit receipts")
        if step==123:
            require(persisted[0]!=persisted[1],"Replacement reused removed template")
            log=(f.root/"postgres.log").read_text(encoding="utf-8",errors="replace")
            metadata=json.dumps(rows(f,"SELECT metadata FROM faceaccess.audit_log WHERE organization_id=%s",f.org))
            require(all(secret not in log+metadata for secret in (*phrases.values(),key.hex(),base64.b64encode(key).decode())),
                    "Subject data exposure")
            print("123 passed: distinct replacement, withdrawal cleanup and synthetic log checks",flush=True)
        print("74 passed: authenticated encrypted enrollment, rollback, exact receipts, withdrawal and password/safety preservation",flush=True)


def gate_console(port, admin):
    with api_fixture(port,admin,facilities=True,devices=True,manual_gate=True,gate_history=True,login=False) as f:
        fixture = provision_reports(f,port,admin)
        original = f.clients["manual_gate"]
        stop = Event()
        exercised = []

        class BrowserFailures:
            lost = False

            def call(self, operation, **fields):
                if fields.get("reason") == "OPERATOR_SAFETY_CHECK":
                    with connect(port,admin,"browser68_expiry",autocommit=True) as conn:
                        conn.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '10 minutes',
                            mfa_verified_at=clock_timestamp()-interval '5 minutes' WHERE organization_id=%s AND session_id=%s""",
                            (f.org,fields["sid"]))
                result = original.call(operation,**fields)
                if fields.get("reason") == "END_OF_SERVICE" and result is not None and not self.lost:
                    self.lost = True
                    raise VerificationUnavailable("Synthetic lost reply after commit")
                return result

        def drive_simulator():
            advance, model = harness_simulation(port,fixture.controller)
            with connect(port,admin,"browser68_simulator",autocommit=True) as observer:
                after = 0
                while not stop.is_set():
                    pending = observer.execute("""SELECT gate_command_id,command_id,command_type,reason_code FROM faceaccess.gate_command
                        WHERE organization_id=%s AND access_point_id=%s AND source='MANUAL' AND status='PENDING'
                        AND gate_command_id>%s ORDER BY gate_command_id""",(f.org,fixture.point,after)).fetchall()
                    for command in pending:
                        after = command["gate_command_id"]
                        if command["reason_code"] == "SERVICE_ACCESS":
                            continue
                        command_id = str(command["command_id"])
                        require(fixture.invoke(fixture.ack_call({"command_id":command_id})) == "ACKNOWLEDGED",
                                "Browser command did not reach simulator acknowledgement")
                        model.obstacle(False)
                        accepted, results = model.begin(command["command_id"])
                        require(accepted,"Browser command did not start the isolated simulator")
                        outcome = results[-1] if results else advance()
                        require(model.record(outcome) == "COMPLETED","Browser command did not reach a simulated outcome")
                        exercised.append(command["command_type"])
                    stop.wait(.015)

        outages = BrowserFailures()
        with ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(drive_simulator)
            try:
                browser(f,68,clients=f.clients|{"manual_gate":outages},enable_console=True,
                        scenario={"point":fixture.point,"other_point":fixture.other_point})
            finally:
                stop.set()
                pending.result(timeout=8)
        counts = rows(f,"""SELECT action,count(DISTINCT target_id) AS distinct_targets,count(*) AS total
            FROM faceaccess.audit_log WHERE organization_id=%s
            AND action IN ('step63_manual_queued','step63_manual_ack','step64_simulation_start')
            GROUP BY action""", f.org)
        require({r["action"]:(r["distinct_targets"],r["total"]) for r in counts} ==
                {"step63_manual_queued":(4,4),"step63_manual_ack":(3,3),"step64_simulation_start":(3,3)},
                "Unexpected duplicate command or expired start")
        require(outages.lost and exercised == ["OPEN","CLOSE","STOP"],"Browser did not exercise all simulator operations")
        commands = rows(f,"SELECT command_type,status FROM faceaccess.gate_command WHERE organization_id=%s ORDER BY gate_command_id",f.org)
        require(commands == [{"command_type":operation,"status":"COMPLETED"} for operation in exercised]
                + [{"command_type":"OPEN","status":"PENDING"}],"Duplicate or denied browser intent created an unexpected command")
        events = rows(f,"SELECT event_type,provenance FROM faceaccess.gate_event WHERE organization_id=%s ORDER BY gate_event_id",f.org)
        require(events == [{"event_type":kind,"provenance":"SIMULATED"} for kind in ("GATE_OPENED","GATE_CLOSED","GATE_STOPPED")],
                "Browser simulation outcome record differed")
        require(rows(f,"SELECT count(*) AS n FROM faceaccess.access_log WHERE organization_id=%s",f.org) == [{"n":0}],
                "Manual console issued an automatic access decision")
        print("68 passed: browser command intents, exact replay binding and three persisted simulated outcomes",flush=True)


if __name__ == "__main__":
    run(int(sys.argv[1]),sys.argv[2],int(sys.argv[3]))
