"""Real-browser acceptance with independently authenticated disposable workers."""

import base64
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from hashlib import sha256
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from activation_concurrency import SERVICE_LOGINS, require
from biometric_management_smoke import rows
from gate_outcome_acceptance import harness_simulation
from manual_gate_acceptance import ManualFixture
from user_management_api_smoke import api_fixture, tls_server
from backend.administrator_web import create_administrator_web


FRONTEND = Path(__file__).resolve().parents[2] / "frontend"


def browser(f, step, *, clients=None, scenario=None):
    services = f.clients if clients is None else clients

    def app(origin):
        return create_administrator_web(origin,FRONTEND / "dist",**services)

    with tls_server(app,f.root,export_cert=True) as (origin,certificate):
        key = x509.load_pem_x509_certificate(certificate.encode("ascii")).public_key()
        pin = base64.b64encode(sha256(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode("ascii")
        remaining = 30 - time.time() % 30
        if remaining < 8:
            time.sleep(remaining+.1)
        data = dict(origin=origin, organization=f.org, foreign=f.foreign.organization_id, password=f.phrase,
                    code=f.otp.now(), step=step, scenario=scenario or {}, certificate_pin=pin)
        env = {key:value for key,value in os.environ.items() if key not in {"PGPASSFILE","PGPASSWORD"}}
        result = subprocess.run(["node","tests/browser.mjs"],input=json.dumps(data),text=True,env=env,
                                cwd=FRONTEND,timeout=90)
        require(result.returncode == 0,f"Browser acceptance failed at Step {step}")


def run(port, admin, step):
    if step == 66:
        with api_fixture(port,admin,login=False) as f:
            browser(f,step)
        return
    require(step == 67,"Browser checkpoint is unavailable")
    for role in ("manual_gate_simulator","gate_outcome"):
        SERVICE_LOGINS[role] = "fa_step43_"+role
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
    with api_fixture(port,admin,history=True,statistics=True,gate_history=True,omit_capability="view_access_logs",login=False) as f:
        browser(f,step,scenario={"without_capability":True})


def provision_reports(f, port, admin):
    # Use a separate privileged test session for seeding. The browser signs in with the existing TOTP flow.
    from backend.administrator_auth import AdminTokens

    helper = ManualFixture.__new__(ManualFixture)
    helper.f,helper.actor,helper.issuer = f,f.subject.user_id,AdminTokens(f.clients["signing_key"])
    _,token = helper.session()
    initial_call = f.call
    def call(path, status=200, *, bearer=token, **fields):
        return initial_call(path,status,bearer=bearer,**fields)
    f.call = call
    return ManualFixture(f,port,admin)


if __name__ == "__main__":
    run(int(sys.argv[1]),sys.argv[2],int(sys.argv[3]))
