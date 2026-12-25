"""End-to-end browser enrollment and a decision-only local mutual TLS terminal."""

from functools import partial
from unittest.mock import patch
from urllib.parse import urlsplit

from activation_concurrency import SERVICE_LOGINS, require
from administrator_login_smoke import start_worker
from backend.activation_crypto import new_token
from backend.activation_runtime import PrivateClient
from backend.subject_web import create_subject_web
from backend.terminal_web import IsolatedTerminal, create_terminal_web
from biometric_management_smoke import change, rows
from device_management_smoke import device_call
from permission_management_api_smoke import _UNBOUNDED
from terminal_password_smoke import counts, enroll_terminal, start_subjects, start_terminal
from user_management_api_smoke import api_fixture, tls_server


def run(port, admin, *, browser, provide_operator, build, certificate_pin):
    for role in ("terminal_setup","terminal_evidence","terminal_verify","terminal_proof","access_decision"):
        SERVICE_LOGINS[role]=f"fa_step43_{role}"
    with api_fixture(port,admin,facilities=True,devices=True,permissions=True,login=False) as f:
        provide_operator(f)
        visitor=change(f,"users/create",201,role_id=f.roles["Visitor"],first_name="Synthetic",last_name="Terminal",username="terminal-browser")
        subject_phrase,access_phrase,protected_phrase=("Synthetic local test "+new_token() for _ in range(3))
        clients=start_subjects(f,port,{"terminal-subject":(visitor,subject_phrase),
            "protected-subject":({"user_id":f.subject.user_id},protected_phrase)},browser_clients=True)
        site=change(f,"facilities/locations/create",201,name="Terminal browser site",address="Synthetic",time_zone="UTC")
        zone, other_zone=(change(f,"facilities/zones/create",201,location_id=site["location_id"],name=name,description=None)
                          for name in ("Authorized zone","Other zone"))
        point,other_point=(change(f,"facilities/access-points/create",201,zone_id=item["zone_id"],name="Entry",type="DOOR")
                           for item in (zone,other_zone))
        grant=change(f,"access-permissions/create",201,user_id=visitor["user_id"],zone_id=zone["zone_id"],**_UNBOUNDED)
        access, _=start_worker(f.stack,port,"access_decision",f.limiter)
        proofs=[]
        class ObservedVerification:
            def __init__(self, verify):
                self.verify=verify

            def call(self, operation, **fields):
                f.now[0]+=15
                result=self.verify.call(operation,**fields)
                if result and result.get("status")=="verified":
                    proofs.append({"attempt_id":result["attempt_id"],"request_id":fields["request_id"]})
                return result

        certs,device_origin,_,_,_=start_terminal(f,port,access_decision=PrivateClient(access),verify_wrapper=ObservedVerification)
        terminal=enroll_terminal(f,certs,device_origin,point["access_point_id"])
        other=enroll_terminal(f,certs,device_origin,other_point["access_point_id"])
        camera=enroll_terminal(f,certs,device_origin,point["access_point_id"],"CAMERA")
        target=urlsplit(device_origin)
        baseline=counts(f)
        subject,subject_cert=f.stack.enter_context(tls_server(partial(create_subject_web,build=build,**clients),f.root,export_cert=True))
        settings={}
        for name,device in (("terminal",terminal),("other",other),("camera",camera)):
            isolated=partial(create_terminal_web,build=build,terminal_port=target.port,device_context=device.context)
            origin,certificate=f.stack.enter_context(tls_server(isolated,f.root,export_cert=True))
            settings[name]=origin
            settings[f"{name}_pin"]=certificate_pin(certificate)
        real_check=IsolatedTerminal.check
        successful=[]
        def uncertain_reply(gateway,payload):
            status, result=real_check(gateway,payload)
            if result=={"result":"GRANTED"}:
                successful.append(payload["request_id"])
                if len(successful)==2:
                    return 503,None
            return status,result

        with patch.object(IsolatedTerminal,"check",uncertain_reply):
            browser(f,77,scenario=settings|{"subject_origin":subject,"subject_pin":certificate_pin(subject_cert),
                "subject_phrase":subject_phrase,"access_phrase":access_phrase,"protected_phrase":protected_phrase})
        require(len(successful)==2,"The uncertain-response fixture did not commit its decision")
        after=counts(f)
        require(after==baseline|{"access_decisions":baseline["access_decisions"]+3},"Unexpected session, command or decision count")
        decisions=rows(f,"""SELECT result,device_id,access_point_id,authentication_method,liveness_result FROM faceaccess.access_log
            WHERE organization_id=%s AND user_id=%s ORDER BY access_log_id""",f.org,visitor["user_id"])
        require(decisions==[dict(result=result,device_id=device.id,access_point_id=device.point,authentication_method="PASSWORD",
            liveness_result="NOT_APPLICABLE") for result,device in (("GRANTED",terminal),("DENIED",other),("GRANTED",terminal))],
            "Decision did not retain exact terminal and point provenance")
        require(len(proofs)==3,"Browser duplicate or invalid attempts issued a password proof")
        for proof in proofs:
            device_call(f,device_origin,terminal.context,"access/authorize",403,proof)
        credential=rows(f,"""SELECT secret_hash,revoked_at FROM faceaccess.user_credential WHERE organization_id=%s
            AND user_id=%s AND credential_type='PASSWORD'""",f.org,visitor["user_id"])
        require(len(credential)==1 and credential[0]["secret_hash"].startswith("$argon2id$") and credential[0]["revoked_at"] is not None,
            "Enrolled credential was unprotected or remained active")
        require(not rows(f,"SELECT 1 FROM faceaccess.biometric_consent WHERE organization_id=%s AND user_id=%s",f.org,visitor["user_id"]),
            "Password terminal depended on biometric consent")
        require(grant["status"]=="ACTIVE","Fixture did not create an authorized grant")
        print("77 passed: independent enrollment and revocation, real mutual TLS decision-only access, proof replay denial and no new sessions or commands",
              flush=True)
