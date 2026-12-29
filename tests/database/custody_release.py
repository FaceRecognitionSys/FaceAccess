"""Step 165. Disposable policy model and real local custody contracts. No release path."""
import base64
import io
import json
import multiprocessing as mp
from pathlib import Path
import subprocess
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import dataclass
import secrets
import sys
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import require, verify_target_environment
from activation_runtime_integration import process
from backend.activation_crypto import (VerificationUnavailable, seal_factor, open_factor,
                                       create_password_hash, verify_password)
from backend.activation_runtime import PrivateClient, RemoteCustody, custody_provider
from backend.biometric_custody import biometric_key_provider, synthetic_vector
from backend.contact_custody import contact_key_provider
from backend.offline_configuration import PURPOSES, review
from backend.recognition_custody import recognition_custody_provider
from user_management_api_smoke import api_fixture


# Test identities only. These are operation authorizations, never export permissions.
SCOPES = {
    "signing": {"issuer":"sign", "validator":"verify"},
    "mfa": {"enroller":"wrap", "verifier":"unwrap"},
    "contact": {"profile":"seal", "delivery":"open"},
    "biometric": {"capture":"seal", "matcher":"match"},
    "email": {"mailer":"send"}, "whatsapp": {"messenger":"send"},
    "webhook": {"receipt":"authenticate"},
    "database": {"bootstrap":"initialize", "migrator":"migrate", "reader":"history"},
    "tls": {"web":"serve", "db_server":"serve", "device_server":"serve", "device":"connect"},
    "recovery": {"quarantine":"restore"},
}


@dataclass(frozen=True)
class Reference:
    tenant: int
    purpose: str
    principal: str
    version: int


class Policy:
    """Simulated authority persists across consumer restarts. No production key resolution."""
    def __init__(self):
        self.current = {}
        self.revoked = set()
        self.unavailable = set()
        self.audit = []
        self.approved = set()
        self.staged = set()

    def use(self, principal, tenant, purpose, ref, operation, *, recovery=False):
        if type(ref) is not Reference:
            raise PermissionError("reference")
        key = tenant, purpose, principal
        if (key != (ref.tenant,ref.purpose,ref.principal) or ref in self.revoked or key in self.unavailable
                or SCOPES.get(purpose,{}).get(principal) != operation
                or (recovery and (ref not in self.approved or purpose != "recovery"))
                or (not recovery and self.current.get(key) != ref)):
            raise PermissionError("denied")
        self.audit.append((purpose, operation, ref.version))
        return ref.version

    def switch(self, ref):
        key = ref.tenant, ref.purpose, ref.principal
        if (ref not in self.staged or ref in self.revoked or key in self.unavailable
                or ref.version != self.current[key].version+1):
            raise PermissionError("rotation")
        self.current[key] = ref
        self.staged.remove(ref)


def denied(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except (PermissionError, VerificationUnavailable) as exc:
        require(len(str(exc)) < 96, "Unbounded error")
        return str(exc)
    raise AssertionError("Unauthorized operation")


def policy_cases(canary):
    policy = Policy()
    require(set(PURPOSES) == SCOPES.keys(), "Unexpected or missing custody purpose")
    for purpose, roles in SCOPES.items():
        for principal, operation in roles.items():
            key = 1,purpose,principal
            old, new = (Reference(*key,v) for v in (1,2))
            sibling = Reference(2,purpose,principal,1)
            policy.current[key] = old
            policy.current[2,purpose,principal] = sibling
            def use(ref, *, actor=principal, org=1, scope=purpose, action=operation):
                return policy.use(actor,org,scope,ref,action)
            require(use(old)==1, "Initial use")
            count = len(policy.audit)
            for fields in (dict(actor="foreign"), dict(org=2), dict(scope="tls" if purpose!="tls" else "mfa"),
                           dict(action="export")):
                denied(use,old,**fields)
            denied(use,new)
            denied(use,canary)
            denied(policy.switch,new)
            policy.staged.add(new)
            policy.unavailable.add(key)
            denied(policy.switch,new)
            denied(use,old)
            require(len(policy.audit)==count and use(sibling,org=2)==1, "Partial switch or tenant outage")
            policy.unavailable.remove(key)
            require(use(old)==1,"Failed rotation lost current reference")
            policy.switch(new)
            require(use(new)==2, "Version change")
            denied(use,old)
            if purpose=="recovery":
                denied(policy.use,principal,1,purpose,old,operation,recovery=True)
                policy.approved.add(old)
                require(policy.use(principal,1,purpose,old,operation,recovery=True)==1, "Quarantine scope")
            policy.revoked.update((old,new))
            denied(use,new)
            denied(policy.switch,old)
            denied(policy.use,principal,1,purpose,old,operation,recovery=True)
            # A newly bound consumer must reconsult the independent policy record.
            denied(policy.use,principal,1,purpose,new,operation)
            require(use(sibling,org=2)==1, "Sibling revoked")
    return policy.audit


def exercise(stack, target, *args, **kwargs):
    parent, child = mp.Pipe()
    service = stack.enter_context(process(target, (child,*args),kwargs))
    child.close()
    stack.callback(parent.close)
    return PrivateClient(parent),service


def custody_cases(stack, canaries):
    def material():
        key = secrets.token_bytes(32)
        canaries.extend([key.hex(),base64.b64encode(key).decode()])
        return key
    def retire(child):
        child.terminate()
        child.join(5)
        require(not child.is_alive(), "Custody process survived retirement")

    client, factor_process = exercise(stack,custody_provider,material())
    factors = RemoteCustody(client)
    factor = uuid4()
    seed, data, label = seal_factor(factors,1,4,factor)
    canaries.append(base64.b64encode(seed).decode())
    require(open_factor(factors,1,4,factor,data,label)==seed, "Factor control")
    denied(open_factor,factors,2,4,factor,data,label)
    retire(factor_process)
    errors = [denied(open_factor,factors,1,4,factor,data,label)]
    replacement = RemoteCustody(exercise(stack,custody_provider,material())[0])
    errors.append(denied(open_factor,replacement,1,4,factor,data,label))
    new_seed, new_data, new_label = seal_factor(replacement,1,4,factor)
    canaries.extend(base64.b64encode(raw).decode() for raw in (data,new_seed,new_data))
    require(open_factor(replacement,1,4,factor,new_data,new_label)==new_seed, "New MFA control")

    contact_key = material()
    contact = exercise(stack,contact_key_provider,contact_key,"contact-v1")[0]
    delivery, reader = exercise(stack,contact_key_provider,contact_key,"contact-v1",open_only=True)
    subject = dict(org=1,user=4,channel="EMAIL")
    value = canaries[0]+"@example.invalid"
    sealed = contact.call("seal",**subject,value=value)
    require(delivery.call("open",**subject,value=sealed)==value,"Contact control")
    denied(contact.call,"open",**subject,value=sealed)
    denied(delivery.call,"seal",**subject,value=value)
    denied(delivery.call,"open",**dict(subject,org=2),value=sealed)

    canaries.append(sealed)
    retire(reader)
    errors.append(denied(delivery.call,"open",**subject,value=sealed))
    next_contact = material()
    fresh = exercise(stack,contact_key_provider,next_contact,"contact-v2",open_only=True)[0]
    errors.append(denied(fresh.call,"open",**subject,value=sealed))
    writer = exercise(stack,contact_key_provider,next_contact,"contact-v2")[0]
    updated = writer.call("seal",**subject,value=value)
    canaries.append(updated)
    require(fresh.call("open",**subject,value=updated)==value, "New contact control")

    def matching(key, name):
        return exercise(stack,recognition_custody_provider,{(1,name):key})
    def enroll(key,name):
        worker,_ = exercise(stack,biometric_key_provider,key,name)
        fields = dict(org=1,user=4,consent=3,binding=str(uuid4()),fixture="basis-0")
        denied(worker.call,"open",**fields)
        result = worker.call("seal",**fields)
        canaries.append(result["envelope"])
        return dict(template_id=7,org=1,subject=4,consent=3,binding=fields["binding"],revision=1,
                    encryption_version=1,model_name="SFace",model_version="2021dec",dimension=128,**result)
    query = base64.b64encode(synthetic_vector("basis-0")).decode()
    canaries.append(query)
    def match(peer,item,operation="match"):
        return peer.call(operation,org=1,query_embedding=query,templates=[item])
    key = material()
    prior = enroll(key,"bio-v1")
    old,process1 = matching(key,"bio-v1")
    expected = {"outcome":"MATCH","subject_id":4}
    require(match(old,prior)==expected, "Restricted recovery")
    for swap in (dict(org=2),dict(subject=5),dict(consent=6),dict(binding=str(uuid4()))):
        denied(match,old,dict(prior,**swap))
    denied(match,old,prior,"open")
    bad,_ = matching(material(),"bio-v1")
    denied(match,bad,prior)
    require(match(old,prior)==expected,"Partial rotation lost prior control")
    next_key = material()
    candidate = enroll(next_key,"bio-v2")
    new,_ = matching(next_key,"bio-v2")
    require(match(new,candidate)==expected,"Replacement")
    retire(process1)
    errors.append(denied(match,old,prior))
    errors.append(denied(match,new,prior))
    restarted,_ = matching(next_key,"bio-v2")
    errors.append(denied(match,restarted,prior))
    require(match(restarted,candidate)==expected, "Fresh custody failed")
    password = secrets.token_urlsafe(24)
    canaries.append(password)
    require(verify_password(create_password_hash(password),password,"UTF8_NFC_V1"),"Fallback")
    issuer = Ed25519PrivateKey.generate()
    public = issuer.public_key()
    public.verify(issuer.sign(b"fixture"),b"fixture")
    require(not hasattr(public,"sign"), "Verifier could sign")
    archive_key = material()
    payload = b"synthetic recovery control"
    nonce = secrets.token_bytes(12)
    archive = AESGCM(archive_key).encrypt(nonce,payload,b"quarantine")
    require(AESGCM(archive_key).decrypt(nonce,archive,b"quarantine")==payload,"Recovery control")
    return errors


def run(port, admin):
    verify_target_environment(port)
    marker = secrets.token_hex(24)
    canaries = [marker]
    output = io.StringIO()
    # Inspect the actual test child command lines in memory. Never log arguments.
    def check_children():
        pids = ",".join(str(child.pid) for child in mp.active_children())
        require(pids and all(s.isdigit() for s in pids.split(",")), "No test processes")
        result = subprocess.run(["pwsh", "-NoProfile", "-Command",
            "Get-CimInstance Win32_Process -Filter '"+
            " OR ".join("ProcessId="+s for s in pids.split(","))+
            "' | Select-Object -ExpandProperty CommandLine"],
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=12,check=True)
        require(len(result.stdout.splitlines()) == len(pids.split(",")), "Incomplete process inspection")
        return result.stdout
    with redirect_stdout(output), redirect_stderr(output), ExitStack() as stack:
        audit = policy_cases(marker)
        errors = custody_cases(stack,canaries)
        arguments = check_children()
    require(not mp.active_children(),"Custody resource leak")
    report = review({"profile":marker})
    require(report.release=="BLOCKED" and not report.enabled,"Readiness leak")
    with api_fixture(port,admin) as f:
        before = set(f.root.glob("*.key"))
        canaries.extend([f.token,f.phrase,f.phc])
        arguments += check_children()
        denial = f.call("users/list",403,bearer=marker)
        f.request("logout",{"organization":f.org},cookie=f.refresh,status=204)
        f.call("probe",403)
        require(f.observer.execute("""SELECT NOT EXISTS(SELECT FROM faceaccess.gate_command)
            AND NOT EXISTS(SELECT FROM faceaccess.access_log) AND NOT EXISTS(SELECT FROM faceaccess.notification)
            AND NOT EXISTS(SELECT FROM faceaccess.face_data) ok""").fetchone()["ok"],"Unauthorized effects")
        receipts = f.observer.execute("SELECT action,metadata FROM faceaccess.audit_log").fetchall()
        material = [*errors, str(report),json.dumps(audit),json.dumps(denial),str(receipts),output.getvalue(),
                    (f.root/"postgres.log").read_text(encoding="utf-8",errors="replace"),str(sys.argv)]
        require(set(f.root.glob("*.key"))==before,"Unexpected secret file")
    require(not list(f.root.rglob("*.key")) and not mp.active_children(),"Residual private files or workers")
    # Test the source of the backend bundle and available local static outputs.
    root = Path(__file__).resolve().parents[2]
    artifacts = [*(root/"backend").glob("*.py"), *(root/"backend").glob("requirements*.txt"),
                 *((root/"frontend/dist").rglob("*"))]
    for artifact in artifacts:
        if artifact.is_file():
            contents = artifact.read_bytes()
            require(all(v.encode() not in contents for v in canaries), "Artifact leak")
    require(all(c.encode() not in arguments for c in canaries), "Argument leak")
    for item in material:
        require(all(c not in item for c in canaries),"Sensitive output")
    print("165 passed:",len(SCOPES),"purposes,",sum(map(len,SCOPES.values())),"bindings, scoped workers, restart, no observed leaks")
