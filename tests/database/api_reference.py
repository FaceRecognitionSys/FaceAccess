"""Offline inventory. Construct applications without workers, listeners or credentials."""
import inspect
import json
import re
import ssl
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from starlette.routing import Mount
from backend import (administrator_auth as admin, activation_browser as activate, operator_access,
                     device_tls, notification_delivery as delivery, terminal_web, main)
from backend.administrator_web import create_administrator_web
from backend.notification_preferences import create_notification_subject_web
from backend.subject_web import create_subject_web

ROOT = Path(__file__).resolve().parents[2]
origin = "https://127.0.0.1"
stub = object()


def apps(build):
    for entry in ("index","subject","notifications","terminal"):
        (build/(entry+".html")).touch()
    (build/"assets").mkdir()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.maximum_version = tls.minimum_version = ssl.TLSVersion.TLSv1_3
    options = {k:stub for k in inspect.signature(admin.create_administrator_app).parameters
               if k!="origin"}
    options.update(signing_key=Ed25519PrivateKey.generate(),enable_operator=True)
    yield "Admin",create_administrator_web(origin,build,enable_gate_console=True,**options)
    yield "Subject",create_subject_web(origin,build,**{k:stub for k in inspect.signature(
        create_subject_web).parameters if k not in ("origin","build")})
    yield "Notifications",create_notification_subject_web(origin,build,identity=stub,preferences=stub,verifier=stub)
    yield "Terminal",terminal_web.create_terminal_web(origin,build,terminal_port=443,device_context=tls,camera_context=tls)
    yield "Device",device_tls.create_device_app(stub,terminal=stub,access_decision=stub,
                                                facial_recognition=stub,software_gate=stub)
    yield "Activation",activate.create_activation_app(origin,*[stub]*5)
    yield "Receipt",delivery.create_local_receipt_app({},stub)
    yield "Root",main.app


def routes(app,prefix=""):
    for r in app.routes:
        path = prefix+r.path
        if isinstance(r,Mount):
            if isinstance(r.app,FastAPI):
                yield from routes(r.app,path)
            else:
                yield "GET/HEAD",path+"/{file}",None
        else:
            yield "/".join(sorted(r.methods)),path,r.endpoint


def contract(service,path,fn):
    if not fn or service=="Root" or path in ("/","/operator","/configuration.json","/subject-configuration.json"):
        return None,None,200,0
    if service=="Receipt":
        return None,None,200,2048
    if service=="Terminal" or path.endswith("/face"):
        return (terminal_web.FacialTerminalRequest if path.endswith("/face") else terminal_web.TerminalVerifyRequest,
                terminal_web.FacialDecision,200,128 if path.endswith("/face") else 2048)
    d = inspect.getclosurevars(fn).nonlocals
    if "action" in d:
        d.update(inspect.getclosurevars(d["action"]).nonlocals)
    if "model" in d or "request_model" in d:
        return (d.get("model") or d.get("request_model"),d.get("output") or d.get("response_model"),
                d.get("status",200),d.get("max_body",2048))
    code = inspect.getsource(fn)
    model = re.search(r'dispatch\(request, (?:\w+, "\w+", )?(\w+)(?:, (\w+))?',code)
    space = vars({"Activation":activate,"Device":device_tls}.get(service,admin)) | fn.__globals__
    cap = re.search("max_body=(\\d+)",code)
    status = 204 if (service=="Activation" and not path.endswith("setup")) or path in (
        "/device/enroll","/admin/logout","/admin/probe","/operator/logout") else 200
    return (space[model[1]],space.get(model[2]) if service=="Device" else None,status,
            int(cap[1]) if cap else 1024 if service=="Device" else 2048)


def inventory():
    with tempfile.TemporaryDirectory() as tmp:
        for name,app in apps(Path(tmp)):
            for method,path,fn in routes(app):
                yield name,method,path,*contract(name,path,fn)

def example(model,path):
    schema=model.model_json_schema()
    uid="00000000-0000-4000-8000-000000000001"
    def value(field,item):
        if "$ref" in item:
            item=schema["$defs"][item["$ref"].split("/")[-1]]
        if "anyOf" in item:
            return value(field,item["anyOf"][0])
        if item.get("type")=="object":
            return {key:value(key,item["properties"][key]) for key in item.get("required",[])}
        if "enum" in item:
            return item["enum"][0]
        if "const" in item:
            return item["const"]
        if item.get("format")=="uuid":
            return uid
        if item.get("type")=="array":
            return []
        if item.get("type")=="integer":
            return 2 if field=="expected_role_id" else 1
        if item.get("type")=="boolean":
            return True
        if item.get("format")=="date-time" or field.endswith("_at"):
            return "2030-01-0"+("2" if field in ("to_at","end_at") else "1")+"T00:00:00Z"
        return dict(currency_code="USD",price="10.00",time_zone="UTC",start_time="09:00:00",
                    end_time="17:00:00",from_date="2030-01-01",to_date="2030-01-02",
                    password="<synthetic-input>",username="sample",account="sample",value=None,
                    challenge="X"*43,token="X"*43,enrollment_secret="X"*43,fingerprint="a"*64,
                    code="X"*43 if path.startswith("/notifications") else "000000").get(field,"Sample")
    data=value("",schema)
    if model.__name__=="PermissionCreate":
        data.update(user_id=1)
    if "proposed" in data:
        data["proposed"]["name"]="Visitor"
    if "action" in data:
        if "/consent/" in path:
            data.update(action="grant",policy_version="isolated-v1")
        else:
            data.update(action="enroll")
            if "/enrollment/" in path:
                data.update(consent_id=1)
    return data

def plain(service,path):
    if path in ("/","/operator"):
        return "status, service" if service=="Root" else "HTML"
    if service=="Root":
        return "OpenAPI JSON" if path.endswith("json") else "HTML"
    if path.startswith("/assets"):
        return "static bytes"
    if path.endswith("configuration.json"):
        return {"Terminal":"synthetic_face","Subject":"terminal_password, consent, enrollment",
                "Admin":"gate_console, optional operator"}[service]
    if path.endswith(("/login","/refresh")):
        return "access_token, token_type=Bearer"
    if path.startswith("/admin/roles/"):
        return {"list":"roles[role_id,name,description,system,capabilities], next_after",
                "user":"user_id, role_id"}.get(path.split("/")[-1],"target_id")
    if service=="Receipt":
        return "recorded (bool)"
    if service=="Activation":
        return "image/png"
    return {"authenticate":"token","read":"items[channel,event_type,enabled,revision,verified,eligible,opt_in_at,opt_out_at,policy_version,channel_enabled]",
            "change":"revision","issue":"challenge_id, expires_at","confirm":"verified=true"}[path.split("/")[-1]]


def sample(service,path,model,cap):
    if service=="Receipt":
        data=dict(correlation="a"*64,message_id="fixture",event_id="sample",status="SENT")
        assert delivery._OCCURRENCE.fullmatch(data["correlation"])
        assert all(delivery._MESSAGE_ID.fullmatch(data[k]) for k in ("message_id","event_id"))
        assert data["status"] in delivery._DELIVERY_STATES
    elif model:
        data=example(model,path)
    else:
        assert cap==0
        return "no body"
    raw=json.dumps(data,separators=(",",":"))
    assert len(raw.encode())<=cap
    if model:
        validated=model.model_validate_json(raw)
        if model==terminal_web.FacialTerminalRequest:
            assert validated.request_id.version==4
    return raw


def render():
    rows = ["# HTTP operation catalog","",
            "Read [API conventions and security](API.md) first. Generated by tests/database/api_reference.py. "
            "Examples illustrate wire shape only. All identifiers and secret-shaped values are inert. "
            "Limits are body bytes. A dash indicates no request body. "
            "Use the model dictionary below for field constraints. Optional fields have a question mark. "
            "Unwrapped responses list their public keys directly.",""]
    schemas={}
    keys=set()
    previous=None
    def schema(model,mode):
        info=model.model_json_schema(mode=mode)
        domain=model.__module__.split(".")[-1]
        def compact(item):
            if "$ref" in item:
                return item["$ref"].split("/")[-1]
            if "anyOf" in item:
                return " or ".join(map(compact,item["anyOf"]))
            if "enum" in item:
                return "/".join(map(str,item["enum"]))
            if "const" in item:
                return json.dumps(item["const"])
            base=item.get("type","any")
            if "items" in item:
                base+="["+compact(item["items"])+"]"
            return " ".join([base]+[k+"="+str(v) for k,v in item.items()
                             if k not in ("type","items","title","description","examples")])
        for name,obj in [(model.__name__,info),*info.get("$defs",{}).items()]:
            fields="; ".join(k+("" if k in obj.get("required",[]) else "?")+" "+compact(v)
                            for k,v in obj.get("properties",{}).items())
            ref=domain+"."+name
            assert schemas.setdefault(ref,fields)==fields
        return domain+"."+model.__name__
    for svc,verb,path,a,b,status,cap in inventory():
        key=(svc,verb,path)
        assert key not in keys
        keys.add(key)
        if previous!=svc:
            rows.extend(["## "+svc,"","| Method and path | Limit | Request | Success and response | Synthetic body |",
                         "|---|---|---|---|---|"])
            previous=svc
        req=schema(a,"validation") if a else "receipt" if svc=="Receipt" else "—"
        if path=="/operator/access-history/list":
            b=operator_access.Page
        resp="empty" if status==204 else schema(b,"serialization") if b else plain(svc,path)
        body=sample(svc,path,a,cap)
        rows.append(f"| `{verb} {path}` | {cap or '—'} | {req} | {status} {resp} | `{body}` |")
    rows.extend(["## Model dictionary","","Nested type names resolve within the parent module. "
                 "JSON Schema bounds apply before custom validators and live policy. "
                 "The operator page replaces its internal cursor with an opaque string before transmission.",""])
    for name,fields in sorted(schemas.items()):
        rows.extend(["### "+name,"","`"+(fields or "{}")+"`",""])
    return "\n".join(rows),len(keys),len(schemas)


if __name__=="__main__":
    document,count,models=render()
    file=ROOT/"docs/Operations.md"
    if sys.argv[1:]==["--write"]:
        file.write_text(document,encoding="utf8",newline="\n")
    if file.read_text(encoding="utf8")!=document:
        raise SystemExit("Operation, example or schema drift")
    print("Matched",count,"routes and",models,"schema entries")
