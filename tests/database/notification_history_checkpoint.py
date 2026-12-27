"""Protected notification history contracts, cursor scope and browser parity."""

from functools import partial

from activation_concurrency import SERVICE_LOGINS,require
from activation_runtime_integration import worker_options
from administrator_login_acceptance import audit_failure
from administrator_login_smoke import post
from administrator_web_acceptance import browser
from backend.administrator_auth import AdminTokens,create_administrator_app
from backend.notification_preferences import HistoryRow
from biometric_management_smoke import rows
from manual_gate_acceptance import ManualFixture
from notification_preferences_acceptance import start
from backend.notification_preferences import run_notification_service
from user_management_api_smoke import api_fixture,tls_server


def seed(f,org,channel,status,count=1):
    return [r["notification_id"] for r in rows(f,"""INSERT INTO faceaccess.notification(organization_id,channel,event_type,
       status,consent_revision,event_at,created_at,sent_at,delivered_at,cancelled_at,attempt_count,idempotency_key,
       provider_route,provider_message_id)
       SELECT %s,%s,'ACCESS_GRANTED',%s,1,t,t,CASE WHEN %s IN ('SENT','DELIVERED') THEN t END,
           CASE WHEN %s='DELIVERED' THEN t END,CASE WHEN %s='CANCELLED' THEN t END,1,gen_random_uuid()::text,
           'private-route-fixture','private-message-'||gen_random_uuid()::text
       FROM (SELECT clock_timestamp() AS t) stamp CROSS JOIN generate_series(1,%s) RETURNING notification_id""",
       org,channel,status,status,status,status,count)]


def token(f,*,actor=None,**limits):
    holder=ManualFixture.__new__(ManualFixture)
    holder.f,holder.actor,holder.issuer=f,actor or f.subject.user_id,AdminTokens(f.clients["signing_key"])
    return holder.session(**limits)[1]


def verify_history(port,admin):
    SERVICE_LOGINS["notify_history"]="fa_step43_notify_history"
    with api_fixture(port,admin) as f:
        service,_=start(f,run_notification_service,(worker_options(port,"notify_history","112"),"notify_history"))
        intended=seed(f,f.org,"EMAIL","SENT",51)
        seed(f,f.org,"WHATSAPP","SENT")
        for state in ("DELIVERED","FAILED","CANCELLED"):
            seed(f,f.org,"EMAIL",state)
        seed(f,f.foreign.organization_id,"EMAIL","SENT",2)
        primary=token(f)
        def read_count():
            return rows(f,"""SELECT count(*) AS n FROM faceaccess.audit_log
                WHERE organization_id=%s AND action='notification_history_read'""",f.org)[0]["n"]

        with tls_server(partial(create_administrator_app,**f.clients,notification_history=service),f.root) as (origin,ctx):
            def read(expected=200,bearer=primary,**body):
                result,_=post(origin,ctx,"notifications/list",{"organization":f.org,**body},token=bearer,status=expected)
                if expected!=200:
                    require("items" not in result and "next_cursor" not in result,"Denied read returned history or cursor")
                return result
            filters=dict(channel="EMAIL",status="SENT")
            initial=read_count()
            first=read(**filters)
            require([r["notification_id"] for r in first["items"]]==intended[:0:-1] and first["next_cursor"]
                    and all(set(r)==set(HistoryRow.model_fields) for r in first["items"]),"First filtered page differed")
            new,=seed(f,f.org,"EMAIL","SENT")
            cursor=first["next_cursor"]
            second=read(after=cursor,**filters)
            require([r["notification_id"] for r in second["items"]]==intended[:1] and second["next_cursor"] is None
                    and read(**filters)["items"][0]["notification_id"]==new and read_count()==initial+3,
                    "Cursor continuity, newer row visibility or protected receipts differed")
            read(403,after=cursor,channel="WHATSAPP",status="SENT")
            read(403,bearer=token(f),after=cursor,**filters)
            other,=rows(f,"""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
                VALUES(%s,%s,'Synthetic','Reader','history-secondary',clock_timestamp()) RETURNING user_id""",
                f.org,f.roles["Administrator"])
            read(403,bearer=token(f,actor=other["user_id"]),after=cursor,**filters)
            read(403,organization=f.foreign.organization_id,after=cursor,**filters)
            read(403,bearer=token(f,age=301),**filters)
            read(403,bearer=token(f,idle=-1),**filters)
            read(403,bearer=None,**filters)
            read(422,channel="UNSUPPORTED")
            require(len(read()["items"])==50,"Omitted filters failed")
            before=read_count()
            with audit_failure(f.observer,"notification_history_read"):
                read(503,**filters)
            require(read_count()==before,"Audit failure persisted a protected receipt")
        with api_fixture(port,admin) as other_tenant:
            foreign_token=token(other_tenant)
            with tls_server(partial(create_administrator_app,**other_tenant.clients,notification_history=service),
                            other_tenant.root) as (origin,ctx):
                denied,_=post(origin,ctx,"notifications/list",{"organization":other_tenant.org,"after":cursor,**filters},
                              token=foreign_token,status=403)
                require("next_cursor" not in denied,"Another tenant reused the cursor")
        browser(f,112,clients=f.clients|{"notification_history":service},
                scenario={"sent_total":52,"newest":new,"oldest":intended[0]})
        f.observer.execute("""DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s
            AND capability_code='view_notification_history'""",(f.org,f.roles["Administrator"]))
        with tls_server(partial(create_administrator_app,**f.clients,notification_history=service),f.root) as (origin,ctx):
            post(origin,ctx,"notifications/list",{"organization":f.org},token=primary,status=403)
    print("112 passed: browser/API parity, filter and cursor binding, live authorization and audit rollback",flush=True)
