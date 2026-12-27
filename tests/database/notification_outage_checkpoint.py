"""Browser-to-queue evidence with one failed channel and an explicit opt-out."""

from threading import Event, Thread

from activation_concurrency import connect,require
from biometric_management_smoke import rows
from local_demo import application
from local_demo_acceptance import demo_browser,verified_preferences


def verify_notification_outage(port,admin):
    with application(port,admin) as (f,listeners,state):
        verified_preferences(listeners,state)
        state["whatsapp"].status=429
        stop=Event()
        recovered=[]
        def recover():
            with connect(port,admin,"outage113_observer",autocommit=True) as conn:
                while not stop.wait(.05):
                    row=conn.execute("""SELECT opt_out_at FROM faceaccess.notification_preference
                        WHERE organization_id=%s AND user_id=%s AND channel='WHATSAPP'
                        AND event_type='ACCESS_GRANTED' AND consent_revision=2 AND NOT is_enabled""",
                        (f.org,state["user"])).fetchone()
                    if row:
                        state["whatsapp"].status=200
                        recovered.append(conn.execute("SELECT clock_timestamp() AS moment").fetchone()["moment"])
                        return
        replacement=Thread(target=recover)
        replacement.start()
        try:
            display=demo_browser(f,listeners,state,113)
        finally:
            stop.set()
            replacement.join(5)
        require(not replacement.is_alive() and len(recovered)==1 and not state["errors"].is_set(),
                "Outage fixture did not recover")
        decisions=rows(f,"""SELECT access_log_id,result,authentication_method,occurred_at FROM faceaccess.access_log
            WHERE organization_id=%s ORDER BY access_log_id""",f.org)
        require([(item["result"],item["authentication_method"]) for item in decisions]
                ==[("GRANTED","FACE"),("GRANTED","PASSWORD")] and decisions[0]["occurred_at"]<recovered[0]<=decisions[1]["occurred_at"],
                "Access authorization did not straddle provider recovery")
        commands=rows(f,"""SELECT gate_command_id,source,status,access_log_id FROM faceaccess.gate_command
            WHERE organization_id=%s""",f.org)
        command,=commands
        require((command["source"],command["status"],command["access_log_id"])
                ==("AUTOMATIC","COMPLETED",decisions[0]["access_log_id"]),"Provider outage interfered with the simulated gate")
        events=rows(f,"""SELECT gate_event_id,event_type,provenance,gate_command_id,occurred_at FROM faceaccess.gate_event
            WHERE organization_id=%s""",f.org)
        event,=events
        require((event["event_type"],event["provenance"],event["gate_command_id"])
                ==("GATE_OPENED","SIMULATED",command["gate_command_id"])
                and event["occurred_at"]<recovered[0],"Simulated outcome did not complete during the outage")
        jobs=rows(f,"""SELECT notification_id,channel,status,access_log_id,attempt_count FROM faceaccess.notification
            WHERE organization_id=%s ORDER BY access_log_id,channel""",f.org)
        require([(item["access_log_id"],item["channel"],item["status"],item["attempt_count"]) for item in jobs]
                ==[(decisions[0]["access_log_id"],"EMAIL","SENT",1),(decisions[0]["access_log_id"],"WHATSAPP","CANCELLED",1),
                   (decisions[1]["access_log_id"],"EMAIL","SENT",1)],"Opt-out or independent delivery differed")
        receipts=rows(f,"""SELECT notification_id,delivery_status FROM faceaccess.notification_delivery_event
            WHERE organization_id=%s ORDER BY notification_id""",f.org)
        require(sorted((item["notification_id"],item["delivery_status"]) for item in receipts)
                == sorted((item["notification_id"],"ACCEPTED") for item in jobs if item["channel"]=="EMAIL")
                and len(state["smtp"].received)==2 and len(state["whatsapp"].calls)==1,
                "Receipts or loopback provider counts disagreed with the committed jobs")
        projections={"access":(decisions,("access_log_id","result","authentication_method")),
                     "commands":(commands,("gate_command_id","source","status")),
                     "events":(events,("gate_event_id","event_type","provenance")),
                     "notifications":(jobs,("notification_id","channel","status"))}
        for name,(items,fields) in projections.items():
            require(sorted(display[name])==sorted([item[field] for field in fields] for item in items),
                    f"Browser and persistent {name} differed")
    print("113 passed: browser opt-out during outage, independent access and simulation, exact notification reconciliation",flush=True)
