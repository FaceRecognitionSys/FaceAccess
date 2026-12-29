"""Feed the native bench load from the existing QEMU sample stream."""
from ctypes import CDLL, c_int
import os
from pathlib import Path
import sys
from uuid import UUID

from activation_concurrency import require
from biometric_management_smoke import rows


class Load:
    def __init__(self, exchange, position):
        self.exchange = exchange
        self.library = CDLL(os.environ["FACEACCESS_QEMU_LOAD"])
        self.library.load_init.restype = self.library.load_sense.restype = None
        self.library.load_init(position)
        self.position = position
        self.time = -20

    def tick(self, command=0, command_id=None, *, reset=False, cutoff=True,
             clear=2, valid=True, conflict=False, age=0, link=True, passage=False, release=False):
        self.time += 20
        ends = (c_int * 2)()
        self.library.load_sense(ends)
        if conflict:
            ends[0] = ends[1] = 1
        ticks = [self.time,self.time-age,clear,int(valid),*ends,int(cutoff),int(passage),
                 int(release),command,int(link),int(reset)]
        result = self.exchange(ticks,command_id)
        self.position = self.library.load_apply((c_int * 12)(*ticks),(c_int * 5)(*result))
        return result


def reconcile(f,controller,point,expected):
    receipts = rows(f, """SELECT g.command_id, g.status, e.event_type, e.event_id, s.request_id,
        r.metadata, a.audit_log_id<s.audit_log_id AND s.audit_log_id<r.audit_log_id AS ordered
        FROM faceaccess.gate_command g
        JOIN faceaccess.gate_event e USING (organization_id,gate_command_id,device_id,access_point_id)
        JOIN faceaccess.audit_log a ON a.organization_id=g.organization_id AND a.target_id=g.gate_command_id
            AND a.action='step63_manual_ack'
        JOIN faceaccess.audit_log s ON s.organization_id=g.organization_id AND s.target_id=g.gate_command_id
            AND s.action='step64_simulation_start'
        JOIN faceaccess.audit_log r ON r.organization_id=g.organization_id AND r.target_id=g.gate_command_id
            AND r.action='step64_simulation_result' AND r.request_id=g.command_id
        WHERE g.organization_id=%s AND g.device_id=%s AND g.access_point_id=%s AND e.provenance='SIMULATED'
        ORDER BY e.gate_event_id""",f.org,controller,point)
    require(len(receipts)==len(expected),"Receipt count")
    for row,(fields,event,status) in zip(receipts,expected):
        require(row==dict(command_id=UUID(fields["command_id"]),status=status,event_type=event,
                          event_id=UUID(fields["event_id"]),request_id=UUID(fields["start_id"]),ordered=True,
                          metadata={k:fields[k] for k in ("event_id","start_id","result")}),"Receipt mismatch")
    require(len(rows(f,"SELECT 1 FROM faceaccess.gate_event WHERE organization_id=%s",f.org))==len(expected),
            "Unattributed gate event")


def verify(f,controller,point,exchange,manual,start,finish,host,restart):
    expected = []

    def begin(operation):
        command = manual(operation)
        return command,start(command,operation)

    def report(receipt,result,event,status):
        fields = finish(*receipt,result,status)
        expected.append((fields,event,status))

    if os.environ["FACEACCESS_TEST_PROFILE"] == "143":
        interruptions(exchange,begin,report,host,restart)
        reconcile(f,controller,point,expected)
        print("143 passed: link loss, power fault, QEMU restart, stale denial, fresh reset and travel",flush=True)
        return
    if os.environ["FACEACCESS_TEST_PROFILE"] == "141":
        closing(f,exchange,begin,manual,host,finish,expected)
        reconcile(f,controller,point,expected)
        print("141 passed: lost CLOSE ack, obstacle priority at link loss, reconnect, explicit recovery",flush=True)
        return

    load = Load(exchange,0)
    require(load.tick()[:2]==[0,0] and load.tick(reset=True)[:2]==[1,0],"Load startup")
    for direction,operation,positions,state in ((1,"OPEN",(1,2,3,4),2),(2,"CLOSE",(3,2,1,0),1)):
        receipt = begin(operation)
        for i,position in enumerate(positions):
            result = load.tick(direction,receipt[0]) if not i else load.tick()
            require(result[1]==direction and result[2]==0 and load.position==position,"False endpoint")
        require(load.tick()[:3]==[state,0,direction+1],"Missing completion")
        name = "OPENED" if direction==1 else "CLOSED"
        report(receipt,name,"GATE_"+name,"COMPLETED")
    receipt = begin("OPEN")
    require(load.tick(1,receipt[0])[1]==1 and load.tick()[1]==1,"Interrupted travel")
    require(load.tick(cutoff=False)[:3]==[6,0,6] and load.position==2,"Cutoff did not inhibit load")
    require(load.tick()[:2]==[6,0] and load.position==2,"Unexpected restart")
    report(receipt,"FAULT","GATE_FAULT","FAILED")
    reconcile(f,controller,point,expected)
    print("139 passed: four-tick travel both ways, midpoint cutoff, three ordered outcomes",flush=True)


def closing(f,exchange,begin,manual,host,finish,expected):
    load = Load(exchange,4)
    require(load.tick()[:2]==[0,0] and load.tick(reset=True)[:2]==[2,0],"Open endpoint")
    active = begin("CLOSE")
    require(load.tick(2,active[0])[1]==2 and load.tick()[1]==2 and load.position==2,"Closing")
    lost = manual("CLOSE")
    require(host.call("start",command_id=lost)["http"]==503,"Missing acknowledgement loss")
    require(host.call("disconnect"),"Connection loss")
    require(load.tick(link=False,clear=1)[:3]==[5,0,5] and load.position==2,
            "Link loss superseded obstruction")
    require(host.call("start",command_id=lost)["http"]==403,"Lost acknowledgement restarted")
    require(load.tick()[:2]==[5,0] and load.tick(reset=True)[:2]==[5,0] and load.position==2,
            "Reconnect or reset in transit restarted movement")
    fields = finish(*active,"OBSTACLE","FAILED",lose_reply=True)
    expected.append((fields,"OBSTACLE_DETECTED","FAILED"))
    timeline = rows(f, """SELECT g.command_id,a.action FROM faceaccess.gate_command g
        JOIN faceaccess.audit_log a ON a.organization_id=g.organization_id AND a.target_id=g.gate_command_id
        WHERE g.organization_id=%s AND a.action IN
        ('step63_manual_ack','step64_simulation_start','step64_simulation_result')
        ORDER BY a.audit_log_id""",f.org)
    require([(str(r["command_id"]),r["action"]) for r in timeline]==[
        (active[0],"step63_manual_ack"),(active[0],"step64_simulation_start"),
        (lost,"step63_manual_ack"),(active[0],"step64_simulation_result")],"Uncertain CLOSE order")
    require(rows(f,"SELECT status FROM faceaccess.gate_command WHERE organization_id=%s AND command_id=%s",
                 f.org,UUID(lost))==[{"status":"ACKNOWLEDGED"}],"Uncertain acknowledgement overwritten")
    # Explicitly reposition only the stopped test rig. No automatic homing.
    load.library.load_init(4)
    require(load.tick()[:2]==[5,0] and load.tick(reset=True)[:2]==[2,0],"Deliberate recovery")
    fresh = begin("CLOSE")
    require(load.tick(2,fresh[0])[1]==2,"Fresh CLOSE failed")
    for _ in range(3):
        require(load.tick()[1]==2,"Lost fresh travel")
    require(load.tick()[:3]==[1,0,3] and load.position==0,"Unproved closure")
    expected.append((finish(*fresh,"CLOSED","COMPLETED"),"GATE_CLOSED","COMPLETED"))


def interruptions(exchange,begin,report,host,restart):
    load = Load(exchange,0)
    require(load.tick()[:2]==[0,0] and load.tick(reset=True)[:2]==[1,0],"Unqualified boot")
    interrupted = begin("OPEN")
    require(load.tick(1,interrupted[0])[1]==1 and load.tick()[1]==1 and load.position==2,"Missing travel")
    require(host.call("disconnect"),"Disconnect failed")
    require(load.tick(link=False)[:3]==[5,0,4] and load.tick()[:2]==[5,0] and load.position==2,
            "Link recovery restarted load")
    require(host.call("start",command_id=interrupted[0])["http"]==403,"Reconnected start replay")
    report(interrupted,"STOPPED","GATE_STOPPED","FAILED")

    load.library.load_init(4)
    require(load.tick()[:2]==[5,0] and load.tick(reset=True)[:2]==[2,0],"Recovery without endpoint")
    power = begin("CLOSE")
    require(load.tick(2,power[0])[1]==2 and load.tick()[1]==2 and load.position==2,"No power-loss travel")
    # The existing sample validity bit drops both simulated power and beam proof.
    require(load.tick(valid=False)[:3]==[6,0,6] and load.position==2,"Power failure did not inhibit")
    report(power,"FAULT","GATE_FAULT","FAILED")
    host = restart()
    load.time = -20  # keep the same physical-position fixture across the new process
    require(load.tick()[:2]==[0,0] and load.tick(reset=True)[:2]==[0,0] and load.position==2,
            "Reboot homed or reset mid-travel")
    require(host.call("sample",ticks=[40,40,2,1,0,0,1,0,0,2,1,0],command_id=power[0],
                      start_id=power[1]) is None and host.call("start",command_id=power[0])["http"]==403,
            "Previous process receipt reused")
    load.library.load_init(4)
    require(load.tick(clear=1)[:2]==[0,0],"Endpoint alone reset")
    require(load.tick(reset=True)[:2]==[0,0] and load.tick(reset=True)[:2]==[0,0],
            "Premature or held reset accepted")
    require(load.tick()[:2]==[0,0] and load.tick(reset=True)[:2]==[2,0]
            and load.tick()[:2]==[2,0] and load.position==4,"Reset initiated motion")
    fresh = begin("CLOSE")
    require(load.tick(2,fresh[0])[1]==2,"Fresh close refused")
    for _ in range(3):
        require(load.tick()[1]==2,"Fresh travel interrupted")
    require(load.tick()[:3]==[1,0,3] and load.position==0,"No fresh endpoint")
    report(fresh,"CLOSED","GATE_CLOSED","COMPLETED")


def obstacles(load):
    for fault in (dict(clear=1), dict(clear=0), dict(valid=False), dict(conflict=True), dict(age=101)):
        # Reposition only the stopped test load. Keep the same controller and clock.
        load.library.load_init(4)
        for _ in range(4):
            require(load.tick(link=False)[1]==0,"Recovery moved before reset")
        require(load.tick(reset=True,link=False)[:2]==[2,0],"Unproved open origin")
        require(load.tick(passage=True,link=False)[1]==2 and load.tick(link=False)[1]==2
                and load.position==2,"Offline load did not reach midpoint")
        expected = [5,0,5] if fault==dict(clear=1) else [6,0,6]
        require(load.tick(link=False,**fault)[:3]==expected and load.position==2,"Hazard overrun")
        for link in (False,True,True):
            require(load.tick(link=link,passage=True)[:2]==expected[:2] and load.position==2,
                    "Clear or restored link restarted travel")
    print("140 passed: five offline closing hazards, midpoint hold through reconnect",flush=True)


def emergency(load):
    # Local input only on the private bench. No receipt bypass in the TLS host.
    require(load.tick(link=False,release=True)==[0,0,0,0,1],"Boot release")
    for stop,release,valid in ((3,False,True),(0,True,True),(3,True,True),(3,True,False)):
        load.library.load_init(4)
        require(load.tick(link=False)[1]==0 and load.tick(reset=True,link=False)[:2]==[2,0],
                "Unavailable offline reset")
        require(load.tick(passage=True,link=False)[1]==2 and load.tick(link=False)[1]==2
                and load.position==2,"No local closing travel")
        observed = load.tick(stop,link=False,release=release,clear=1,valid=valid)
        state = 5 if valid else 6
        require(observed==[state,0,4 if valid else 6,4 if stop else 0,int(release)]
                and load.position==2,"Local safety priority")
        for command in (1,2):
            require(load.tick(command,link=True) == [state,0,0,8,0] and load.position==2,
                    "Remote intent defeated local inhibition")
        require(load.tick(link=False,release=True)==[state,0,0,0,1] and load.position==2,
                "Release indication lost")
    print("142 passed: inhibited release and four offline priority traces, eight intents denied",flush=True)


if __name__ == "__main__":
    from firmware.esp32.qemu_cycle import emulated
    with emulated(Path(os.environ["FACEACCESS_QEMU_BUILD"]),sys.argv[1]) as console:
        scenario = {"140":obstacles, "142":emergency}[os.environ["FACEACCESS_TEST_PROFILE"]]
        scenario(Load(lambda ticks,_: console.sample(ticks),4))
