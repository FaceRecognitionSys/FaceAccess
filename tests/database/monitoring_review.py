"""Step 167. Private synthetic observations. Never used by access control."""
from collections import deque
from datetime import datetime, timedelta, timezone
import json
import os
import time
from types import SimpleNamespace
from uuid import uuid4

from activation_concurrency import require
from backend.controller_diagnostics import BUFFER_LIMIT, MAX_ATTEMPTS
from backend.gate_simulation import GateSimulation
from backend.offline_configuration import ALERTS
from mixed_load_acceptance import usage
from release_holds import held

OWNERS = {name:"operations" for name in ALERTS}
OWNERS.update(authentication="security", uncertain_delivery="messaging", safety="safety engineering")
METRICS = ("cpu_ms","working_kib","wait_ms","latency_ms","depth","oldest_s","uncertain","backup_s","faults")
UTC = datetime(2026,1,1,tzinfo=timezone.utc)


class Health:
    def __init__(self):
        self.pending = self.last_good = None
        self.due = self.last = 0
        self.serial = 0
        self.status = "unknown"

    def read(self, ms):
        if ms < self.last:
            self.pending = self.last_good = None
            self.status = "unknown"
            self.due = ms+5000
        self.last = ms
        if self.pending and ms >= self.pending[1]+1000:
            self.pending = None
            self.status = "timeout"
        if self.last_good is not None and ms >= self.last_good+15000:
            self.status = "unknown"
        return self.status

    def start(self, ms):
        self.read(ms)
        if self.pending or ms < self.due:
            return None
        self.serial += 1
        self.pending = (self.serial,ms)
        self.due = ms+5000
        return self.serial

    def finish(self, ms, serial, ok):
        self.read(ms)
        if not self.pending or self.pending[0]!=serial:
            return False
        self.pending = None
        self.status = "healthy" if ok is True else "degraded"
        if ok is True:
            self.last_good = ms
        return True


class Monitor:
    def __init__(self):
        self.records = deque(maxlen=64)
        self.dropped = self.sent = self.alert_loss = 0
        self.active = set()
        self.trial = uuid4().hex

    def observe(self, ms, kind, metrics, **ignored):
        if len(self.records)==64:
            self.dropped += 1
            return
        valid = type(kind) is str and kind in OWNERS
        fields = {k:v for k in METRICS if type(v:=metrics.get(k)) is int and 0<=v<=2**53}
        record = dict(interval=(UTC+timedelta(milliseconds=ms)).isoformat(),component="rehearsal",
                      error=kind if valid else "invalid",severity="warning",trial=self.trial,counts=fields)
        if ignored.get("reason") in ("clear","drain","witness","hold"):
            record["reason"] = ignored["reason"]
        data = json.dumps(record,separators=(",",":")).encode()
        require(len(data)<=1024, "Oversize")
        self.records.append((ms,data))

    def drain(self, ms, sink):
        while self.records:
            at, data = self.records[0]
            if not sink(data,ms-at):
                break
            self.records.popleft()
            self.sent += 1

    def restriction(self, ms, source, status, sink):
        # One monitor per independent review. No identifiers, text or authority.
        kind, good = {"drain": ("uncertain_delivery", ("ACTIVE","SUSPENDED","DELETED")),
                      "restore": ("recovery", ("compared-only",))}[source]
        failed = type(status) is not str or status not in good
        reason = ("clear" if not failed else "drain" if source=="drain" else
                  "witness" if status=="missing-or-stale" else "hold")
        self.observe(ms, kind, {"faults":int(failed)}, reason=reason)
        self.alert(kind, failed, sink, scope=source)

    def alert(self, kind, failed, sink, *, scope=None):
        key = (kind,scope)
        if kind not in OWNERS or failed == (key in self.active):
            return
        if failed:
            self.active.add(key)
        else:
            self.active.remove(key)
        event = (OWNERS[kind],kind,"open" if failed else "recovered")
        try:
            sent = sink(event if scope is None else (*event,scope))
        except Exception:
            sent = False
        if not sent:
            self.alert_loss += 1


def probes():
    for component in ("authentication","database","notifications","worker"):
        p = Health()
        serial = p.start(0)
        require(p.start(1) is None and p.read(999)=="unknown","Concurrent probe")
        require(p.finish(999,serial,True) and p.start(4999) is None,"Cadence")
        running = p.start(5000)
        require(running and p.read(5999)=="healthy" and p.read(6000)=="timeout","Timeout")
        require(not p.finish(6000,running,True),"Late reply")
        require(p.finish(10001,p.start(10000),False) and p.read(10002)=="degraded","Death")
        require(p.finish(15000,p.start(15000),True) and p.read(29999)=="healthy","Restart")
        require(p.read(30000)=="unknown","Stale proof")
        old = p.start(30000)
        require(p.read(200)=="unknown" and not p.finish(201,old,True),"Clock regression")
        require(p.finish(5200,p.start(5200),True) and p.read(5200)=="healthy","Fresh proof")


def alerts(monitor):
    events = []
    def sink(event):
        events.append(event)
        return True
    for kind in ALERTS:
        for failed in (False,True,True,False,False):
            monitor.alert(kind,failed,sink)
    require(len(events)==14 and len(set(events))==14 and not monitor.active,"Alert duplication")
    require([e[0] for e in events[::2]] == ["security","operations","operations","operations",
                                          "messaging","operations","safety engineering"],"Routing")
    for value in (59,60,61,0):
        monitor.alert("recovery",value>=60,sink)
    for status in ("restore_failed","restore_failed","verified"):
        monitor.alert("recovery",status!="verified",sink)
    require(len(events)==18,"Missing recovery alerts")
    for failed in (True,True,False):
        monitor.alert("dependency",failed,lambda _:False)
    require(monitor.alert_loss==2 and not monitor.active,"Sink loss")
    return events


def restrictions():
    from restriction_ledger import discrepancy
    m = Monitor()
    events = []
    def sink(event):
        events.append(event)
        raise OSError("private-canary")
    missing = discrepancy(None,None,None,None)
    for i in range(500):
        m.restriction(i,"drain","DRAINING",sink)
        m.restriction(i,"restore",(missing,"approval-hold","lifecycle-hold","private-canary")[i%4],sink)
    require(len(m.records)==64 and m.dropped==936 and len(events)==m.alert_loss==2, "Restriction flood")
    require({json.loads(data)["reason"] for _,data in m.records}=={"witness","hold","drain"},
            "Restriction categories")
    for source,status in (("drain","SUSPENDED"),("restore","compared-only")):
        m.restriction(501,source,status,sink)
    require(not m.active and len(events)==m.alert_loss==4 and
            "private-canary" not in repr((events,m.records)), "Restriction leak or duplicate")
    print("167 restrictions: 1000 observations, 936 drops, 2 opens, 2 recoveries, 4 sink errors")


def independent():
    class Authority:
        available = True
        calls = 0
        def call(self, *args):
            self.calls += 1
            return dict(operation="OPEN",remaining_us=500000) if self.available else None
    authority = Authority()
    now = [0.]
    gate = GateSimulation(authority,SimpleNamespace(organization=1,device=2,fingerprint="00"*32,
                                                    expires=UTC+timedelta(days=1)),lambda:now[0])
    require(gate.begin(uuid4())[0],"Independent control")
    now[0] = .21
    require(gate.advance()[0].result=="OPENED","Permitted simulation")
    gate.obstacle(False)
    gate.passage()
    gate.obstacle(True)
    require(gate.state=="STOPPED","Stalled sink interrupted local protection")
    authority.available = False
    require(not gate.begin(uuid4())[0] and authority.calls==2,"Unavailable authority")


def run():
    probes()
    restrictions()
    monitor = Monitor()
    events = alerts(monitor)
    canaries = ["identifier-X","private@example.invalid","credential-X","token-X","embedding-X","line\nforged"]
    cpu, memory = usage(os.getpid())
    start = time.perf_counter()
    for i in range(1000):
        values = dict(zip(METRICS,[int(cpu*1000),memory//1024,7,13,i,4,1,60,1]))
        values.update({v:v for v in canaries})
        values["backup_s"] = canaries[i] if i<len(canaries) else 60
        monitor.observe(i,canaries[i] if i<len(canaries) else ALERTS[i%7],values,detail=canaries)
        monitor.drain(i,lambda *_:False)
    elapsed = time.perf_counter()-start
    end, rss = usage(os.getpid())
    require(len(monitor.records)==64 and monitor.dropped==936 and monitor.sent==0,"Buffer bound")
    require(BUFFER_LIMIT==8 and MAX_ATTEMPTS==3,"Controller budget")
    independent()
    sent = []
    def collect(data,lag):
        sent.append((data,lag))
        return True
    monitor.drain(1000,collect)
    require(monitor.sent+monitor.dropped+len(monitor.records)==1000 and monitor.sent==64,"Accounting")
    for i,(data,_) in enumerate(sent):
        row = json.loads(data)
        expected = set(METRICS)-({"backup_s"} if i<len(canaries) else set())
        require(set(row["counts"])==expected and (i>=len(canaries) or row["error"]=="invalid"),"Metric set")
    require(all(v not in repr(events) and all(v not in data.decode() for data,_ in sent)
                for v in canaries+["forged"]),"Disclosure")
    print("167 passed: 7 routes, 1000 observations, 64 sent, 936 dropped, loss 2, peak bytes",
          max(len(data) for data,_ in sent),"max injected lag ms",max(lag for _,lag in sent),
          "wall ms",round(elapsed*1000,3),"cpu ms",round((end-cpu)*1000,3),"RSS delta",rss-memory)


if __name__ == "__main__":
    with held():
        run()
