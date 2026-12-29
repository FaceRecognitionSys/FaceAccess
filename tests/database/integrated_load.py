"""Feed the native bench load from the existing QEMU sample stream."""
from ctypes import CDLL, c_int
import os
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

    def tick(self, command=0, command_id=None, *, reset=False, cutoff=True):
        self.time += 20
        ends = (c_int * 2)()
        self.library.load_sense(ends)
        ticks = [self.time,self.time,2,1,*ends,int(cutoff),0,0,command,1,int(reset)]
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


def verify(f,controller,point,exchange,manual,start,finish,host):
    expected = []

    def begin(operation):
        command = manual(operation)
        return command,start(command,operation)

    def report(receipt,result,event,status):
        fields = finish(*receipt,result,status)
        expected.append((fields,event,status))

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
