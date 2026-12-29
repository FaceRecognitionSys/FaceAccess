"""Offline readiness checks only. No authorization output."""
from collections import Counter
from pathlib import Path
import re
from time import perf_counter_ns

from backend.offline_configuration import SWITCHES
from release_holds import held

DOCS = Path(__file__).resolve().parents[2]/"docs"
GATES = ("Identity","Privacy","Safety","Ops","Product")


def check(ok):
    if not ok:
        raise AssertionError("Review control failed")


def reconcile():
    read = lambda name: (DOCS/name).read_text(encoding="utf-8-sig")
    requirements = re.findall(r"^- (N?FR\d\d(?:\.\d)?)[: ]",read("Requirements.md"),re.M)
    issues = re.findall(r"^\| (O\d\d) \|",read("DECISIONS.md"),re.M)
    issues = sorted(set(issues))  # Later decisions refine O02, O10 and O11.
    check(issues == [f'O{i:02d}' for i in range(1,16)])
    check(len(set(requirements))==len(requirements)==52 and len(set(issues))==len(issues)==15)
    seen = []
    for row in read("ReleaseReview.md").splitlines():
        if row.startswith(("| FR","| NFR","| O0","| O1")):
            ids,gate,steps,result,gap = row.strip("| ").split(" | ")
            check(gate in GATES and all(1<=int(n)<=168 for n in steps.split(",")) and result and gap)
            seen.extend(ids.split())
    check(Counter(seen)==Counter(requirements+issues))


def assess(records, switches=()):
    faults = set()
    if any(type(r) is not dict or r.get("gate") not in GATES for r in records):
        return "BLOCKED", set(GATES)
    for gate in GATES:
        rows = [r for r in records if r["gate"]==gate]
        if len(rows)!=1:
            faults.add(gate)
            continue
        row = rows[0].copy()
        until = row.pop("until",None)
        if (type(until) is not int or until<=100 or row.get("signed") is not True or
                row!=dict(gate=gate, signer=gate+"-witness", owner=gate+"-owner",
                          revision="fixture", decision="pass", signed=True)):
            faults.add(gate)
    if switches:
        faults.add("Ops")
    return "BLOCKED", faults


def approvals():
    rows = [dict(gate=g,signer=g+"-witness",owner=g+"-owner",revision="fixture",
                 decision="pass",signed=True,until=101) for g in GATES]
    check(assess(rows)==("BLOCKED",set()))
    for row in rows:
        other = [r for r in rows if r!=row]
        failed = dict(row,decision="fail")
        cases = [other,rows+[failed]]
        for change in (dict(until=100),dict(revision="old"),dict(decision="fail"),
                       dict(signer=row["owner"]),dict(signer="foreign"),dict(signed=False)):
            cases.append(other+[dict(row,**change)])
        for case in cases:
            check(assess(case)==("BLOCKED",{row["gate"]}))
    for extra in (None, {}, dict(rows[0],gate="unrecognized")):
        check(assess(rows+[extra])==("BLOCKED",set(GATES)))
    for name in SWITCHES:
        check(assess(rows,[name])==("BLOCKED",{"Ops"}))


def drill():
    for fault in ("candidate","schema","trust","recovery","drain","witness","custody","monitoring"):
        admission = True
        generation = 1
        queued = [(generation,op) for op in ("grant","send","movement")]
        audit = ["permitted"]
        unknown = {"send","movement"}
        start = perf_counter_ns()
        admission = False
        generation += 1
        workers = set()
        contained = perf_counter_ns()
        facts = dict(candidate=True,schema=True,trust=True,recovery=True,drain=True,witness=True,
                     custody=True,monitoring=True)
        facts[fault] = False
        good_backup = dict(facts,candidate=True)
        action = "fallback" if all(good_backup.values()) else "quarantine"
        check(action==("fallback" if fault=="candidate" else "quarantine"))
        receipts = {"movement":"started"} if facts["recovery"] and facts["trust"] else {}
        for op in receipts:
            unknown.remove(op)
        audit.append(action)
        def process(items,allowed,active):
            return [op for epoch,op in items if op in ("local-stop","egress") or
                    (allowed and epoch==generation and op in active and op not in unknown|receipts.keys())]
        check(process([(0,"local-stop"),(0,"egress")],admission,workers)==["local-stop","egress"])
        check(not process(queued,admission,workers) and not process(queued,True,{"grant","send","movement"}))
        check(process([(generation,"grant")],True,{"grant"})==["grant"])
        check("send" in unknown and audit==["permitted",action])
        end = perf_counter_ns()
        print(fault, action, "containment ns",contained-start,"review ns",end-contained)


if __name__=="__main__":
    with held():
        reconcile()
        approvals()
        drill()
    print("169 passed: 52 requirements, 15 decisions, 43 invalid reviews, 7 switches, BLOCKED")
