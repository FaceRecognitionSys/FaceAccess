"""Step 166. One synthetic source, injected UTC, no persistent timer or prune operation."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from threading import Barrier, Lock
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import DATABASE, require
from restore_acceptance import HOST, MAX, inventory, tool, unseal

DAY = timedelta(days=1)
TICK = timedelta(microseconds=1)
FIRST = datetime(2026, 1, 1, 2, tzinfo=timezone.utc)


def retention(verified, held, reviewed, policy):
    if policy != "keep-two" or not all(verified.values()):
        return []
    return sorted((set(sorted(verified)[:-2]) & reviewed) - held)


class Ledger:
    """Independent recovery supervisor outlives disposable scheduler instances."""
    def __init__(self, root):
        self.root = root
        root.mkdir()
        self.lock = Lock()
        self.latest = -1
        self.missed = []
        self.keys, self.trusted, self.attempts, self.events = {}, {}, {}, {}
        self.complete = set()

    def read(self, slot):
        label, manifest = self.trusted[slot]
        body = (self.root/str(slot)).read_bytes()
        unseal(self.keys[slot], label, body, manifest)
        return label, body, manifest


class Scheduler:
    def __init__(self, ledger, dump):
        self.state, self.dump = ledger, dump

    def tick(self, now, fault=None):
        slot = (now-FIRST)//DAY
        state = self.state
        with state.lock:
            if slot < 0 or slot < state.latest:
                return "early"
            if slot > state.latest:
                state.missed.extend(range(state.latest+1, slot))
                state.latest = slot
            target = state.root/str(slot)
            try:
                if target.exists():
                    state.read(slot)
                    state.complete.add(slot)
                    return "verified"
                if state.attempts.get(slot,0) >= 2:
                    return "held"
                state.attempts[slot] = state.attempts.get(slot,0)+1
                if fault == "timeout":
                    raise subprocess.TimeoutExpired("pg_dump",60)
                raw = self.dump()
                require(0 < len(raw) <= MAX, "Archive bound")
                key, nonce = os.urandom(32), os.urandom(12)
                label = json.dumps([DATABASE,(FIRST+slot*DAY).isoformat(),uuid4().hex,34,1]).encode()
                body = nonce + AESGCM(key).encrypt(nonce,raw,label)
                manifest = len(body),sha256(body).digest()
                state.keys[slot], state.trusted[slot] = key,(label,manifest)
                stage = state.root/(uuid4().hex+".partial")
                with stage.open("xb") as stream:
                    stream.write(body[:-1] if fault=="interrupted" else body)
                    stream.flush()
                    os.fsync(stream.fileno())
                if fault=="lost_key":
                    del state.keys[slot]
                if fault=="corrupt":
                    stage.write_bytes(body[:-1]+bytes([body[-1]^1]))
                if fault=="swap":
                    label,manifest = state.trusted[0]
                unseal(state.keys[slot],label,stage.read_bytes(),manifest)
                # Same volume, atomic create without replacing any prior publication.
                os.link(stage,target)
                if fault=="crash":
                    return "interrupted_after_link"
                state.read(slot)
                state.complete.add(slot)
                return "published"
            except (OSError, KeyError, InvalidTag, AssertionError, subprocess.TimeoutExpired):
                if state.attempts.get(slot,0)>=2 or target.exists():
                    state.events[slot] = ("recovery","backup_failed")
                return "failed"


def scheduled(folder,f,port,admin,invalidate_after):
    from database_release import guard
    guard(f.root)
    previous = inventory(f.observer)
    def dump():
        return tool(folder,"pg_dump","-h",HOST,"-p",str(port),"-U",admin,"-w","-Fc",DATABASE)
    ledger = Ledger(f.root/"synthetic-archives")
    job = Scheduler(ledger,dump)
    barrier = Barrier(2)
    def compete():
        barrier.wait(5)
        return Scheduler(ledger,dump).tick(FIRST)
    require(job.tick(FIRST-TICK)=="early","Early slot")
    with ThreadPoolExecutor(2) as pool:
        jobs = [pool.submit(compete) for _ in range(2)]
        require(sorted(j.result() for j in jobs)==["published","verified"],"Competing publishers")
    require(job.tick(FIRST+TICK)=="verified" and job.tick(FIRST+DAY-TICK)=="verified","Duplicate")
    # Slot one was missed. First post-deadline tick publishes it once.
    require(job.tick(FIRST+DAY+TICK)=="published","Catch-up")
    require(job.tick(FIRST+DAY)=="verified" and job.tick(FIRST)=="early","Clock regression")
    require(job.tick(FIRST+2*DAY-TICK)=="verified","Early third")
    require(job.tick(FIRST+2*DAY,"crash")=="interrupted_after_link","Crash point")
    job = Scheduler(ledger,dump)
    require(job.tick(FIRST+2*DAY+TICK)=="verified" and ledger.attempts=={0:1,1:1,2:1},"Restart replay")
    # Slot 2 predates the committed restrictions. Slot 5 must carry their results.
    witness, stale_head = invalidate_after(ledger.trusted[2][1][1])
    current = inventory(f.observer)
    require(previous != current and witness.head != stale_head, "No restriction changes")
    require(job.tick(FIRST+5*DAY+TICK)=="published" and ledger.missed==[3,4],"Older missed slots")
    require(ledger.complete=={0,1,2,5},"Publications")
    original = {i:ledger.read(i) for i in ledger.complete}
    # Exercise failure paths on the same bounded synthetic archive, without ten more dumps.
    rehearsal = Scheduler(ledger,lambda:unseal(ledger.keys[5],*original[5]))
    for slot,fault in enumerate(("timeout","lost_key","interrupted","corrupt","swap"),6):
        outcomes=[rehearsal.tick(FIRST+slot*DAY,fault) for _ in range(3)]
        require(outcomes==["failed","failed","held"] and ledger.attempts[slot]==2,"Retry policy")
    require(len(ledger.events)==5 and all(v==("recovery","backup_failed") for v in ledger.events.values()),
            "Failure alert count")
    require({p.name for p in ledger.root.iterdir() if p.suffix!=".partial"}=={"0","1","2","5"}
            and all(ledger.read(i)==original[i] for i in original)
            and all(not p.read_bytes().startswith(b"PGDMP") for p in ledger.root.iterdir()),"Archive integrity")
    verified = dict.fromkeys(ledger.complete,True)
    def dry(policy="keep-two"):
        return retention(verified,{0},set(verified),policy)
    require(dry()==[1] and not dry(None) and not retention(verified,{0},{0},"keep-two"),"Retention")
    verified[5]=False
    require(not dry() and not retention({1:True},set(),{1},"keep-two"),"Frozen retention")
    label,body,manifest = ledger.read(5)
    for bad in (label+b"x",ledger.trusted[0][0]):
        try:
            unseal(ledger.keys[5],bad,body,manifest)
        except InvalidTag:
            continue
        raise AssertionError("Unbound manifest")
    print("166 passed: 3 slots + 1 catch-up, 2 missed, 5 terminal alerts, 4 intact, dry-run [1],",
          len(body),"bytes, simulated age 1 microsecond",flush=True)
    primary,fallback = loss_drill(f,ledger,{2:previous,5:current},witness.head,stale_head)
    return primary,fallback,witness,stale_head

def loss_drill(f, ledger, inventories, head, stale_head):
    """Restart with only a private directory and an independent ephemeral custodian."""
    import hmac
    import sqlite3
    import sys
    from contextlib import closing
    from backup_supervisor import verify

    root=f.root/"recovery166"
    root.mkdir()
    (root/"sealed").mkdir()
    (root/"published").mkdir()
    auth=os.urandom(32)
    records={}
    for slot in (0,1,2,5):
        label,body,(size,digest)=ledger.read(slot)
        (root/"sealed"/str(slot)).write_bytes(body)
        msg=json.dumps([slot,label.decode(),size,digest.hex(),head])
        records[slot]=(msg,hmac.digest(auth,msg.encode(),"sha256").hex())

    def run(slot,stop=None,key=None,evidence=None):
        raw=json.dumps([slot,evidence or records[slot],(key or ledger.keys[slot]).hex(),auth.hex(),head,stop])
        env={k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT","WINDIR","TEMP","TMP"}}
        task=subprocess.run([sys.executable,"-I","-B",str(Path(__file__).with_name("backup_supervisor.py").resolve())],
                            input=raw.encode(),cwd=root,env=env,stdout=subprocess.PIPE,timeout=15)
        if task.returncode==71:
            return "lost"
        task.check_returncode()
        return task.stdout.decode().strip()

    for slot,stop in zip((0,1,2,5),("reserved","writing","linked","confirming")):
        require(run(slot,stop)=="lost","Fault did not interrupt")
        with ThreadPoolExecutor(2) as pool:
            futures=[pool.submit(run,slot) for _ in range(2)]
            outcomes=sorted(t.result() for t in futures)
        require(outcomes==(["published","verified"] if slot<2 else ["verified","verified"]),"Conflict")
        require(run(slot)=="verified","Duplicate after confirmation")

    def read(slot):
        label,manifest=ledger.trusted[slot]
        path=root/"published"/str(slot)
        body=verify(path,slot,records[slot],ledger.keys[slot],auth,head)
        return (label,body,manifest,inventories[slot]),ledger.keys[slot]

    require(run(2)=="early" and run(5,key=os.urandom(32))=="failed","Regression or wrong key")
    require(run(5,evidence=records[1])=="failed","Substitution")
    primary=read(5)
    path=root/"published"/"5"
    # Damage only the disposable replica. Keep the independently held original intact.
    with path.open("r+b") as stream:
        stream.seek(-1,2)
        stream.write(bytes([primary[0][1][-1]^1]))
    require(run(5)=="failed","Corrupted publication accepted")
    for missing in (None, stale_head):
        try:
            verify(root/"published"/"2",2,records[2],ledger.keys[2],auth,missing)
        except ValueError:
            continue
        raise AssertionError("Missing or superseded recovery head accepted")
    fallback=read(2)
    require(ledger.read(5)[1]==primary[0][1],"Original altered")
    # A separate synthetic quota incident cannot replace an existing archive.
    label,body,(size,digest)=ledger.read(2)
    # Fresh authenticated slot and nonce for the failed attempt.
    key=os.urandom(32)
    nonce=os.urandom(12)
    new_label=json.dumps([DATABASE,(FIRST+6*DAY).isoformat(),uuid4().hex,34,1]).encode()
    sealed=nonce+AESGCM(key).encrypt(nonce,unseal(ledger.keys[2],label,body,(size,digest)),new_label)
    (root/"sealed"/"6").write_bytes(sealed)
    msg=json.dumps([6,new_label.decode(),len(sealed),sha256(sealed).hexdigest(),head])
    records[6]=(msg,hmac.digest(auth,msg.encode(),"sha256").hex())
    require([run(6,"quota",key) for _ in range(3)]==["failed","failed","held"],"Quota")
    with closing(sqlite3.connect(root/"schedule.db")) as db:
        require(db.execute("SELECT * FROM alerts ORDER BY slot").fetchall()==[(5,),(6,)],"Alert deduplication")
        require(db.execute("SELECT slot,attempts FROM runs ORDER BY slot").fetchall()==
                [(0,2),(1,2),(2,1),(5,1),(6,2)],"Unexpected retries")
    require(all(not path.read_bytes().startswith(b"PGDMP") for path in root.rglob("*") if path.is_file()),"Plaintext")
    verified=dict.fromkeys(ledger.complete,True)
    for _ in range(2):
        for age,expected in ((9,[]),(10,[1]),(11,[1])):
            eligible={s for s in verified if age>=s+9}
            require(retention(verified,{0},eligible,"keep-two")==expected,"Dry-run boundary")
        require(not retention(dict(verified)|{5:False},{0},set(verified),"keep-two"),"Pruning during failure")
    print("166 recovery four process losses, eight contenders, two alerts, fallback age 3 simulated days",flush=True)
    return primary,fallback
