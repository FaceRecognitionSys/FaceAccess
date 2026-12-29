"""One-shot synthetic scheduling supervisor. Only the test custodian supplies keys."""
from contextlib import closing
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import sqlite3
import sys
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def verify(path, slot, evidence, key, auth, expected_head):
    msg, signature = evidence
    if not hmac.compare_digest(hmac.digest(auth,msg.encode(),"sha256").hex(),signature):
        raise ValueError("Manifest")
    index,label,size,digest,head = json.loads(msg)
    if not isinstance(head,str) or len(head)!=64 or head!=expected_head:
        raise ValueError("Restriction head")
    if slot!=index or not 28<size<=32*1024*1024+28 or path.stat().st_size!=size:
        raise ValueError("Slot or size")
    body=path.read_bytes()
    if sha256(body).hexdigest()!=digest:
        raise ValueError("Digest")
    AESGCM(key).decrypt(body[:12],body[12:],label.encode())
    return body


def tick(root,slot,evidence,key,auth,head,stop):
    def checkpoint(stage):
        if stop==stage:
            os._exit(71)  # abrupt process loss, including any open transaction
    target=root/"published"/str(slot)
    source=root/"sealed"/str(slot)
    with closing(sqlite3.connect(root/"schedule.db",isolation_level=None,timeout=8)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS runs(slot INTEGER PRIMARY KEY, attempts INTEGER, done INTEGER, evidence TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS alerts(slot INTEGER PRIMARY KEY)")
        latest=db.execute("SELECT max(slot) FROM runs").fetchone()[0]
        if latest is not None and latest>slot:
            return "early"
        saved=json.dumps(evidence)
        db.execute("INSERT OR IGNORE INTO runs VALUES(?,0,0,?)",(slot,saved))
        attempts,done,original=db.execute("SELECT attempts,done,evidence FROM runs WHERE slot=?",(slot,)).fetchone()
        try:
            if original!=saved:
                raise ValueError("Changed evidence")
            if target.exists():
                verify(target,slot,evidence,key,auth,head)
                db.execute("UPDATE runs SET done=1 WHERE slot=?",(slot,))
                db.commit()
                return "verified"
            if done or attempts>=2:
                db.execute("INSERT OR IGNORE INTO alerts VALUES(?)",(slot,))
                db.commit()
                return "held"
            db.execute("UPDATE runs SET attempts=attempts+1 WHERE slot=?",(slot,))
            db.commit()
            checkpoint("reserved")
            # Serialize publication, then fence a starter superseded between commits.
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT max(slot) FROM runs").fetchone()[0]!=slot:
                return "early"
            if db.execute("SELECT attempts FROM runs WHERE slot=?",(slot,)).fetchone()[0]!=attempts+1:
                return "superseded"
            body=verify(source,slot,evidence,key,auth,head)
            stage=root/"published"/(uuid4().hex+".partial")
            with stage.open("xb") as stream:
                stream.write(body[:100])
                checkpoint("writing")
                if stop=="quota":
                    raise OSError("Synthetic quota")
                stream.write(body[100:])
                stream.flush()
                os.fsync(stream.fileno())
            verify(stage,slot,evidence,key,auth,head)
            os.link(stage,target)
            checkpoint("linked")
            verify(target,slot,evidence,key,auth,head)
            db.execute("UPDATE runs SET done=1 WHERE slot=?",(slot,))
            checkpoint("confirming")
            db.commit()
            return "published"
        except (ValueError,InvalidTag,OSError):
            if attempts>=1 or target.exists():
                db.execute("INSERT OR IGNORE INTO alerts VALUES(?)",(slot,))
            db.commit()
            return "failed"


if __name__=="__main__":
    # No keys in argv, environment, ledger or files.
    slot,evidence,key,auth,head,stop=json.loads(sys.stdin.buffer.read(4096))
    print(tick(Path.cwd(),slot,evidence,bytes.fromhex(key),bytes.fromhex(auth),head,stop))
