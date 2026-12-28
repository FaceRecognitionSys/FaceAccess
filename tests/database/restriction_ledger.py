"""Independent synthetic recovery witness. No service admission or archive credentials."""
import json
from hashlib import sha256
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg import sql
from psycopg.types.json import Jsonb

KEYS = dict(gate_command="gate_command_id", notification="notification_id",
            auth_refresh_token="refresh_token_id",auth_session="session_id",
            permission="permission_id",device="device_id",user_credential="credential_id",
            face_data="face_data_id",biometric_consent="consent_id",
            app_user="user_id",notification_preference="preference_id")


def encode(obj):
    return json.dumps(obj,separators=(",",":"),sort_keys=True).encode()


def digest(row):
    return sha256(encode(row)).hexdigest()


def read(db, org):
    db.execute("SET timezone='UTC'")
    result = {}
    for table,key in KEYS.items():
        for row in db.execute(sql.SQL("SELECT to_jsonb(t) AS v FROM faceaccess.{} t WHERE organization_id=%s")
                              .format(sql.Identifier(table)),(org,)):
            result[table,row["v"][key]]=row["v"]
    return result


class Witness:
    def __init__(self,db,org,archive):
        self.signer=Ed25519PrivateKey.generate()
        self.binding=[uuid4().hex,org,archive.hex(),1,"synthetic-v1"]
        self.events=[]
        self.state=read(db,org)

    def checkpoint(self,db):
        # Single quiescent source. Only record after the protected request commits.
        assert db.autocommit
        current=read(db,self.binding[1])
        for (table,key),before in self.state.items():
            after=current.get((table,key))
            if before==after:
                continue
            if after is None:
                assert table=="face_data"
                patch=None
            else:
                patch={k:v for k,v in after.items() if before[k]!=v}
                assert not any(v is not None and any(s in k for s in ("hash","encrypted","secret","password"))
                               for k,v in patch.items())
            self.events.append([len(self.events)+1,uuid4().hex,table,key,digest(before),patch,digest(after)])
        self.state=current
        self.head=digest([self.binding,self.events])
        self.signature=self.signer.sign(bytes.fromhex(self.head))

    def valid(self,binding,events,signature):
        head=digest([binding,events])
        try:
            self.signer.public_key().verify(signature,bytes.fromhex(head))
        except InvalidSignature:
            return False
        return (head==self.head and binding==self.binding and len(events)>0
                and len({row[1] for row in events})==len(events)
                and all(row[0]==i for i,row in enumerate(events,1)))

    def drill(self,db,connect,archive):
        assert db.info.dbname=="restore_a" and db.info.host=="127.0.0.1" and archive.hex()==self.binding[2]
        b,e,s=self.binding,self.events,self.signature
        assert {row[2] for row in e}>=set(KEYS)-{"auth_refresh_token"}
        for wrong in ([],e[1:],e[:-1],e[::-1],e+[e[0]],[[*e[0][:3],-1,*e[0][4:]],*e[1:]]):
            assert not self.valid(b,wrong,s)
        assert not self.valid(b,e,s[:-1])
        assert not self.valid([uuid4().hex,*b[1:]],e,s)
        assert not self.valid(b,e[:-1],self.signer.sign(bytes.fromhex(digest([b,e[:-1]]))))
        db.execute("CREATE TABLE public.replayed156(seq integer PRIMARY KEY, head text, event text UNIQUE)")
        org=b[1]

        def replay(target,interrupt=False):
            assert self.valid(b,e,s)
            target.execute("SET timezone='UTC'")
            for seq,event,table,key,old,patch,new in e:
                with target.transaction():
                    target.execute("SELECT pg_advisory_xact_lock(%s)",(org,))
                    row=target.execute("SELECT head,event FROM public.replayed156 WHERE seq=%s",(seq,)).fetchone()
                    if row:
                        assert row==dict(head=self.head,event=event)
                        continue
                    assert digest(read(target,org).get((table,key)))==old,table
                    t=sql.Identifier("faceaccess",table)
                    if patch is None:
                        assert table=="face_data"
                        statement=sql.SQL("DELETE FROM {}").format(t)
                        params=()
                    else:
                        fields=sql.SQL(",").join(sql.SQL("{0}=p.{0}").format(sql.Identifier(k)) for k in patch)
                        statement=sql.SQL("UPDATE {0} t SET {1} FROM jsonb_populate_record(NULL::{0},%s) p").format(t,fields)
                        params=(Jsonb(patch),)
                    clause=sql.SQL(" WHERE {0}.organization_id=%s AND {0}.{1}=%s").format(
                        t if patch is None else sql.Identifier("t"),sql.Identifier(KEYS[table]))
                    assert target.execute(statement+clause,(*params,org,key)).rowcount==1
                    assert digest(read(target,org).get((table,key)))==new,table
                    target.execute("INSERT INTO public.replayed156 VALUES (%s,%s,%s)",(seq,self.head,event))
                    if interrupt and seq==2:
                        raise InterruptedError
        try:
            with connect("restore_a") as session:
                replay(session,True)
        except InterruptedError:
            assert db.execute("SELECT count(*) AS n FROM public.replayed156").fetchone()["n"]==1
        else:
            raise AssertionError("Interruption missed")
        replay(db)
        replay(db)
        assert self.valid(b,e,s) and read(db,org)==self.state
        assert db.execute("SELECT count(*) AS n FROM public.replayed156").fetchone()["n"]==len(e)
        print("156 recovery witness events",len(e),"interrupted, resumed, replayed, quarantined",flush=True)
