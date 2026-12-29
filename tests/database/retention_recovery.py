"""Synthetic disposition queue. No production retention defaults or purge operation."""
from concurrent.futures import ThreadPoolExecutor
from time import sleep

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from activation_concurrency import connect

# Private to the disposable test database. Observe only deletions already performed
# by the existing authorized lifecycle tests. No images, envelopes or account names.
OBSERVE = """
CREATE SCHEMA dry152;
CREATE TABLE dry152.removed(
    org bigint, template bigint, consent bigint, generation bigint,
    PRIMARY KEY(org,template,consent,generation));
CREATE FUNCTION dry152.observe() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO dry152.removed VALUES(OLD.organization_id,OLD.face_data_id,OLD.consent_id,OLD.template_revision);
    RETURN OLD;
END $$;
REVOKE ALL ON FUNCTION dry152.observe() FROM PUBLIC;
CREATE TRIGGER observe152 AFTER DELETE ON faceaccess.face_data
    FOR EACH ROW EXECUTE FUNCTION dry152.observe();
CREATE TABLE dry152.pending(org bigint, template bigint, consent bigint, generation bigint,
    policy text, cutoff integer, held int4range, failures int DEFAULT 0, reviewed boolean DEFAULT false,
    PRIMARY KEY(org,template));
CREATE TABLE dry152.receipt(org bigint,template bigint,consent bigint,generation bigint,policy text,
    PRIMARY KEY(org,template,consent,generation));
"""


def select_due(db, org, tick, policy, limit):
    if policy != "fixture-v1" or type(limit) is not int or not 1 <= limit <= 16:
        return []
    return db.execute("""SELECT org,template,consent,generation,policy FROM dry152.pending
        WHERE org=%s AND policy=%s AND cutoff<=%s AND NOT held @> %s::integer AND failures<2 AND NOT reviewed
        ORDER BY cutoff,template LIMIT %s""", (org,policy,tick,tick,limit)).fetchall()


def dispose_copy(db, item, tick, *, outage=False):
    # Only the shadow disposition changes. Recheck after the same tenant lock as renewal.
    with db.transaction():
        db.execute("SELECT pg_advisory_xact_lock(%s)",(item["org"],))
        if item["policy"] != "fixture-v1":
            return False
        changed = db.execute("""UPDATE dry152.pending SET failures=failures+%(retry)s,reviewed=%(ok)s
            WHERE org=%(org)s AND template=%(template)s AND consent=%(consent)s
              AND generation=%(generation)s AND policy=%(policy)s AND NOT reviewed
              AND cutoff<=%(tick)s AND NOT held @> %(tick)s::integer AND failures<2 RETURNING org""",
            dict(item,tick=tick,retry=int(outage),ok=not outage)).fetchone()
        if not changed or outage:
            return False
        db.execute("""INSERT INTO dry152.receipt VALUES
            (%(org)s,%(template)s,%(consent)s,%(generation)s,%(policy)s)""",item)
        return True


def blocked_key():
    # Synthetic control: a retained shared key still opens a previous copy.
    a, b = [AESGCM.generate_key(bit_length=256) for _ in range(2)]
    nonce = bytes(12)
    old, sibling = [AESGCM(k).encrypt(nonce,b"fixture",b"test") for k in (a,b)]
    assert AESGCM(a).decrypt(nonce,old,b"test")==b"fixture"
    try:
        AESGCM(b).decrypt(nonce,old,b"test")
        raise AssertionError("Wrong key opened old copy")
    except InvalidTag:
        assert AESGCM(b).decrypt(nonce,sibling,b"test")==b"fixture"


def verify(f, sibling, port, admin):
    db,org = f.observer,f.org
    db.execute(OBSERVE)
    for tenant in (org,sibling.org):
        db.execute("""INSERT INTO dry152.pending(org,template,consent,generation,policy,cutoff,held)
            SELECT %s,i,1,1,'fixture-v1',10,int4range(12,15) FROM generate_series(1,5) i""",(tenant,))
    def due(t,limit=16,policy="fixture-v1"):
        return select_due(db,org,t,policy,limit)
    assert [len(due(t)) for t in (9,10,11,12,13,14,15,16)] == [0,5,5,0,0,0,5,5]
    assert not due(10,17) and not due(10,policy=None) and not due(10,policy="unknown")
    assert len(due(10,2))==2
    a,b,c,d,e=due(10)
    from restriction_ledger import Witness
    archive = b"shadow-152"
    shadow = Witness(db,org,archive)
    shadow.checkpoint(db)
    assert shadow.matches(db,archive)
    assert not dispose_copy(db,a,12)
    with db.transaction(force_rollback=True):
        assert dispose_copy(db,a,15)
        assert not shadow.matches(db,archive)
    assert len(due(15))==5 and shadow.matches(db,archive)
    with connect(port,admin,"dry152_restart",autocommit=True) as worker:
        assert dispose_copy(worker,a,15)
    with connect(port,admin,"dry152_retry",autocommit=True) as worker, ThreadPoolExecutor(1) as executor:
        assert not dispose_copy(worker,a,15)
        with db.transaction():
            db.execute("SELECT pg_advisory_xact_lock(%s)",(org,))
            future=executor.submit(dispose_copy,worker,b,15)
            for _ in range(100):
                if db.execute("SELECT pg_backend_pid()=ANY(pg_blocking_pids(%s)) AS waited",
                              (worker.info.backend_pid,)).fetchone()["waited"]:
                    break
                sleep(.01)
            else:
                raise AssertionError("Renewal did not block selection")
            db.execute("""UPDATE dry152.pending SET generation=2,consent=2,cutoff=100
                WHERE org=%s AND template=2""",(org,))
        assert not future.result(5)
    db.execute("UPDATE dry152.pending SET policy=NULL WHERE org=%s AND template=3",(org,))
    assert not dispose_copy(db,c,15)
    for _ in range(3):
        assert not dispose_copy(db,d,15,outage=True)
    assert due(15)==[e] and dispose_copy(db,e,15)
    assert len(select_due(db,sibling.org,15,"fixture-v1",16))==5
    stats=db.execute("""SELECT count(*) AS pending,max(15-cutoff) AS overdue,
        count(*) FILTER (WHERE failures=2) AS escalated FROM dry152.pending
        WHERE org=%s AND cutoff<=15 AND NOT reviewed""",(org,)).fetchone()
    assert stats==dict(pending=2,overdue=5,escalated=1)
    assert db.execute("SELECT count(*) AS n FROM dry152.receipt").fetchone()["n"]==2
    assert not shadow.matches(db,archive)
    shadow.checkpoint(db)
    assert shadow.matches(db,archive)
    for change in ("held=int4range(8,30)", "generation=generation+1", "consent=consent+1"):
        with db.transaction(force_rollback=True):
            db.execute("UPDATE dry152.pending SET "+change+" WHERE org=%s AND template=2",(org,))
            assert not shadow.matches(db,archive)
    with db.transaction(force_rollback=True):
        db.execute("UPDATE faceaccess.organization SET is_active=false WHERE organization_id=%s",(org,))
        assert not shadow.matches(db,archive)
    assert shadow.matches(db,archive)
    blocked_key()
    print("152 recovery shadow pending=2 oldest=5 synthetic ticks escalated=1 receipts=2",flush=True)
