"""Exercise the 0035 opt-in migration through the ordinary disposable application."""
import sys
from uuid import uuid4

from activation_concurrency import connect, verify_target_environment
from psycopg.errors import InsufficientPrivilege
from user_management_api_smoke import api_fixture


def authority(port, admin):
    with connect(port, admin, "cutover", autocommit=True) as db:
        assert db.execute("""SELECT count(*) AS n FROM pg_class WHERE relnamespace='faceaccess'::regnamespace
            AND relkind='r' AND relrowsecurity AND relforcerowsecurity""").fetchone()["n"] == 23
        assert db.execute("SELECT count(*) AS n FROM faceaccess.schema_migrations").fetchone()["n"] == 35
        for active, deleted in ((True, False), (False, False), (False, True)):
            with db.transaction():
                db.execute("ALTER TABLE faceaccess.organization DISABLE TRIGGER initialize_revision")
                o = db.execute("""INSERT INTO faceaccess.organization(name,slug,address,is_active,deleted_at,updated_at)
                    VALUES('Legacy',%s,'Synthetic',%s,CASE WHEN %s THEN now() END,now()) RETURNING organization_id""",
                    (str(uuid4()),active,deleted)).fetchone()["organization_id"]
                db.execute("ALTER TABLE faceaccess.organization ENABLE TRIGGER initialize_revision")
            with db.transaction(force_rollback=True):
                assert db.execute("SELECT lifecycle.backfill(%s) ok",(o,)).fetchone()["ok"]
            assert db.execute("SELECT lifecycle.backfill(%s) ok",(o,)).fetchone()["ok"]
            assert not db.execute("SELECT lifecycle.backfill(%s) ok",(o,)).fetchone()["ok"]
            with connect(port,"fa_step43_reader","restricted") as reader:
                try:
                    assert reader.execute("SELECT lifecycle.pin(%s,1)",(o,)).fetchone()["pin"] == 1 and active
                except InsufficientPrivilege:
                    assert not active
        assert not db.execute("""SELECT FROM pg_class WHERE relnamespace='lifecycle'::regnamespace
            AND relkind='r' AND NOT (relrowsecurity AND relforcerowsecurity)""").fetchone()
        print("0035 migration and interrupted backfill passed", flush=True)


if __name__ == "__main__":
    port, admin = int(sys.argv[1]), sys.argv[2]
    verify_target_environment(port)
    authority(port, admin)
