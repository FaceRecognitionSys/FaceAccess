"""Step 162. Test-only bootstrap hooks inside the restricted temporary cluster."""
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from activation_concurrency import DATABASE, connect, require, verify_target_environment


def guard(root):
    require(root.resolve().parent == Path(tempfile.gettempdir()).resolve()
            and re.fullmatch(r"faceaccess-pg-test-[0-9a-f]{32}", root.name)
            and (root/"data/PG_VERSION").read_text().strip() == "17", "Ambiguous target")


def configure(root):
    guard(root)
    data = root / "data"
    require(not (data/"postmaster.pid").exists(), "Running target")
    for label in ("server", "foreign"):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
                .not_valid_after(now+timedelta(minutes=30)).add_extension(
                    x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                .sign(key, hashes.SHA256()))
        (data/(label+".crt")).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        if label == "server":
            (data/"server.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (data/"pg_hba.conf").write_text("hostssl all all 127.0.0.1/32 scram-sha-256\n", encoding="ascii")
    with (data/"postgresql.conf").open("a", encoding="ascii") as stream:
        stream.write("\nssl = on\nssl_min_protocol_version = 'TLSv1.2'\n")


def secure(db, root, port):
    guard(root)
    meta = db.execute("""SELECT current_setting('data_directory') d, inet_server_port() p, ssl,
            current_setting('server_version_num') v FROM pg_stat_ssl WHERE pid=pg_backend_pid()""").fetchone()
    require(meta["v"] == "170012" and Path(meta["d"]).resolve() == (root/"data").resolve()
            and meta["p"] == port and db.info.dbname == DATABASE and meta["ssl"]
            and db.info.get_parameters()["sslmode"] == "verify-full", "Unverified target")


def migrate(root, admin, psql):
    port = int(os.environ["PGPORT"])
    verify_target_environment(port)
    with connect(port, admin, "release_guard", autocommit=True) as db:
        secure(db, root, port)
        require(db.execute("SELECT to_regclass('faceaccess.schema_migrations') s").fetchone()["s"] is None,
                "Expected empty cluster")
        folder = root / "migrations"
        manifest = folder / "manifest.json"
        original = manifest.read_bytes()
        names = json.loads(original)
        require(len(names) == 34, "Unexpected schema")
        def runner():
            return subprocess.run(["pwsh", "-NoProfile", "-File", root/"Invoke-Migrations.ps1",
                                   "-Database", DATABASE, "-Psql", psql], timeout=90,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        def failed(reason):
            result = runner()
            require(result.returncode != 0 and reason in result.stderr, "Expected migration refusal")
        probe = "0035_disposable_failure.sql"
        (folder/probe).write_text("CREATE TABLE faceaccess.abort_probe(i integer); SELECT 1/0;")
        manifest.write_text(json.dumps(names+[probe]))
        failed(b"division by zero")
        require(db.execute("""SELECT to_regclass('faceaccess.schema_migrations') IS NULL AND
                to_regclass('faceaccess.abort_probe') IS NULL AND to_regclass('faceaccess.app_user') IS NULL ok"""
                ).fetchone()["ok"], "Partial migration survived")
        manifest.write_bytes(original)
        (folder/probe).unlink()
        with ThreadPoolExecutor(2) as pool:
            with db.transaction():
                db.execute("SELECT pg_advisory_xact_lock(1748275190,1)")
                jobs = [pool.submit(runner) for _ in range(2)]
                until = time.monotonic()+20
                while time.monotonic() < until:
                    db.execute("SELECT pg_stat_clear_snapshot()")
                    waiting = db.execute("""SELECT count(*) n FROM pg_locks l JOIN pg_stat_ssl s USING(pid)
                        WHERE locktype='advisory' AND NOT granted AND ssl AND classid=1748275190 AND objid=1"""
                        ).fetchone()["n"]
                    if waiting == 2:
                        break
                    time.sleep(.05)
                require(waiting == 2, "Both TLS runners must wait")
            for job in jobs:
                require(job.result().returncode == 0, "Runner failure")
        path = folder / names[-1]
        data = path.read_bytes()
        path.write_bytes(data+b"\n-- drift\n")
        failed(b"does not match")
        path.write_bytes(data)
        print("162 passed: rolled back DDL and ledger, two observed TLS waiters and checksum refusal")


def privileges(db):
    from backend.offline_configuration import GRANTS
    roles = {k:set(v) for k,v in GRANTS.items()}
    roles["provisioning"].update(roles.pop("enrollment_approval"))
    roles["authentication"] = roles.pop("enrollment")
    special = dict(platform="activation_approval", password="admin_password_verifier", mfa="admin_mfa_verifier")
    catalog = db.execute("""SELECT p.oid::regprocedure::text signature,proname,
          ARRAY(SELECT rolname FROM pg_roles WHERE rolname LIKE 'fa_step43_%'
                AND has_function_privilege(oid,p.oid,'execute') ORDER BY rolname) allowed
          FROM pg_proc p WHERE pronamespace='faceaccess_api'::regnamespace ORDER BY 1""").fetchall()
    require({r["proname"] for r in catalog} == set().union(*roles.values()), "API name drift")
    for item in catalog:
        expected = sorted("fa_step43_"+name for name, routines in roles.items() if item["proname"] in routines)
        require(item["allowed"] == expected, "Wrong signature grant " + item["signature"])
    for key in roles:
        login = "fa_step43_"+key
        row = db.execute("""SELECT ARRAY(SELECT p.rolname FROM pg_auth_members m JOIN pg_roles p ON p.oid=m.roleid
              WHERE m.member=r.oid AND inherit_option AND NOT set_option AND NOT admin_option) groups,
              NOT(rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
              AND (SELECT count(*) FROM pg_auth_members WHERE member=r.oid)=1
              AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                  WHERE nspname LIKE 'faceaccess%%' AND CASE WHEN relkind='S' THEN
                    has_sequence_privilege(r.oid,c.oid,'USAGE,SELECT,UPDATE')
                  WHEN relkind IN ('r','v','p','m') THEN
                    has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,REFERENCES,TRIGGER,TRUNCATE')
                    OR has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') ELSE false END)
              AND NOT EXISTS (SELECT FROM pg_namespace WHERE nspname LIKE 'faceaccess%%' AND
                (has_schema_privilege(r.oid,oid,'CREATE') OR has_schema_privilege(r.oid,oid,'USAGE')<>(nspname='faceaccess_api')))
              AND NOT EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                  WHERE nspname LIKE 'faceaccess%%' AND nspname<>'faceaccess_api'
                    AND has_function_privilege(r.oid,p.oid,'EXECUTE')) safe
              FROM pg_roles r WHERE rolname=%s""",(login,)).fetchone()
        require(row and row["safe"] and row["groups"] == ["faceaccess_"+special.get(key,key)], "Excess rights "+key)
    fingerprint = hashlib.sha256(json.dumps(catalog, sort_keys=True).encode()).hexdigest()
    require(fingerprint == "6bc62e6dcad4e87dab30345c1146bdc5f21850a7a42439975b041718b4cdc47e",
            "Reviewed 0034 signature inventory changed")
    require(not db.execute("""SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                WHERE nspname LIKE 'faceaccess%' AND a.grantee=0""").fetchone(), "PUBLIC execution")
    print("162 surface", len(roles), len(catalog), fingerprint, flush=True)


def run(port, admin):
    from tenant_boundary_acceptance import paired_api
    from user_management_api_smoke import api_fixture
    from restore_acceptance import reconciled
    verify_target_environment(port)
    root = Path(os.environ["PGPASSFILE"]).parent
    with connect(port, admin, "release_check", autocommit=True) as db:
        secure(db, root, port)
        for options in (dict(sslmode="disable"), dict(sslrootcert=str(root/"data/foreign.crt")),
                        dict(host="wrong.invalid", hostaddr="127.0.0.1")):
            try:
                with psycopg.connect(dbname=DATABASE, user=admin, connect_timeout=3, **options):
                    raise AssertionError("Unsafe connection")
            except psycopg.OperationalError as exc:
                require(any(s in str(exc).lower() for s in ("certificate","no pg_hba")), "Unrelated connection error")
        for bad in (root.parent, root/"data"):
            try:
                guard(bad)
            except AssertionError:
                continue
            raise AssertionError("Ambiguous target")
        folder = Path("database/migrations")
        names = json.loads((folder/"manifest.json").read_text())
        rows = db.execute("SELECT version,name,checksum FROM faceaccess.schema_migrations ORDER BY version").fetchall()
        require(rows == [dict(version=i,name=n,checksum=hashlib.sha256((folder/n).read_text(
                    encoding="utf-8").encode()).hexdigest()) for i,n in enumerate(names,1)], "Ledger")
        require(db.execute("""SELECT count(*) n FROM pg_class WHERE relnamespace='faceaccess'::regnamespace
              AND relkind='r' AND relname<>'schema_migrations' AND relrowsecurity AND relforcerowsecurity
              AND relowner='faceaccess_owner'::regrole""").fetchone()["n"] == 23, "RLS")
        require(db.execute("""SELECT count(*) n FROM pg_extension WHERE (extname,extversion)
            IN (('vector','1.0.0'),('btree_gist','1.7'))""").fetchone()["n"] == 2, "Extensions")
        require(len(names) == 34 and not db.execute("""SELECT 1 FROM pg_namespace WHERE nspname='lifecycle'
             UNION ALL SELECT 1 FROM pg_roles WHERE rolname ~ '^(fa121_|fa_step43_(fresh_|legacy_delivery))'"""
             ).fetchone(), "Disposable authority on ordinary target")
        privileges(db)
        require(not reconciled({"sessions":0},None,1), "Unreconciled restore")
    with api_fixture(port, admin, facilities=True, history=True, login=False, second_login=True) as f:
        with connect(port,"fa_step43_history_reader","worker_tls") as worker:
            require(worker.info.get_parameters()["sslmode"] == "verify-full" and
                    f.observer.execute("SELECT ssl FROM pg_stat_ssl WHERE pid=%s",
                                       (worker.info.backend_pid,)).fetchone()["ssl"], "Worker TLS")
        paired_api(port,f)
    print("162 passed: TLS refusal, 34 checksums, forced RLS, isolated workers and tenant reuse")


if __name__ == "__main__":
    if sys.argv[1] == "init":
        configure(Path(sys.argv[2]))
    elif sys.argv[1] == "migrate":
        migrate(Path(sys.argv[2]), *sys.argv[3:])
