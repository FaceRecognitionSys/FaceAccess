"""Step 161. Offline Windows release exercise. Only the disposable harness calls run."""
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LOCK = HERE / "backend-wheels-win64.lock"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inventory(directory):
    return [(p.relative_to(directory).as_posix(), p.stat().st_size, digest(p.read_bytes()))
            for p in sorted(directory.rglob("*")) if p.is_file()]


def validate(directory, expected):
    if inventory(directory) != expected:
        raise ValueError("Release content mismatch")


def reject(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise AssertionError("Unsafe candidate accepted")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, timeout=30)


def wheelhouse(folder):
    from pip._internal.utils.appdirs import user_cache_dir
    required = {sha: name for name, sha in (line.split() for line in LOCK.read_text().splitlines())}
    folder.mkdir()
    for path in (Path(user_cache_dir("pip")) / "http-v2").rglob("*.body"):
        if path.stat().st_size > 128 * 1024**2:
            continue
        with path.open("rb") as stream:
            if stream.read(4) != b"PK\x03\x04":
                continue
        sha = digest(path.read_bytes())
        if sha in required:
            shutil.copyfile(path, folder / required.pop(sha))
    if required:
        raise ValueError("Missing verified wheels " + str(sorted(required.values())))
    return inventory(folder)


# A regular package prevents namespace merging with the test checkout.
ISOLATED = {"lifecycle_barrier", "lifecycle_platform", "lifecycle_transport", "platform_approval"}
ORDINARY = b"""import os
if 'FACEACCESS_ISOLATED_EPOCHS' in os.environ:
    raise RuntimeError('Ordinary release refuses isolated authority')
"""


def build(path, revision, wheels):
    from backend.face_alignment import _YUNET, _SFACE
    for item in git("ls-tree", "-r", "--name-only", revision, "backend").decode().splitlines():
        if Path(item).stem in ISOLATED:
            continue
        if item.endswith(".py") or item.startswith("backend/requirements"):
            target = path / item
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(git("show", revision + ":" + item))
    (path/"backend/__init__.py").write_bytes(ORDINARY)
    from backend.offline_configuration import SWITCHES
    description = dict(commit=revision, files=inventory(path), wheels=wheels,
                       switches=dict.fromkeys(SWITCHES, False),
                       python=sys.version.split()[0], models=[_YUNET, _SFACE], schema=34)
    (path / "release.json").write_bytes(json.dumps(description, sort_keys=True).encode())
    return inventory(path)


def deploy(path, expected, schema):
    validate(path, expected)
    if json.loads((path / "release.json").read_bytes())["schema"] != schema:
        raise ValueError("Incompatible schema")


def run(port, admin):
    from activation_concurrency import connect, require, verify_target_environment
    from backend.face_alignment import _verified_models, _YUNET
    verify_target_environment(port)
    with connect(port, admin, "release_preflight") as db:
        parent = Path(db.execute("SHOW data_directory").fetchone()["data_directory"]).parent
        require(parent.name.startswith("faceaccess-pg-test-"), "Disposable root required")
        schema = db.execute("SELECT count(*) n FROM faceaccess.schema_migrations").fetchone()["n"]
    require(sys.version_info[:3] == (3, 11, 9) and schema == 34, "Runtime mismatch")
    revision = git("rev-parse", "HEAD").decode().strip()
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        work = Path(tmp)
        store = work / "wheels"
        wheels = wheelhouse(store)
        a, b = work / "stable", work / "candidate"
        expected = build(a, revision, wheels)
        require(expected == build(b, revision, wheels), "Nonreproducible release")
        deploy(b, expected, schema)
        reject(deploy, a, expected, schema - 1)
        reject(deploy, a, expected, 35)
        # Refuse even a well-formed disposable cohort before dependent imports.
        probe = subprocess.run([sys.executable, "-I", "-B", "-S", "-c",
                "import sys; sys.path.insert(0,sys.argv[1]); import backend", str(a)],
                env=dict(os.environ, FACEACCESS_ISOLATED_EPOCHS='{"1":1}'),
                capture_output=True, cwd=work, timeout=10)
        require(probe.returncode != 0 and probe.stderr.rstrip().endswith(
            b"RuntimeError: Ordinary release refuses isolated authority"), "Disposable startup admitted")
        missing = b / "backend/main.py"
        missing.write_bytes(b"changed")
        reject(deploy, b, expected, schema)
        missing.unlink()
        reject(deploy, b, expected, schema)
        deploy(a, expected, schema)
        (work / _YUNET[0]).write_bytes(b"bad")
        reject(_verified_models, work)
        _verified_models(Path(os.environ["FACEACCESS_VISION_MODELS"]))
        validate(store, wheels)
        lock = work / "requirements.txt"
        lock.write_text("".join(f"./wheels/{name} --hash=sha256:{sha}\n" for name, _, sha in wheels))
        libs = work / "libs"
        subprocess.run([sys.executable, "-I", "-m", "pip", "--isolated", "install", "--disable-pip-version-check",
                        "--no-index", "--no-cache-dir", "--no-compile", "--require-hashes", "--ignore-installed",
                        "--target", libs, "-r", lock], check=True, timeout=120, cwd=work, stdout=subprocess.DEVNULL)
        (store / wheels[0][0]).unlink()
        reject(validate, store, wheels)
        print("161 package", revision[:7], len(expected), len(wheels), digest((a/"release.json").read_bytes()), flush=True)
        for number in range(2):
            subprocess.run([sys.executable, "-B", "-I", "-S", __file__, str(a), str(libs),
                            str(port), admin, str(number)], check=True, timeout=120, cwd=work)
    require(not work.exists(), "Residual release files")
    print("161 passed: two offline packages, dependency and tamper checks, isolated workers and two launches")


def exercise():
    bundle, libs, port, admin, number = sys.argv[1:]
    sys.path[:0] = [bundle, libs, str(HERE), str(ROOT)]
    from activation_concurrency import require
    from backend import administrator_auth
    from backend.activation_crypto import VerificationUnavailable
    from activation_runtime_integration import process
    from local_demo import verify_prerequisites
    from role_administration_smoke import permission_denied
    from user_management_api_smoke import api_fixture
    from importlib.util import find_spec
    from release_holds import check_holds
    from backend.offline_configuration import SWITCHES
    from backend.lifecycle_authority import revision
    check_holds()
    flags = json.loads((Path(bundle)/"release.json").read_bytes())["switches"]
    require(set(flags) == set(SWITCHES) and all(v is False for v in flags.values()), "Release enabled")
    require(revision(1) is None and all(find_spec("backend."+name) is None for name in ISOLATED),
            "Isolated authority in ordinary release")
    verify_prerequisites()
    require(Path(administrator_auth.__file__).is_relative_to(bundle), "Source checkout leaked")
    started = time.monotonic()
    with api_fixture(int(port), admin) as f:
        roles = ("login_password", "login_mfa", "login_session", "role_admin", "user_admin")
        for role in roles:
            permission_denied(int(port), role, "SELECT * FROM faceaccess.user_credential")
        for key in ("password", "mfa", "sessions", "administration", "user_management"):
            try:
                f.clients[key].call("out_of_scope")
            except VerificationUnavailable:
                continue
            raise AssertionError("Wrong worker operation accepted")
        f.call("users/list")
        f.call("users/list", 403, organization=f.foreign.organization_id)
        require(time.monotonic() - started < 90, "Startup deadline")
        if number == "0":
            f.worker.close()
            f.call("users/list", 503)
            f.request("probe", {"organization": f.org}, token=f.token, status=204)
        end = time.monotonic()
        origin = urlsplit(f.origin)
    with process(time.sleep, (120,)):
        pass
    require(time.monotonic() - end < 20 and not mp.active_children(), "Shutdown deadline")
    with socket.socket() as probe:
        probe.settimeout(2)
        require(probe.connect_ex((origin.hostname, origin.port)) != 0, "Listener survived")


if __name__ == "__main__":
    exercise()
