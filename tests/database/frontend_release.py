"""Step 163. Two disposable builds, one active static revision, unchanged API authority."""
from contextlib import closing
from http.client import HTTPSConnection
import io
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
from urllib.parse import urlsplit
import zipfile

from activation_concurrency import require, verify_target_environment
from backend_release import git, inventory, validate, reject, digest
from backend.administrator_web import create_loopback_web
from local_demo_acceptance import verify_frontend_foundation

ENTRIES = {"Administrator": "index.html", "Subject": "subject.html",
           "Notifications": "notifications.html", "Terminal": "terminal.html"}


def build(folder, revision):
    folder.mkdir()
    with zipfile.ZipFile(io.BytesIO(git("archive", "--format=zip", revision, "frontend"))) as archive:
        archive.extractall(folder)
    path = folder/"frontend"
    lock = (path/"package-lock.json").read_bytes()
    env = {k:v for k,v in os.environ.items() if not k.startswith(("PG", "FACEACCESS", "VITE_"))}
    env.update(npm_config_offline="true", npm_config_audit="false", npm_config_fund="false")
    for args in (["ci", "--offline", "--ignore-scripts"], ["run", "build"]):
        subprocess.run(["npm.cmd", *args], cwd=path, env=env, timeout=120, check=True, stdout=subprocess.DEVNULL)
    require(lock == (path/"package-lock.json").read_bytes(), "Lockfile drift")
    dist = path/"dist"
    paths = {name for name, _, _ in inventory(dist)}
    require({name for name in paths if name.endswith(".html")} == set(ENTRIES.values()), "Wrong entries")
    for name in paths:
        require(name in ENTRIES.values() or re.fullmatch(r"assets/[\w.-]+-[\w-]+\.(js|css)", name),
                "Unexpected release file " + name)
        text = (dist/name).read_text(encoding="utf-8")
        require(not any(marker in text for marker in ("PRIVATE KEY", "postgresql://", "127.0.0.1:", "sourceMappingURL=")),
                "Unexpected private or development artifact")
        if name.endswith(".html"):
            refs = re.findall(r'(?:href|src)="([^"]+)"', text)
            require(refs and all(x.startswith("/assets/") and x[1:] in paths for x in refs), "Broken entry")
    return dist


class Revision:
    def __init__(self, builds):
        self.builds = builds
        self.expected = inventory(builds[0])
        self.select(0)

    def select(self, slot):
        validate(self.builds[slot], self.expected)
        self.slot = slot

    def bind(self, name, factory):
        def configure(origin):
            api = factory(origin)
            static = [create_loopback_web(origin, build, ENTRIES[name]) for build in self.builds]
            async def dispatch(scope, receive, send):
                path = scope.get("path", "")
                use_static = scope.get("method") in ("GET", "HEAD") and (path == "/" or path.startswith("/assets/"))
                await (static[self.slot] if use_static else api)(scope, receive, send)
            return dispatch
        return configure


def verify(origin, cert, entry, dist):
    def request(path, method="GET", headers=None):
        with closing(HTTPSConnection(urlsplit(origin).netloc, timeout=5,
                     context=ssl.create_default_context(cadata=cert))) as conn:
            conn.request(method, path, headers=headers or {})
            reply = conn.getresponse()
            data = reply.read()
            require(reply.getheader("Cache-Control") == "no-store", "Unprotected response")
            return reply, data
    for path in ("/", *("/"+p for p,_,_ in inventory(dist) if p.startswith("assets/"))):
        response, data = request(path)
        require(response.status == 200 and data == (dist/(entry if path=="/" else path[1:])).read_bytes(),
                "Wrong release bytes")
        policy = response.getheader("Content-Security-Policy").split("; ")
        require({"default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'",
                 "frame-ancestors 'none'", "base-uri 'none'"} <= set(policy)
                and response.getheader("Referrer-Policy") == "no-referrer"
                and response.getheader("X-Content-Type-Options") == "nosniff"
                and response.getheader("Permissions-Policy") == "camera=(), microphone=(), geolocation=()",
                "Header policy changed")
    for path in ("/assets/%2e%2e/package.json", "/admin/unmapped", *("/"+p for p in ENTRIES.values())):
        reply, data = request(path)
        require(reply.status in (403,404,405) and b"<html" not in data.lower(), "Unexpected fallback")
    require(request("/", headers={"Host":"wrong.invalid"})[0].status==403, "Foreign host")
    endpoint = {"index.html":"/admin/login", "notifications.html":"/notifications/read",
                "subject.html":"/subject/consent/view", "terminal.html":"/terminal/check"}[entry]
    require(request(endpoint, "POST", {"Origin":"https://wrong.invalid","Content-Type":"application/json",
            "X-FaceAccess-Activation":"1"})[0].status==403, "Foreign origin")


def run(port, admin):
    from local_demo import application
    verify_target_environment(port)
    revision = git("rev-parse","HEAD").decode().strip()
    with tempfile.TemporaryDirectory() as temp:
        builds = [build(Path(temp)/str(i),revision) for i in range(2)]
        active = Revision(builds)
        active.select(1)
        active.select(0)
        print("163 artifacts",len(active.expected),digest(str(active.expected).encode()),flush=True)
        with application(port, admin, release=active) as (f, listeners, state):
            for slot in (0,1,0):
                active.select(slot)
                for name, (origin,cert) in listeners.items():
                    verify(origin,cert,ENTRIES[name],builds[slot])
                if slot == 1:
                    verify_frontend_foundation(f,listeners,state)
            failed = builds[1]/"index.html"
            failed.write_bytes(b"corrupt")
            reject(active.select,1)
            failed.unlink()
            reject(active.select,1)
            require(active.slot == 0, "Published partial release")
            verify(*listeners["Administrator"], "index.html", builds[0])
    print("163 passed: paired offline builds, four HTTPS origins, switch, rollback and refusals")
