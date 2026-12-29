"""Trusted local reviewer tool. Never use on untrusted branches or with live credentials."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
PIN = "95cf0b795451776c07c0eaea799c9e0aa09c845fbdd090853baf8dc445d61275"
SECRET = re.compile(rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----|gh[pousr]_[\w]{30,}|postgres(?:ql)?://[^\s:/]+:[^\s@]+@")
ISOLATED = "database/migrations/0035_isolated_lifecycle.sql"
ISOLATED_SHA = "000ebc1e229d1341ef7b2861450e01fae0d4068deb2a1e4781c9c94898e1b63e"
ALL = {"152","156","160","161","162","163","164","165","166","167","169","bench","quarantine35"}
ENV = {k:v for k,v in os.environ.items() if k.upper() in (
    "PATH","PATHEXT","SYSTEMROOT","WINDIR","COMSPEC","USERPROFILE","LOCALAPPDATA",
    "APPDATA","PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMDATA","SYSTEMDRIVE",
    "COMPUTERNAME","USERNAME","NUMBER_OF_PROCESSORS","PROCESSOR_ARCHITECTURE")}
ENV.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="NUL",GIT_TERMINAL_PROMPT="0",
           NPM_CONFIG_OFFLINE="true",NPM_CONFIG_USERCONFIG="NUL",PIP_NO_INDEX="1",
           OPENBLAS_NUM_THREADS="1",OMP_NUM_THREADS="1",PYTHONDONTWRITEBYTECODE="1",
           FACEACCESS_VISION_MODELS=os.path.join(os.environ["LOCALAPPDATA"],"FaceAccess",
           "vision","models","48b10fa505aeb51fbd127fc60a5c660040e823b7"))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def select(paths):
    selected = set()
    for name in paths:
        if name in ("docs/ReleaseReview.md","docs/DECISIONS.md","docs/Requirements.md"):
            selected.add("169")
        elif name.endswith(".md"):
            continue
        elif name == ISOLATED or name.endswith(("isolated_121_cutover.sql","bootstrap_lifecycle.sql",
                "lifecycle_contracts.txt","application_lifecycle.py")):
            selected.update(("162","quarantine35","167","169"))
        elif name.startswith("backend/lifecycle_"):
            selected.update(("161","162","164","165","167","169","quarantine35"))
        elif name.endswith(("offline_configuration.py","release_holds.py")):
            selected.update(("160","161","162","164","165","167","169"))
        elif name.endswith(("local_verification.py","Test-LocalVerification.ps1")):
            selected.update(("160","167","169"))
        elif name.endswith(("retention_recovery.py","biometric_privacy_acceptance.py")):
            selected.update(("152","156","166"))
        elif name.endswith(("restore_acceptance.py","restriction_ledger.py")):
            selected.update(("156","166","167","quarantine35"))
        elif name.endswith(("backup_supervisor.py","backup_schedule.py")):
            selected.add("166")
        elif name.startswith("database/"):
            selected.add("162")
        elif name.startswith("frontend/"):
            selected.add("163")
        elif name.startswith(("firmware/","Test-FaceAccessBench")):
            selected.add("bench")
        elif name.startswith("tests/firmware/") or name.endswith(("integrated_load.py","software_controller_acceptance.py")):
            selected.add("bench")
        elif name.endswith("monitoring_review.py"):
            selected.add("167")
        elif name.endswith(("production_review.py","delivery_review.py")):
            selected.add("169" if name.endswith("production_review.py") else "170")
        elif name.endswith(("frontend_release.py","database_release.py")):
            selected.add("163" if "frontend" in name else "162")
        elif name.endswith(("transport_release.py","custody_release.py","backend_release.py")):
            selected.add("164" if "transport" in name else "165" if "custody" in name else "161")
        elif name.startswith("backend/") or name.endswith("_release.py"):
            selected.add("161")
            if any(x in name for x in ("tls","transport","device","cert")):
                selected.add("164")
            if any(x in name for x in ("custody","secret","key")):
                selected.add("165")
        else:
            selected.update(ALL)
    return selected


def execute(args, cwd, seconds=30, cancel=False, **extra):
    p = sp.Popen(args,cwd=cwd,env=dict(ENV,**extra),stdin=sp.DEVNULL,
                 stdout=sp.PIPE,stderr=sp.STDOUT)
    try:
        if cancel:
            raise KeyboardInterrupt
        data = p.communicate(timeout=seconds)[0]
    except (KeyboardInterrupt,sp.TimeoutExpired) as exc:
        sp.run(["taskkill.exe","/F","/T","/PID",str(p.pid)],stdout=sp.DEVNULL,
               stderr=sp.DEVNULL,timeout=10,env=ENV)
        p.wait(timeout=10)
        raise ValueError("cancel" if isinstance(exc,KeyboardInterrupt) else "timeout") from None
    require(p.returncode == 0,"job")
    return data


def git(root,*args):
    return execute(["git","-c","core.hooksPath=NUL",*args],root)


def handoff(reviewer, commit, digest, now, expected, expires):
    return ("reviewable" if reviewer == "independent" and (commit,digest) == expected
            and now < expires else "blocked")


def verify_input(data, expected):
    require(data is not None,"cache")
    require(not SECRET.search(data),"secret")
    require(hashlib.sha256(data).hexdigest()==expected,"digest")


def controls(work):
    require(select(["README.md"])==set() and select(["frontend/a"])=={"163"}
            and select(["backend/tls.py","database/a","backend/custody.py"])=={"161","162","164","165"}
            and select(["unknown"])==ALL,"planner")
    for path,jobs in {
        ISOLATED: "162 167 169 quarantine35", "backend/lifecycle_transport.py":"161 162 164 165 167 169 quarantine35",
        "tests/database/restriction_ledger.py":"156 166 167 quarantine35",
        "tests/database/retention_recovery.py":"152 156 166",
        "firmware/esp32/qemu_cycle.py":"bench", "tests/database/integrated_load.py":"bench",
        "backend/offline_configuration.py":"160 161 162 164 165 167 169",
        "tests/database/transport_release.py":"164", "tests/database/custody_release.py":"165",
        "docs/ReleaseReview.md":"169", "tests/database/database_release.py":"162",
    }.items():
        require(select([path])==set(jobs.split()),"recovery dependencies")
    expected = ("revision","digest")
    for row in [("",*expected,1),("author",*expected,1),("independent","other","digest",1),
                ("independent","revision","other",1),("independent",*expected,2),
                ("independent",*expected,1)]:
        require((handoff(*row,expected,2)=="reviewable")== (row==("independent",*expected,1)),"review")
    for kind in ("cache","drift","secret","job","timeout","artifact","cancel"):
        try:
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                Path(tmp,"partial").touch()
                if kind in ("job","timeout","cancel"):
                    code = "exit(1)" if kind=="job" else "import time;time.sleep(20)"
                    execute([sys.executable,"-I","-c",code],tmp,5 if kind=="job" else .1,kind=="cancel")
                else:
                    value = {"cache":None,"secret":b"ghp_"+b"x"*36}.get(kind,kind.encode())
                    verify_input(value,PIN)
        except ValueError as exc:
            require(str(exc)==("digest" if kind in ("artifact","drift") else kind)
                    and not Path(tmp).exists(),"fault")
        else:
            raise ValueError("fault accepted")


def preflight(repo, base):
    git(repo,"diff","--check",base,"HEAD")
    paths = set(git(repo,"ls-files").decode().splitlines())
    pins = sorted(git(repo,"ls-files","backend/*requirements*.txt","backend/face_alignment.py",
                      "frontend/package*.json","tests/database/backend-wheels-win64.lock",
                      "database/migrations/*").decode().splitlines())
    require(ISOLATED in pins, "missing isolated migration")
    pins.remove(ISOLATED)
    verify_input((repo/ISOLATED).read_bytes(),ISOLATED_SHA)
    manifest = json.loads((repo/"database/migrations/manifest.json").read_bytes())
    require(len(manifest)==34 and manifest[-1]=="0034_organization_profile.sql"
            and all(not name.startswith("0035") for name in manifest),"ordinary manifest")
    verify_input(b"".join(hashlib.sha256((repo/p).read_bytes()).digest() for p in pins),PIN)
    lock = json.loads((repo/"frontend/package-lock.json").read_bytes())["packages"]
    pkg = json.loads((repo/"frontend/package.json").read_bytes())
    for key in ("dependencies","devDependencies"):
        require(pkg[key]==lock[""][key] and all(lock["node_modules/"+k]["version"]==v
                for k,v in pkg[key].items()),"npm")
    for name in paths:
        data = (repo/name).read_bytes()
        require(not SECRET.search(data),"tracked")
        if name.endswith(".md"):
            for link in re.findall(r"\]\(([^)#\s]+)(?:#[^\s)]*)?\)",data.decode("utf-8-sig")):
                if ":" not in link:
                    target = ((repo/name).parent / link).resolve().relative_to(repo).as_posix()
                    require(target in paths or any(p.startswith(target.rstrip("/")+"/") for p in paths),"link "+name)
    changed = git(repo,"diff","--no-renames","--name-only",base,"HEAD").decode().splitlines()
    selected = select(changed)
    if "bench" in selected:
        print("Separate review required: dual-target QEMU integration. Native bench only.",flush=True)
    if "quarantine35" in selected:
        print("0035 archive only. Separate review required for lifecycle application changes.",flush=True)
    return selected


def main(revision,base,paired):
    require(all(re.fullmatch("[0-9a-f]{40}",x) for x in (revision,base)),"scope")
    require(git(ROOT,"rev-parse","HEAD").decode().strip()==revision,"revision")
    git(ROOT,"merge-base","--is-ancestor",base,revision)
    jobs = {}
    artifacts = {}
    with tempfile.TemporaryDirectory(prefix="fa-ci-") as temp:
        work = Path(temp).resolve()
        ENV.update(TEMP=temp,TMP=temp,HOME=temp)
        controls(work)
        repo = work/"source"
        git(work,"clone","--local","--no-hardlinks","--no-checkout",str(ROOT),str(repo))
        git(repo,"checkout","--detach",revision)
        require(not git(repo,"status","--porcelain"),"dirty")
        selected = preflight(repo,base)
        if paired=="1":
            selected.update(("161","163"))
        ENV.update(PYTHONPATH=str(repo)+os.pathsep+str(repo/"tests/database"))
        tools = {name:execute(cmd,repo).decode().strip() for name,cmd in {
            "node":["node","--version"],"git":["git","--version"],"pwsh":["pwsh","--version"],
            "python":[sys.executable,"--version"],"npm":["npm.cmd","--version"],
            "postgres":[r"C:\Program Files\PostgreSQL\17\bin\postgres.exe","--version"]}.items()}
        check = [sys.executable,"-B","-c","from release_holds import check_holds; check_holds()"]
        execute(check,repo)
        for job in sorted(selected):
            print("Running",job,flush=True)
            start = time.monotonic()
            if job=="bench":
                cmd = ["pwsh","-NoProfile","-File","Test-FaceAccessBench.ps1"]
            elif job=="160":
                cmd = [sys.executable,"-B","-m","unittest","discover","-s","tests/database",
                       "-p","test_offline_configuration.py"]
            elif job in ("167","169","170"):
                cmd = [sys.executable,"-B","tests/database/"+dict(
                    zip(["167","169","170"],["monitoring","production","delivery"]))[job]+"_review.py"]
            else:
                if job=="163":
                    execute(["npm.cmd","ci","--offline","--ignore-scripts","--no-fund","--no-audit"],repo/"frontend",120)
                cmd = ["pwsh","-NoProfile","-File","tests/database/Invoke-TenantIdentityIntegration.ps1",
                       "-PostgresBin",r"C:\Program Files\PostgreSQL\17\bin","-ActivationPython",sys.executable,
                       "-ThroughMigration","34","-AdministratorLoginOnly","-RoleAdministrationOnly",
                       "-BiometricAuthorizationOnly","-GateHistoryOnly","-LocalDemo","-DemoVerify"]
                if job=="quarantine35":
                    cmd[cmd.index("-ThroughMigration")+1] = "35"
                    cmd[-2:] = ["-RestoreQuarantineOnly"]
            data = execute(cmd,repo,360,FACEACCESS_TEST_PROFILE=job)
            if job=="quarantine35":
                require(all(b"156 isolated 0035 restore_"+label+b" two fenced tenants, zero trusted login bindings"
                            in data for label in (b"before",b"after")), "quarantine evidence")
            elif job=="160":
                require(b"160 ordinary" in data and b"OK" in data, "offline evidence")
            elif job != "bench":
                require((job+" passed:").encode() in data,"missing evidence")
            if job in ("161","163"):
                match = re.search(rb"(?:161 package|163 artifacts)[^\n]*?([a-f0-9]{64})",data)
                require(match,"artifact")
                artifacts[job] = match[1].decode()
            jobs[job] = round(time.monotonic()-start,3)
        execute(check,repo)
        require(not git(repo,"status","--porcelain"),"changed")
    require(not work.exists(),"cleanup")
    print(json.dumps(dict(commit=revision,seconds=jobs,tools=tools,pins=PIN,artifacts=artifacts,
                          isolated_pin=ISOLATED_SHA, vulnerability_feed="unknown",release="BLOCKED",published=0,cleanup=True)))


if __name__=="__main__":
    try:
        main(*sys.argv[1:])
    except (ValueError, OSError, sp.SubprocessError):
        print("Local verification failed. Inspect the affected fixture in isolation.")
        sys.exit(1)
