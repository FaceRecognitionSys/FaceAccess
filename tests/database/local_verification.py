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
ALL = {"161","162","163","164","165","166","167","bench"}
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
        if name.endswith(".md"):
            continue
        if name.startswith("database/"):
            selected.add("162")
        elif name.startswith("frontend/"):
            selected.add("163")
        elif name.startswith(("firmware/","Test-FaceAccessBench")):
            selected.add("bench")
        elif name.endswith(("backup_schedule.py","restore_acceptance.py")):
            selected.add("166")
        elif name.endswith("monitoring_review.py"):
            selected.add("167")
        elif name.endswith(("production_review.py","delivery_review.py")):
            selected.add("169" if name.endswith("production_review.py") else "170")
        elif name.endswith(("frontend_release.py","database_release.py")):
            selected.add("163" if "frontend" in name else "162")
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
            for link in re.findall(r"\]\(([^)#\s]+)",data.decode("utf-8-sig")):
                if ":" not in link:
                    target = ((repo/name).parent / link).resolve().relative_to(repo).as_posix()
                    require(target in paths or any(p.startswith(target.rstrip("/")+"/") for p in paths),"link "+name)
    return select(git(repo,"diff","--name-only",base,"HEAD").decode().splitlines())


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
            data = execute(cmd,repo,360,FACEACCESS_TEST_PROFILE=job)
            if job != "bench":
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
                          vulnerability_feed="unknown",release="BLOCKED",published=0,cleanup=True)))


if __name__=="__main__":
    try:
        main(*sys.argv[1:])
    except (ValueError, OSError, sp.SubprocessError):
        print("Local verification failed. Inspect the affected fixture in isolation.")
        sys.exit(1)
