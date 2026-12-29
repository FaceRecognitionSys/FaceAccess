"""Local delivery review. Only --stage-180 retains the two frozen private candidates."""
from collections import Counter
from hashlib import sha256
import io
import os
import sys
from pathlib import Path
import re
import subprocess as sp
import tempfile
import zipfile

from local_verification import SECRET
from release_holds import held

ROOT = Path(__file__).resolve().parents[2]
ROOT_FILES = {".gitignore","README.md","AGENTS.md","PROGRESS.md","ROADMAP.md",
              "Test-LocalVerification.ps1","Test-FaceAccessBench.ps1","Start-FaceAccessDemo.ps1"}
TYPES = {
    "backend":{".py",".txt"},
    "database":{".sql",".json",".ps1",".md"},
    "docs":{".md",".csv",".drawio",".png"},
    "firmware":{".py",".md",".ps1",".c",".h",".txt",".defaults"},
    "frontend":{".tsx",".ts",".css",".md",".json",".mjs",".html"},
    "tests":{".c",".py",".sql",".md",".ps1",".lock"},
}
FORBIDDEN = re.compile(r"(^|/)(\.git|\.env[^/]*|node_modules|dist|\.venv|__pycache__|biometric_data)(/|$)"
                       r"|\.(onnx|dump|backup|pfx|key|pem|log|trace|har|jpe?g|mp4|webm|zip|pyc)$|screenshot",re.I)
PERSONAL = re.compile(rb"(?:(?:[A-Z]:[\\/]Users|(?:^|\s)/Users|/home)[\\/](?!Public\b|Default\b)[^/\\\s]+[\\/]|"
                      rb"[\w.+-]+@(?:gmail|hotmail|outlook|yahoo)\.com\b)",re.I)
TOKENS = re.compile(rb"(?:AKIA[A-Z0-9]{16}|github_pat_\w{50,}|eyJ[\w-]{20,}\.[\w-]{20,}\.[\w-]{20,})")
PNG = b"\x89PNG\r\n\x1a\n"


def check(ok):
    if not ok:
        raise ValueError("Handoff blocked")


def git(*args):
    return sp.check_output(["git",*args],cwd=ROOT,timeout=60)


# Reviewed rendered copies only. Any new binary requires another content review.
PDF = {
    "docs/Defense.pdf": "79b18359cc0f4cd771bf85a49ab038926f760120a10c5770b6b63da7847c2be1",
    "docs/Report.pdf": "7a6f9b04dd12521425ff484d5c8c672f45ad0cd50710e6e21da07db4ea73c730",
}
PAGES = {"docs/Report.html", "docs/Defense.html"}
FROZEN = "2022fea1ccff13fc0424bbb4fd3467500d5845fa"


def risk(name,data):
    if FORBIDDEN.search(name):
        return "path"
    if SECRET.search(data) or TOKENS.search(data):
        return "credential"
    if name in PDF:
        return "reviewed_pdf" if sha256(data).hexdigest() == PDF[name] else "binary"
    if data.startswith(PNG) and name.lower().endswith(".png"):
        return "diagram"
    if b"\x00" in data:
        return "binary"
    if PERSONAL.search(data):
        return "personal"
    return "text"


def history():
    objects = git("rev-list","--objects","--all")
    names = {line.partition(b" ")[0]:line.partition(b" ")[2].decode() for line in objects.splitlines()}
    result = Counter()
    with sp.Popen(["git","cat-file","--batch"],cwd=ROOT,stdin=sp.PIPE,stdout=sp.PIPE) as process:
        for oid,name in names.items():
            process.stdin.write(oid+b"\n")
            process.stdin.flush()
            _,kind,size = process.stdout.readline().split()
            data = process.stdout.read(int(size))
            check(process.stdout.read(1)==b"\n")
            if kind==b"blob":
                result[risk(name,data)] += 1
        process.stdin.close()
        check(process.wait(timeout=10)==0)
    print("reachable blobs",sorted(result.items()),flush=True)
    check(set(result)<={"diagram","text","reviewed_pdf"})


def inventory(rev):
    output = {}
    counts = Counter()
    links = 0
    paths = git("ls-tree","-r","--name-only",rev).decode().splitlines()
    with zipfile.ZipFile(io.BytesIO(git("archive","--format=zip",rev))) as source:
        for name in paths:
            path = Path(name)
            check(not path.is_absolute() and ".." not in path.parts and "\\" not in name and ":" not in name)
            data = source.read(name)
            level = risk(name,data)
            counts[level] += 1
            if level not in ("text","diagram","reviewed_pdf"):
                continue
            check(name in ROOT_FILES or name in PAGES or name in PDF
                  or name == "tests/database/lifecycle_contracts.txt"
                  or path.suffix in TYPES.get(path.parts[0],set()))
            if level=="diagram" or name.endswith(".drawio"):
                check(str(path.with_suffix(".drawio")).replace("\\","/") in paths and
                      name.rsplit(".",1)[0]+".png" in paths)
            if name.endswith(".md"):
                for link in re.findall(r"\]\(([^)#\s]+)(?:#[^\s)]*)?\)",data.decode("utf-8-sig")):
                    if ":" not in link:
                        links += 1
                        target = ((ROOT/name).parent/link).resolve().relative_to(ROOT).as_posix()
                        check(target in paths or any(p.startswith(target.rstrip("/")+"/") for p in paths))
            output[name] = data
    print("tracked",sorted(counts.items()),"local links",links,flush=True)
    check(len(output)==len(paths) and len(set(map(str.lower,paths)))==len(paths))
    return output


def export(files, folder, destination=None):
    with io.BytesIO() as buffer:
        with zipfile.ZipFile(buffer,"w") as archive:
            for name in sorted(files):
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                archive.writestr(entry,files[name])
        digest = sha256(buffer.getvalue()).hexdigest()
        if destination is not None:
            with destination.open("xb") as stream:
                stream.write(buffer.getvalue())
            buffer = io.BytesIO(destination.read_bytes())
            check(sha256(buffer.getvalue()).hexdigest() == digest)
        with zipfile.ZipFile(buffer) as archive:
            check(archive.namelist()==sorted(files) and not archive.comment)
            check(all(not entry.extra and not entry.comment and entry.date_time==(1980,1,1,0,0,0)
                      and entry.external_attr == 0o100644 << 16 for entry in archive.infolist()))
            for name in archive.namelist():
                check(risk(name,archive.read(name)) in ("text","diagram","reviewed_pdf"))
            archive.extractall(folder)
    hashes = {p.relative_to(folder).as_posix():sha256(p.read_bytes()).digest()
              for p in folder.rglob("*") if p.is_file()}
    check(hashes=={name:sha256(data).digest() for name,data in files.items()})
    check((ROOT_FILES|{"frontend/package.json","database/Invoke-Migrations.ps1",
                       "tests/database/local_demo.py","backend/main.py","firmware/README.md"})<=set(hashes))
    return digest


def run():
    for name,body,expected in [("x",b"C:"+b"/Users/example/file","personal"),(".env",b"","path"),("a.onnx",b"","path"),
                               ("x",b"ghp_"+b"t"*35,"credential"),("a",b"\x00","binary"),
                               ("a",b"example"+b"@gmail.com","personal"),
                               ("b",b"-----BEGIN "+b"PRIVATE KEY-----","credential")]:
        check(risk(name,body)==expected)
    rev = git("rev-parse","HEAD").decode().strip()
    check(not git("status","--porcelain","--untracked-files=no"))
    history()
    files = inventory(rev)
    with tempfile.TemporaryDirectory() as tmp:
        a,b = (export(files,Path(tmp)/n) for n in ("A","B"))
        check(a==b)
    check(not Path(tmp).exists())
    print("170 passed:",rev,len(files),a,"two ephemeral exports, submission blocked")


def stage():
    check(git("rev-parse",FROZEN).decode().strip() == FROZEN)
    check(risk("docs/Report.pdf",b"unexpected") == "binary")
    history()
    parent = Path(os.environ["LOCALAPPDATA"]) / "FaceAccess"
    check(parent.is_absolute() and not parent.resolve().is_relative_to(ROOT))
    folder = Path(tempfile.mkdtemp(prefix="review-180-",dir=parent))
    archives = []
    for label in ("A","B"):
        files = inventory(FROZEN)
        required = {"API.md","Installation.md","UserManual.md","TestResults.md","TechStack.md",
                    "Demonstration.md","DeliveryReview.md","ReleaseReview.md","Requirements.md"}
        check({"docs/"+name for name in required} | PAGES | set(PDF) <= files.keys())
        check(sum(name.endswith(".drawio") for name in files) == 8)
        rows = ["path\tbytes\tsha256\tdisposition"]
        for name,data in sorted(files.items()):
            group = name.partition("/")[0]
            kind = {"tests":"verification","docs":"documentation"}.get(group,"source or setup")
            rows.append(f"{name}\t{len(data)}\t{sha256(data).hexdigest()}\t{kind} | private review")
        files["MANIFEST.tsv"] = ("\n".join(rows)+"\n").encode()
        archives.append(export(files,folder/label,folder/(label+".zip")))
    check(archives[0] == archives[1])
    print(folder.name,len(rows)-1,"payload files",archives[0],"manifest",sha256(files["MANIFEST.tsv"]).hexdigest())
    print("Private review only. Submission blocked.")


if __name__=="__main__":
    with held():
        if sys.argv[1:] == ["--stage-180"]:
            stage()
        else:
            check(len(sys.argv) == 1)
            run()
