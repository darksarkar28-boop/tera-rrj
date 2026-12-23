"""Build or verify/import an operator-pinned offline Linux/amd64 appliance archive."""
import argparse
import email
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
BASE = "python@sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7"
SHA = re.compile(r"[0-9a-f]{64}")
MAX_ARCHIVE = 2*1024**3


def require(ok):
    if not ok:
        raise ValueError("invalid or unverified appliance artifact")


def encode(obj):
    return (json.dumps(obj,sort_keys=True,indent=2)+"\n").encode()


def checked_open(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    stream=os.fdopen(fd,"rb")
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0<info.st_size<=limit)
        return stream
    except BaseException:
        stream.close()
        raise


def sha_stream(stream):
    h=hashlib.sha256()
    size=0
    while data:=stream.read(1024*1024):
        size+=len(data)
        require(size<=MAX_ARCHIVE)
        h.update(data)
    return h.hexdigest()


def sha_file(path,limit=MAX_ARCHIVE):
    with checked_open(path,limit) as stream:
        return sha_stream(stream)


def docker(*args, **kwargs):
    return subprocess.run(["docker",*args],check=True,timeout=600,**kwargs)


def image_id(tag):
    result=docker("image","inspect","--format","{{.Id}}",tag,stdout=subprocess.PIPE,text=True)
    identity=result.stdout.strip()
    require(identity.startswith("sha256:") and SHA.fullmatch(identity[7:]))
    return identity


def compose(tag):
    return {"services":{"document-probe":{
        "image":tag,"pull_policy":"never","network_mode":"none","read_only":True,
        "user":"65532:65532","cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
        "pids_limit":64,"mem_limit":"768m","cpus":2.0,"init":True,
        "tmpfs":["/tmp:rw,noexec,nosuid,nodev,size=16m"]}}}


def wheel_inventory(wheels):
    expected={}
    for line in (ROOT/"requirements.lock").read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        match=re.fullmatch(r"([^=]+)==([^ ]+) --hash=sha256:([0-9a-f]{64})",line)
        require(match is not None)
        name,version,dig=match.groups()
        require(dig not in expected)
        expected[dig]=(name,version)
    files=list(Path(wheels).iterdir())
    require(len(files)==len(expected))
    inventory=[]
    for p in sorted(files):
        require(p.suffix==".whl")
        dig=sha_file(p,128*1024**2)
        require(dig in expected)
        name,version=expected.pop(dig)
        with zipfile.ZipFile(p) as wheel:
            metadata=[x for x in wheel.namelist() if x.endswith(".dist-info/METADATA")]
            require(len(metadata)==1 and wheel.getinfo(metadata[0]).file_size<=1024*1024)
            msg=email.message_from_bytes(wheel.read(metadata[0]))
            require(msg["Name"]==name and msg["Version"]==version)
            license_files=[x for x in wheel.namelist() if "/licenses/" in x or x.lower().endswith(("/license","/license.txt"))]
            inventory.append({"name":name,"version":version,"wheel":p.name,"sha256":dig,
                              "declared_license":msg["License-Expression"] or msg["License"] or None,
                              "license_files":license_files})
    require(not expected)
    return inventory


def build(wheels,out):
    out=Path(out)
    require(not out.exists())
    inventory=wheel_inventory(wheels)
    # Explicitly require pre-staged base. Building the layers uses no RUN networking.
    docker("image","inspect",BASE,stdout=subprocess.DEVNULL)
    out.mkdir()
    with tempfile.TemporaryDirectory() as folder:
        import shutil
        ctx=Path(folder)
        for name in ["Dockerfile","requirements.lock","worker.py","page-density.onnx.b64"]:
            shutil.copyfile(ROOT/name,ctx/name)
        (ctx/"wheelhouse").mkdir()
        for p in Path(wheels).iterdir():
            shutil.copyfile(p,ctx/"wheelhouse"/p.name)
        # Re-verify actual copied bytes, not only the original directory.
        require(wheel_inventory(ctx/"wheelhouse")==inventory)
        iid=ctx/"image.id"
        docker("build","--network=none","--pull=false","--platform=linux/amd64",
               "--iidfile",str(iid),str(ctx))
        identity=iid.read_text().strip()
        require(identity.startswith("sha256:") and SHA.fullmatch(identity[7:]))
        # Canonical content-derived tag, no reliance on a mutable external tag.
        tag="tera-rrj-sovereign:sha-"+identity[7:]
        docker("tag",identity,tag)
        require(image_id(tag)==identity)
        docker("save","-o",str(out/"image.tar"),tag)
    compose_bytes=encode(compose(tag))
    (out/"compose.json").write_bytes(compose_bytes)
    manifest={"format":"r34-f62-offline-v1","base":BASE,"platform":"linux/amd64",
              "image_id":identity,"tag":tag,"archive_sha256":sha_file(out/"image.tar"),
              "compose_sha256":hashlib.sha256(compose_bytes).hexdigest(),
              "requirements_sha256":sha_file(ROOT/"requirements.lock"),
              "python_wheels":inventory}
    (out/"bundle.json").write_bytes(encode(manifest))
    print(sha_file(out/"bundle.json"))


def verify(directory,expected):
    require(isinstance(expected,str) and SHA.fullmatch(expected))
    root=Path(directory)
    with checked_open(root/"bundle.json",1024*1024) as stream:
        raw=stream.read()
    require(hashlib.sha256(raw).hexdigest()==expected)
    manifest=json.loads(raw)
    require(manifest["format"]=="r34-f62-offline-v1" and manifest["base"]==BASE
            and manifest["platform"]=="linux/amd64")
    identity=manifest["image_id"]
    require(isinstance(identity,str) and identity.startswith("sha256:") and SHA.fullmatch(identity[7:]))
    tag="tera-rrj-sovereign:sha-"+identity[7:]
    require(manifest["tag"]==tag)
    expected_compose=encode(compose(tag))
    with checked_open(root/"compose.json",65536) as stream:
        raw_compose=stream.read()
    require(raw_compose==expected_compose and hashlib.sha256(raw_compose).hexdigest()==manifest["compose_sha256"])
    require(sha_file(root/"image.tar")==manifest["archive_sha256"])
    return manifest


def load(directory,expected):
    manifest=verify(directory,expected)
    # Supply the already opened, rechecked archive to docker without extracting it.
    with checked_open(Path(directory)/"image.tar",MAX_ARCHIVE) as archive:
        require(sha_stream(archive)==manifest["archive_sha256"])
        archive.seek(0)
        docker("load",stdin=archive)
    require(image_id(manifest["tag"])==manifest["image_id"])
    print(manifest["tag"])


def main():
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(dest="action",required=True)
    b=sub.add_parser("build")
    b.add_argument("--wheelhouse",required=True)
    b.add_argument("--out",required=True)
    for action in ["verify","load"]:
        a=sub.add_parser(action)
        a.add_argument("--bundle",required=True)
        a.add_argument("--expected-manifest-sha256",required=True)
    args=parser.parse_args()
    try:
        if args.action=="build":
            build(args.wheelhouse,args.out)
        elif args.action=="verify":
            manifest=verify(args.bundle,args.expected_manifest_sha256)
            print(manifest["image_id"])
        else:
            load(args.bundle,args.expected_manifest_sha256)
        return 0
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        print("Offline bundle verification/build/import failed",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
