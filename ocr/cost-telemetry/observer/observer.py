"""Single-scope local document telemetry: actual parser timings and OTLP/HTTP cumulative snapshots."""
import argparse
import bisect
import email.utils
import fcntl
import hashlib
import hmac
import http.client
import json
import math
import os
from pathlib import Path
import re
import resource
import sqlite3
import stat
import subprocess
import sys
import time
import uuid

MAX_SOURCE=16*1024**2
MAX_JOB_PAGES=20
MAX_SAMPLES=10000
MAX_JOBS=512
MAX_PENDING=64
MAX_WORDS=4096
MAX_OUTPUT=3*1024**2
TIERS=("fast_poppler","cpu_tesseract")
LATENCY_BOUNDS=(5,10,25,50,100,250,500,1000,2500,5000,10000,20000)
CONFIDENCE_BOUNDS=(20,40,60,80,100)


class Refused(Exception):
    pass


def require(ok):
    if not ok:
        raise Refused("Observer refused request")


def encode(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def sign(key,*items):
    return hmac.new(key,encode(items),hashlib.sha256).hexdigest()


def read_source(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as source:
        st=os.fstat(source.fileno())
        require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=MAX_SOURCE)
        data=source.read(MAX_SOURCE+1)
        require(len(data)<=MAX_SOURCE and data.startswith(b"%PDF-"))
        return data


def sealed(data):
    fd=os.memfd_create("observer-input",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(fd),"wb") as stream:
            stream.write(data)
        fcntl.fcntl(fd,getattr(fcntl,"F_ADD_SEALS",1033),15)
        return fd
    except BaseException:
        os.close(fd)
        raise


def limits():
    resource.setrlimit(resource.RLIMIT_CPU,(5,5))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_OUTPUT,MAX_OUTPUT))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))


def invoke(program,args,fd,deadline):
    remaining=deadline-time.monotonic()
    require(remaining>0)
    out=os.memfd_create("observer-output",os.MFD_CLOEXEC)
    try:
        command=["/usr/bin/"+program,*[f"/proc/self/fd/{fd}" if a=="@input" else str(a) for a in args]]
        p=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.DEVNULL,
                         pass_fds=(fd,),env={"PATH":"/usr/bin:/bin","LC_ALL":"C.UTF-8","OMP_THREAD_LIMIT":"1"},
                         preexec_fn=limits,timeout=remaining,check=False)
        require(p.returncode==0 and os.fstat(out).st_size<=MAX_OUTPUT)
        os.lseek(out,0,os.SEEK_SET)
        with os.fdopen(os.dup(out),"rb") as stream:
            return stream.read(MAX_OUTPUT+1)
    finally:
        os.close(out)


def pdf_pages(fd):
    info=invoke("pdfinfo",["@input"],fd,time.monotonic()+5).decode("utf-8")
    m=re.search(r"^Pages:\s+(\d+)\s*$",info,re.M)
    require(m and re.search(r"^Encrypted:\s+no\b",info,re.M))
    count=int(m.group(1))
    require(1<=count<=MAX_JOB_PAGES)
    return count


def process_page(fd,page,rates):
    began=time.monotonic_ns()
    deadline=time.monotonic()+15
    tier=TIERS[0]
    outcome="error"
    conf=[0]*(len(CONFIDENCE_BOUNDS)+1)
    confidence_sum=0.0
    try:
        text=invoke("pdftotext",["-f",page,"-l",page,"-enc","UTF-8","-nopgbrk","@input","-"],fd,deadline)
        if text.decode("utf-8").strip():
            outcome="ok"
        else:
            tier=TIERS[1]
            raster=invoke("pdftoppm",["-f",page,"-l",page,"-singlefile","-scale-to",1600,"-gray","@input"],fd,deadline)
            require(raster.startswith(b"P5"))
            image=sealed(raster)
            try:
                tsv=invoke("tesseract",["@input","stdout","-l","eng","--psm",6,"tsv"],image,deadline).decode("utf-8")
            finally:
                os.close(image)
            # Numeric word confidence only; never return or persist OCR text.
            rows=tsv.splitlines()
            require(0<len(rows)<=MAX_WORDS*6)
            values=[]
            for row in rows[1:]:
                fields=row.split("\t",11)
                require(len(fields)==12)
                if fields[0]=="5" and fields[11].strip():
                    value=float(fields[10])
                    require(math.isfinite(value) and 0<=value<=100 and len(values)<MAX_WORDS)
                    values.append(value)
            if values:
                for value in values:
                    conf[bisect.bisect_left(CONFIDENCE_BOUNDS,value)]+=1
                confidence_sum=math.fsum(values)
                outcome="ok"
    except (Refused,ValueError,OSError,subprocess.SubprocessError):
        # Raw command errors can contain document text and filesystem paths.
        conf=[0]*(len(CONFIDENCE_BOUNDS)+1)
        confidence_sum=0.0
    elapsed=(time.monotonic_ns()-began)/1_000_000
    require(math.isfinite(elapsed) and 0<=elapsed<=30000)
    # Versioned *estimated* successful-page price, not a billing ledger.
    return tier,outcome,elapsed,rates[tier] if outcome=="ok" else 0,conf,confidence_sum


def attrs(tier):
    return [{"key":"engine.tier","value":{"stringValue":tier}}]


def point(start,now,tier=None):
    p={"startTimeUnixNano":str(start),"timeUnixNano":str(now)}
    if tier is not None:
        p["attributes"]=attrs(tier)
    return p


def sum_metric(name,unit,points):
    return {"name":name,"unit":unit,"sum":{"aggregationTemporality":2,"isMonotonic":True,"dataPoints":points}}


def gauge_metric(name,unit,value,start,now):
    p=point(start,now)
    p["asDouble"]=float(value)
    return {"name":name,"unit":unit,"gauge":{"dataPoints":[p]}}


def histogram_metric(name,unit,points):
    return {"name":name,"unit":unit,"histogram":{"aggregationTemporality":2,"dataPoints":points}}


def histogram_point(start,now,tier,bounds,counts,total):
    return {**point(start,now,tier),"count":str(sum(counts)),"sum":total,
            "bucketCounts":[str(x) for x in counts],"explicitBounds":list(bounds)}


class Store:
    def __init__(self,path,key,scope,rates):
        require(len(key)==32 and 1<=len(scope)<=128 and set(rates)==set(TIERS))
        require(all(type(x) is int and 0<=x<=1_000_000 for x in rates.values()))
        self.key=key
        self.scope=scope
        self.rates=rates
        self.path=Path(path)
        self.lock=os.open(str(path)+".lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if self.path.exists() or self.path.is_symlink():
                require(stat.S_ISREG(self.path.lstat().st_mode))
            self.db=sqlite3.connect(path,timeout=2)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS meta(scope_key TEXT NOT NULL, start_ns INTEGER NOT NULL,
                instance TEXT NOT NULL, last_ns INTEGER NOT NULL, retry_ns INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs(job TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, pages INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS samples(job TEXT NOT NULL,page INTEGER NOT NULL,tier TEXT NOT NULL,
                outcome TEXT NOT NULL,elapsed REAL NOT NULL,estimate INTEGER NOT NULL,conf TEXT NOT NULL,
                conf_sum REAL NOT NULL,PRIMARY KEY(job,page));
            CREATE TABLE IF NOT EXISTS outbox(seq INTEGER PRIMARY KEY,time_ns INTEGER NOT NULL,
                alert INTEGER NOT NULL,body BLOB NOT NULL,state TEXT NOT NULL,ack_ns INTEGER);
            """)
            expected=sign(key,"scope/pricing-v1",scope,rates)
            row=self.db.execute("SELECT * FROM meta").fetchone()
            if row is None:
                start=time.time_ns()
                with self.db:
                    self.db.execute("INSERT INTO meta VALUES (?,?,?,?,?)",(expected,start,uuid.uuid4().hex,start,0))
            else:
                require(hmac.compare_digest(row[0],expected))
        except BaseException:
            if hasattr(self,"db"):
                self.db.close()
            os.close(self.lock)
            raise

    def close(self):
        self.db.close()
        os.close(self.lock)

    def job(self,job_id,data,pages):
        require(isinstance(job_id,str) and 1<=len(job_id)<=128)
        key=sign(self.key,"job",self.scope,job_id)
        fingerprint=sign(self.key,"source",self.scope,hashlib.sha256(data).hexdigest())
        existing=self.db.execute("SELECT fingerprint,pages FROM jobs WHERE job=?",(key,)).fetchone()
        if existing:
            require(existing==(fingerprint,pages))
        else:
            require(self.db.execute("SELECT count(*) FROM jobs").fetchone()[0]<MAX_JOBS)
            with self.db:
                self.db.execute("INSERT INTO jobs VALUES (?,?,?)",(key,fingerprint,pages))
        return key

    def pending(self):
        return self.db.execute("SELECT count(*) FROM outbox WHERE state='pending'").fetchone()[0]

    def done(self,job,page):
        return self.db.execute("SELECT 1 FROM samples WHERE job=? AND page=?",(job,page)).fetchone() is not None

    def snapshot(self,now):
        _,start,instance,_,_=self.db.execute("SELECT * FROM meta").fetchone()
        page_points=[];error_points=[];cost_points=[];lat_points=[];conf_points=[];p95_points=[];unit_cost_points=[]
        all_count=0;all_errors=0
        for tier in TIERS:
            rows=self.db.execute("SELECT outcome,elapsed,estimate,conf,conf_sum FROM samples WHERE tier=?",(tier,)).fetchall()
            count=len(rows)
            errors=sum(r[0]=="error" for r in rows)
            total=sum(r[2] for r in rows)
            all_count+=count;all_errors+=errors
            # Bounds are fixed by process configuration rather than arbitrary labels.
            for target,v in [(page_points,count),(error_points,errors),(cost_points,total)]:
                target.append({**point(start,now,tier),"asInt":str(v)})
            if count:
                ordered=sorted(r[1] for r in rows)
                p95_points.append({**point(start,now,tier),"asDouble":ordered[math.ceil(count*0.95)-1]})
            if count>errors:
                unit_cost_points.append({**point(start,now,tier),"asDouble":total/(count-errors)})
            latency=[0]*(len(LATENCY_BOUNDS)+1);confidence=[0]*(len(CONFIDENCE_BOUNDS)+1)
            for row in rows:
                latency[bisect.bisect_left(LATENCY_BOUNDS,row[1])]+=1
                for i,n in enumerate(json.loads(row[3])):
                    confidence[i]+=n
            lat_points.append(histogram_point(start,now,tier,LATENCY_BOUNDS,latency,math.fsum(r[1] for r in rows)))
            conf_points.append(histogram_point(start,now,tier,CONFIDENCE_BOUNDS,confidence,math.fsum(r[4] for r in rows)))
        alert=all_count>=5 and all_errors*100>=5*all_count
        metrics=[sum_metric("r34.document.pages","{page}",page_points),
                 sum_metric("r34.document.errors","{page}",error_points),
                 sum_metric("r34.document.estimated_cost_micros","1",cost_points),
                 histogram_metric("r34.document.page_latency","ms",lat_points),
                 histogram_metric("r34.document.ocr_word_confidence","%",conf_points),
                 {"name":"r34.document.page_latency_p95","unit":"ms","gauge":{"dataPoints":p95_points}},
                 {"name":"r34.document.estimated_cost_per_successful_page_micros","unit":"1","gauge":{"dataPoints":unit_cost_points}},
                 gauge_metric("r34.document.error_alert","1",alert,start,now),
                 gauge_metric("r34.document.cer_known","1",0,start,now)]
        payload={"resourceMetrics":[{"resource":{"attributes":[
            {"key":"service.name","value":{"stringValue":"tera-rrj-document-observer"}},
            {"key":"service.instance.id","value":{"stringValue":instance}}]},
            "scopeMetrics":[{"scope":{"name":"tera-rrj.r34.f63","version":"1"},"metrics":metrics}]}]}
        return encode(payload),alert

    def record(self,job,page,sample):
        require(self.pending()<MAX_PENDING)
        require(self.db.execute("SELECT count(*) FROM samples").fetchone()[0]<MAX_SAMPLES)
        if self.done(job,page):
            return False
        tier,outcome,elapsed,price,conf,conf_sum=sample
        require(tier in TIERS and outcome in ("ok","error") and 0<=elapsed<=30000
                and price==(self.rates[tier] if outcome=="ok" else 0)
                and len(conf)==len(CONFIDENCE_BOUNDS)+1 and all(type(n) is int and n>=0 for n in conf)
                and sum(conf)<=MAX_WORDS and math.isfinite(conf_sum) and 0<=conf_sum<=100*sum(conf))
        with self.db:
            self.db.execute("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?)",
                            (job,page,tier,outcome,elapsed,price,encode(conf).decode(),conf_sum))
            last=self.db.execute("SELECT last_ns FROM meta").fetchone()[0]
            now=max(last+1,time.time_ns())
            self.db.execute("UPDATE meta SET last_ns=?",(now,))
            payload,alert=self.snapshot(now)
            self.db.execute("INSERT INTO outbox(time_ns,alert,body,state) VALUES (?,?,?,'pending')",
                            (now,int(alert),payload))
        return True

    def flush(self,port):
        require(type(port) is int and 1<=port<=65535)
        if self.db.execute("SELECT retry_ns FROM meta").fetchone()[0]>time.time_ns():
            return self.status()
        # Bounded single publisher; cumulative snapshots retain original observation timestamp.
        while row:=self.db.execute("SELECT seq,body FROM outbox WHERE state='pending' ORDER BY seq LIMIT 1").fetchone():
            seq,body=row
            try:
                connection=http.client.HTTPConnection("127.0.0.1",port,timeout=1.5)
                try:
                    connection.request("POST","/v1/metrics",body=body,
                                       headers={"Content-Type":"application/json","Accept":"application/json"})
                    response=connection.getresponse()
                    raw=response.read(65537)
                    status=response.status
                    retry_after=response.getheader("Retry-After")
                finally:
                    connection.close()
            except (OSError,http.client.HTTPException):
                self.defer_retry(None)
                break
            if status in (429,502,503,504):
                self.defer_retry(retry_after)
                break
            state="rejected"
            if status==200 and len(raw)<=65536:
                try:
                    result=json.loads(raw)
                    if isinstance(result,dict) and not result.get("partialSuccess"):
                        state="acked"
                except (ValueError,TypeError):
                    pass
            with self.db:
                self.db.execute("UPDATE outbox SET state=?,ack_ns=? WHERE seq=?",
                                (state,time.time_ns() if state=="acked" else None,seq))
        return self.status()

    def defer_retry(self,header):
        delay=1.0
        if header:
            try:
                delay=max(delay,float(int(header)))
            except (ValueError,OverflowError):
                try:
                    delay=max(delay,email.utils.parsedate_to_datetime(header).timestamp()-time.time())
                except (ValueError,TypeError,OverflowError):
                    pass
        with self.db:
            # Never issue requests before the server's requested retry time.
            now=time.time_ns()
            retry=now+int(min(delay,(2**63-1-now)/1_000_000_000)*1_000_000_000)
            retry=min(2**63-1,retry)
            self.db.execute("UPDATE meta SET retry_ns=?",(retry,))

    def status(self):
        count,errors,cost=self.db.execute(
            "SELECT count(*),coalesce(sum(outcome='error'),0),coalesce(sum(estimate),0) FROM samples").fetchone()
        first=self.db.execute("SELECT time_ns FROM outbox WHERE alert=1 ORDER BY seq LIMIT 1").fetchone()
        ack=self.db.execute("SELECT ack_ns FROM outbox WHERE alert=1 AND state='acked' ORDER BY seq LIMIT 1").fetchone()
        ms=None if first is None or ack is None or ack[0]<first[0] else (ack[0]-first[0])/1_000_000
        return {"pages":count,"errors":errors,"estimated_cost_micros":cost,"cer_known":False,
                "pending":self.pending(),
                "rejected":self.db.execute("SELECT count(*) FROM outbox WHERE state='rejected'").fetchone()[0],
                "acked":self.db.execute("SELECT count(*) FROM outbox WHERE state='acked'").fetchone()[0],
                "first_alert_collector_ack_ms":ms}


def observe(store,path,job_id,port):
    data=read_source(path)
    fd=sealed(data)
    try:
        count=pdf_pages(fd)
        job=store.job(job_id,data,count)
        for page in range(1,count+1):
            if store.done(job,page):
                continue
            require(store.pending()<MAX_PENDING)
            require(store.db.execute("SELECT count(*) FROM samples").fetchone()[0]<MAX_SAMPLES)
            store.record(job,page,process_page(fd,page,store.rates))
            if port:
                store.flush(port)
    finally:
        os.close(fd)
    return store.status()


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--db",required=True)
    p.add_argument("--scope",required=True)
    p.add_argument("--fast-micros",type=int,required=True)
    p.add_argument("--ocr-micros",type=int,required=True)
    p.add_argument("--port",type=int,default=4318)
    sub=p.add_subparsers(dest="action",required=True)
    o=sub.add_parser("observe")
    o.add_argument("pdf")
    o.add_argument("--job",required=True)
    sub.add_parser("flush")
    sub.add_parser("status")
    args=p.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    store=None
    try:
        key=bytes.fromhex(os.environ.pop("R34_OBSERVER_KEY",""))
        require(0<=args.port<=65535)
        store=Store(args.db,key,args.scope,dict(zip(TIERS,[args.fast_micros,args.ocr_micros])))
        if args.action=="observe":
            result=observe(store,args.pdf,args.job,args.port)
        elif args.action=="flush":
            result=store.flush(args.port)
        else:
            result=store.status()
        print(encode(result).decode())
        return 0
    except (Refused,OSError,ValueError,sqlite3.Error,subprocess.SubprocessError):
        print("Observer refused request or failed",file=sys.stderr)
        return 2
    finally:
        if store is not None:
            store.close()

if __name__=="__main__":
    sys.exit(main())
