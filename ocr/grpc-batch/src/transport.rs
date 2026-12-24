//! Opt-in local Tonic + Redis Streams execution path. Not the legacy WAL adapter.
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

use redis::{
    AsyncCommands,
    aio::ConnectionManager,
    streams::{StreamAutoClaimReply, StreamPendingCountReply, StreamReadReply},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::time::timeout;
use tonic::{Request, Response, Status};

pub mod proto {
    tonic::include_proto!("rrj.f50.v1");
}
use proto::{JobStatus, StatusRequest, SubmitReply, SubmitRequest, batch_server::Batch};

const GROUP: &str = "f50-workers";
const MAX_PAGES: u32 = 1000;
const MAX_QUEUE: u32 = 4096;
const MAX_JOBS: u32 = 4096;
const MAX_PDF: usize = 16 * 1024 * 1024;
const MAX_TEXT: u64 = 1024 * 1024;
const REDIS_DEADLINE: Duration = Duration::from_secs(3);

fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn job_id(tenant: &str, idem: &str) -> String {
    blake3::hash(&serde_json::to_vec(&(tenant, idem)).expect("strings serialize"))
        .to_hex()
        .to_string()
}
fn fingerprint(artifact: &Artifact) -> String {
    blake3::hash(
        &serde_json::to_vec(&(&artifact.handle, &artifact.sha256, artifact.pages))
            .expect("manifest serializes"),
    )
    .to_hex()
    .to_string()
}

#[derive(Clone)]
pub struct Credential {
    pub tenant: String,
    pub token_sha256: String,
}

#[derive(Clone)]
pub struct Artifact {
    pub handle: String,
    pub sha256: String,
    pub pages: u32,
    bytes: Arc<Vec<u8>>,
}

impl Artifact {
    /// Operator-provisioned immutable PDF bytes, verified before job admission.
    pub fn from_bytes(
        handle: String,
        sha256: String,
        pages: u32,
        bytes: Vec<u8>,
    ) -> Result<Self, &'static str> {
        if !label(&handle)
            || !digest(&sha256)
            || !(1..=MAX_PAGES).contains(&pages)
            || bytes.len() > MAX_PDF
            || !bytes.starts_with(b"%PDF-")
            || hex::encode(Sha256::digest(&bytes)) != sha256
        {
            return Err("invalid artifact manifest");
        }
        let info = pdf_command(&bytes, "pdfinfo", &[])?;
        let text = std::str::from_utf8(&info).map_err(|_| "invalid pdfinfo output")?;
        let actual = text.lines().find_map(|l| {
            l.strip_prefix("Pages:")
                .and_then(|v| v.trim().parse::<u32>().ok())
        });
        if actual != Some(pages) {
            return Err("artifact page count differs");
        }
        Ok(Self {
            handle,
            sha256,
            pages,
            bytes: Arc::new(bytes),
        })
    }
    pub fn from_file(
        handle: String,
        sha256: String,
        pages: u32,
        path: &Path,
    ) -> Result<Self, &'static str> {
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| "artifact open failed")?;
        let file = File::from(fd);
        if !file
            .metadata()
            .map_err(|_| "artifact stat failed")?
            .is_file()
        {
            return Err("artifact is not a regular file");
        }
        let mut bytes = Vec::new();
        file.take((MAX_PDF + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "artifact read failed")?;
        Self::from_bytes(handle, sha256, pages, bytes)
    }
    pub fn byte_len(&self) -> usize {
        self.bytes.len()
    }
    fn page_bytes(&self, page: u32) -> Result<u64, &'static str> {
        if !(1..=self.pages).contains(&page) {
            return Err("page outside manifest");
        }
        let page = page.to_string();
        let text = pdf_command(
            &self.bytes,
            "pdftotext",
            &["-f", &page, "-l", &page, "-enc", "UTF-8"],
        )?;
        let text = std::str::from_utf8(&text).map_err(|_| "invalid page UTF-8")?;
        Ok(text
            .trim_matches(|c: char| c.is_whitespace() || c == '\x0c')
            .len() as u64)
    }
}

fn anonymous(name: &str) -> Result<File, &'static str> {
    rustix::fs::memfd_create(name, rustix::fs::MemfdFlags::CLOEXEC)
        .map(File::from)
        .map_err(|_| "anonymous descriptor unavailable")
}
fn pdf_command(bytes: &[u8], program: &str, flags: &[&str]) -> Result<Vec<u8>, &'static str> {
    // Only fixed executable names and page numbers, no user URI or path.
    let exe = match program {
        "pdfinfo" => "/usr/bin/pdfinfo",
        "pdftotext" => "/usr/bin/pdftotext",
        _ => return Err("unsupported worker"),
    };
    let mut input = anonymous("f50-source")?;
    input
        .write_all(bytes)
        .map_err(|_| "artifact descriptor write failed")?;
    input
        .seek(SeekFrom::Start(0))
        .map_err(|_| "artifact descriptor seek failed")?;
    let mut output = anonymous("f50-output")?;
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.args([
        "--kill-after=1s",
        "8s",
        "/usr/bin/prlimit",
        "--cpu=6:6",
        "--as=1073741824:1073741824",
        "--fsize=1048576:1048576",
        "--core=0:0",
        "--",
        exe,
    ])
    .args(flags)
    .arg("-");
    if program == "pdftotext" {
        cmd.arg("-");
    }
    let status = cmd
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(
            output.try_clone().map_err(|_| "descriptor clone failed")?,
        ))
        .stderr(Stdio::null())
        .status()
        .map_err(|_| "page process failed")?;
    if !status.success() {
        return Err("page process rejected input or exceeded limits");
    }
    output
        .seek(SeekFrom::Start(0))
        .map_err(|_| "output seek failed")?;
    let mut data = Vec::new();
    output
        .take(MAX_TEXT + 1)
        .read_to_end(&mut data)
        .map_err(|_| "output read failed")?;
    if data.len() as u64 >= MAX_TEXT {
        return Err("page output exceeded limits");
    }
    Ok(data)
}

#[derive(Clone)]
pub struct Registry {
    credentials: Arc<Vec<([u8; 32], String)>>,
    artifacts: Arc<HashMap<(String, String), Artifact>>,
}
impl Registry {
    pub fn new(
        credentials: Vec<Credential>,
        artifacts: Vec<(String, Artifact)>,
    ) -> Result<Self, &'static str> {
        if credentials.is_empty()
            || credentials.len() > 64
            || artifacts.is_empty()
            || artifacts.len() > 64
        {
            return Err("registry limits");
        }
        let mut auth = Vec::new();
        for c in credentials {
            if !label(&c.tenant) || !digest(&c.token_sha256) {
                return Err("invalid credential");
            }
            let hash: [u8; 32] = hex::decode(c.token_sha256)
                .map_err(|_| "invalid credential")?
                .try_into()
                .map_err(|_| "invalid credential")?;
            if auth.iter().any(|(h, _)| h == &hash) {
                return Err("duplicate credential");
            }
            auth.push((hash, c.tenant));
        }
        let mut available = HashMap::new();
        let mut size = 0usize;
        for (tenant, artifact) in artifacts {
            if !auth.iter().any(|(_, t)| t == &tenant) {
                return Err("artifact tenant not registered");
            }
            size = size
                .checked_add(artifact.bytes.len())
                .ok_or("registry size")?;
            if size > 64 * 1024 * 1024
                || available
                    .insert((tenant, artifact.handle.clone()), artifact)
                    .is_some()
            {
                return Err("artifact registry limits");
            }
        }
        Ok(Self {
            credentials: Arc::new(auth),
            artifacts: Arc::new(available),
        })
    }
    fn tenant<T>(&self, req: &Request<T>) -> Result<String, Status> {
        let raw = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("invalid credential"))?;
        if !(32..=128).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Status::unauthenticated("invalid credential"));
        }
        let hash: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
        let mut found = None;
        for (expected, tenant) in self.credentials.iter() {
            if bool::from(hash.ct_eq(expected)) {
                found = Some(tenant.clone());
            }
        }
        found.ok_or_else(|| Status::unauthenticated("invalid credential"))
    }
    fn artifact(&self, tenant: &str, handle: &str) -> Option<&Artifact> {
        self.artifacts
            .get(&(tenant.to_string(), handle.to_string()))
    }
}

#[derive(Clone)]
pub struct Broker {
    conn: ConnectionManager,
    prefix: String,
    reclaim_cursor: Arc<tokio::sync::Mutex<String>>,
}
impl Broker {
    /// Only operator-selected loopback Redis; production TLS/ACL contract remains separate.
    pub async fn connect(port: u16, namespace: &str) -> Result<Self, Status> {
        if !label(namespace) || port == 0 {
            return Err(Status::invalid_argument("invalid broker configuration"));
        }
        let client =
            redis::Client::open(format!("redis://127.0.0.1:{port}/")).map_err(|_| unavailable())?;
        let mut conn = timeout(REDIS_DEADLINE, ConnectionManager::new(client))
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?;
        let prefix = format!("f50:{namespace}:");
        let stream = format!("{prefix}stream");
        let init: redis::RedisResult<String> = timeout(
            REDIS_DEADLINE,
            redis::cmd("XGROUP")
                .arg("CREATE")
                .arg(&stream)
                .arg(GROUP)
                .arg("0")
                .arg("MKSTREAM")
                .query_async(&mut conn),
        )
        .await
        .map_err(|_| unavailable())?;
        if let Err(e) = init
            && e.code() != Some("BUSYGROUP")
        {
            return Err(unavailable());
        }
        Ok(Self {
            conn,
            prefix,
            reclaim_cursor: Arc::new(tokio::sync::Mutex::new("0-0".into())),
        })
    }
    fn stream(&self) -> String {
        format!("{}stream", self.prefix)
    }
    fn jobs(&self) -> String {
        format!("{}jobs", self.prefix)
    }
    fn key(&self, tenant: &str, id: &str) -> String {
        format!("{}job:{}:{}", self.prefix, tenant, id)
    }
    async fn enqueue(&self, tenant: &str, id: &str, artifact: &Artifact) -> Result<bool, Status> {
        let mut c = self.conn.clone();
        let code: i32 = timeout(
            REDIS_DEADLINE,
            redis::Script::new(ENQUEUE)
                .key(self.stream())
                .key(self.key(tenant, id))
                .key(self.jobs())
                .arg(tenant)
                .arg(id)
                .arg(&artifact.handle)
                .arg(&artifact.sha256)
                .arg(artifact.pages)
                .arg(fingerprint(artifact))
                .arg(MAX_QUEUE)
                .arg(MAX_JOBS)
                .invoke_async(&mut c),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        match code {
            0 => Ok(false),
            1 => Ok(true),
            -1 => Err(Status::already_exists(
                "idempotency key reused with different artifact",
            )),
            -2 => Err(Status::resource_exhausted("batch capacity reached")),
            _ => Err(unavailable()),
        }
    }
    async fn record(&self, tenant: &str, id: &str) -> Result<HashMap<String, String>, Status> {
        let mut c = self.conn.clone();
        let record: HashMap<String, String> =
            timeout(REDIS_DEADLINE, c.hgetall(self.key(tenant, id)))
                .await
                .map_err(|_| unavailable())?
                .map_err(|_| unavailable())?;
        if record.is_empty() {
            return Err(Status::not_found("batch not found"));
        }
        Ok(record)
    }
    async fn get(&self, tenant: &str, id: &str) -> Result<JobStatus, Status> {
        let r = self.record(tenant, id).await?;
        let val = |k| r.get(k).ok_or_else(unavailable);
        Ok(JobStatus {
            job_id: id.into(),
            state: val("state")?.clone(),
            total_pages: val("total")?.parse().map_err(|_| unavailable())?,
            completed_pages: val("completed")?.parse().map_err(|_| unavailable())?,
            failed_pages: val("failed")?.parse().map_err(|_| unavailable())?,
            text_bytes: val("bytes")?.parse().map_err(|_| unavailable())?,
        })
    }
    async fn cancel(&self, tenant: &str, id: &str) -> Result<JobStatus, Status> {
        let mut c = self.conn.clone();
        let exists: i32 = timeout(
            REDIS_DEADLINE,
            redis::Script::new(CANCEL)
                .key(self.key(tenant, id))
                .invoke_async(&mut c),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        if exists == 0 {
            return Err(Status::not_found("batch not found"));
        }
        self.get(tenant, id).await
    }
    async fn claim(
        &self,
        consumer: &str,
        min_idle_ms: u64,
    ) -> Result<Option<redis::streams::StreamId>, Status> {
        let mut c = self.conn.clone();
        let mut cursor = self.reclaim_cursor.lock().await;
        let pending: StreamAutoClaimReply = timeout(
            REDIS_DEADLINE,
            redis::cmd("XAUTOCLAIM")
                .arg(self.stream())
                .arg(GROUP)
                .arg(consumer)
                .arg(min_idle_ms)
                .arg(cursor.as_str())
                .arg("COUNT")
                .arg(1)
                .query_async(&mut c),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        *cursor = pending.next_stream_id;
        drop(cursor);
        if let Some(item) = pending.claimed.into_iter().next() {
            return Ok(Some(item));
        }
        let reply: StreamReadReply = timeout(
            REDIS_DEADLINE,
            redis::cmd("XREADGROUP")
                .arg("GROUP")
                .arg(GROUP)
                .arg(consumer)
                .arg("COUNT")
                .arg(1)
                .arg("STREAMS")
                .arg(self.stream())
                .arg(">")
                .query_async(&mut c),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        Ok(reply.keys.into_iter().flat_map(|k| k.ids).next())
    }
    async fn finish(
        &self,
        consumer: &str,
        entry: &str,
        tenant: &str,
        id: &str,
        page: u32,
        result: Result<u64, &'static str>,
    ) -> Result<bool, Status> {
        let mut c = self.conn.clone();
        let (ok, bytes) = match result {
            Ok(bytes) => (1, bytes),
            Err(_) => (0, 0),
        };
        let code: i32 = timeout(
            REDIS_DEADLINE,
            redis::Script::new(FINISH)
                .key(self.stream())
                .key(self.key(tenant, id))
                .arg(GROUP)
                .arg(consumer)
                .arg(entry)
                .arg(page)
                .arg(ok)
                .arg(bytes)
                .arg(tenant)
                .arg(id)
                .invoke_async(&mut c),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        Ok(code == 1)
    }
    /// One page per call; crash or uncertain broker response leaves the pending
    /// entry for reclaim. Delivery is at-least-once; result accounting is once.
    pub async fn worker_step(&self, registry: &Registry, consumer: &str) -> Result<bool, Status> {
        self.worker_step_with_lease(registry, consumer, 30_000)
            .await
    }
    async fn worker_step_with_lease(
        &self,
        registry: &Registry,
        consumer: &str,
        lease: u64,
    ) -> Result<bool, Status> {
        if !label(consumer) {
            return Err(Status::invalid_argument("invalid worker"));
        }
        let Some(item) = self.claim(consumer, lease).await? else {
            return Ok(false);
        };
        let tenant: String = item.get("tenant").ok_or_else(unavailable)?;
        let id: String = item.get("job").ok_or_else(unavailable)?;
        let page: u32 = item.get("page").ok_or_else(unavailable)?;
        if !label(&tenant) || !digest(&id) || !(1..=MAX_PAGES).contains(&page) {
            return Err(unavailable());
        }
        let mut c = self.conn.clone();
        let pending: StreamPendingCountReply = timeout(
            REDIS_DEADLINE,
            redis::cmd("XPENDING")
                .arg(self.stream())
                .arg(GROUP)
                .arg(&item.id)
                .arg(&item.id)
                .arg(1)
                .query_async(&mut c),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        let Some(delivery) = pending.ids.first().filter(|d| d.consumer == consumer) else {
            return Ok(true);
        };
        let r = self.record(&tenant, &id).await?;
        let result = if delivery.times_delivered > 3 {
            Err("page delivery retry limit")
        } else if r.get("state").map(String::as_str) == Some("cancelled") {
            Err("cancelled")
        } else if let Some(artifact) = r
            .get("handle")
            .and_then(|h| registry.artifact(&tenant, h))
            .filter(|a| r.get("sha256") == Some(&a.sha256))
            .cloned()
        {
            tokio::task::spawn_blocking(move || artifact.page_bytes(page))
                .await
                .map_err(|_| unavailable())?
        } else {
            Err("artifact unavailable")
        };
        self.finish(consumer, &item.id, &tenant, &id, page, result)
            .await?;
        Ok(true)
    }
}
fn unavailable() -> Status {
    Status::unavailable("batch backend unavailable")
}

#[derive(Clone)]
pub struct BatchApi {
    pub broker: Broker,
    pub registry: Registry,
}
#[tonic::async_trait]
impl Batch for BatchApi {
    async fn submit(&self, req: Request<SubmitRequest>) -> Result<Response<SubmitReply>, Status> {
        let tenant = self.registry.tenant(&req)?;
        let body = req.into_inner();
        if !label(&body.object_handle) || !label(&body.idempotency_key) {
            return Err(Status::invalid_argument(
                "invalid batch handle or request key",
            ));
        }
        let artifact = self
            .registry
            .artifact(&tenant, &body.object_handle)
            .ok_or_else(|| Status::not_found("artifact not found"))?;
        let id = job_id(&tenant, &body.idempotency_key);
        let replayed = self.broker.enqueue(&tenant, &id, artifact).await?;
        Ok(Response::new(SubmitReply {
            job_id: id,
            replayed,
        }))
    }
    async fn status(&self, req: Request<StatusRequest>) -> Result<Response<JobStatus>, Status> {
        let tenant = self.registry.tenant(&req)?;
        let id = req.into_inner().job_id;
        if !digest(&id) {
            return Err(Status::invalid_argument("invalid batch ID"));
        }
        Ok(Response::new(self.broker.get(&tenant, &id).await?))
    }
    async fn cancel(&self, req: Request<StatusRequest>) -> Result<Response<JobStatus>, Status> {
        let tenant = self.registry.tenant(&req)?;
        let id = req.into_inner().job_id;
        if !digest(&id) {
            return Err(Status::invalid_argument("invalid batch ID"));
        }
        Ok(Response::new(self.broker.cancel(&tenant, &id).await?))
    }
}

// Dedicated namespace with correct key types, atomic admission and receipt update.
// Job/stream capacity is bounded; no silently evicted outstanding entries.
const ENQUEUE: &str = r#"
local old=redis.call('HGET',KEYS[2],'fingerprint')
if old then
 if old==ARGV[6] then return 1 else return -1 end
end
if redis.call('XLEN',KEYS[1])+tonumber(ARGV[5])>tonumber(ARGV[7]) or redis.call('SCARD',KEYS[3])>=tonumber(ARGV[8]) then return -2 end
redis.call('HSET',KEYS[2],'state','queued','handle',ARGV[3],'sha256',ARGV[4],'total',ARGV[5],'fingerprint',ARGV[6],'completed',0,'failed',0,'bytes',0)
redis.call('SADD',KEYS[3],KEYS[2])
for page=1,tonumber(ARGV[5]) do redis.call('XADD',KEYS[1],'*','tenant',ARGV[1],'job',ARGV[2],'page',page) end
return 0
"#;
const CANCEL: &str = r#"
local state=redis.call('HGET',KEYS[1],'state')
if not state then return 0 end
if state=='queued' or state=='running' then redis.call('HSET',KEYS[1],'state','cancelled') end
return 1
"#;
const FINISH: &str = r#"
local pending=redis.call('XPENDING',KEYS[1],ARGV[1],ARGV[3],ARGV[3],1)
if #pending~=1 or pending[1][2]~=ARGV[2] then return 0 end
local entry=redis.call('XRANGE',KEYS[1],ARGV[3],ARGV[3], 'COUNT',1)
if #entry~=1 then return 0 end
local fields={}
for i=1,#entry[1][2],2 do fields[entry[1][2][i]]=entry[1][2][i+1] end
if fields.tenant~=ARGV[7] or fields.job~=ARGV[8] or fields.page~=ARGV[4] then return 0 end
local state=redis.call('HGET',KEYS[2],'state')
local page=tonumber(ARGV[4])
local total=tonumber(redis.call('HGET',KEYS[2],'total') or '0')
if not state or page<1 or page>total then return 0 end
if state~='cancelled' and redis.call('HSETNX',KEYS[2],'page:'..ARGV[4],ARGV[5])==1 then
 if ARGV[5]=='1' then redis.call('HINCRBY',KEYS[2],'completed',1); redis.call('HINCRBY',KEYS[2],'bytes',ARGV[6])
 else redis.call('HINCRBY',KEYS[2],'failed',1) end
 local done=tonumber(redis.call('HGET',KEYS[2],'completed'))+tonumber(redis.call('HGET',KEYS[2],'failed'))
 if done==total then
  if redis.call('HGET',KEYS[2],'failed')=='0' then redis.call('HSET',KEYS[2],'state','completed')
  else redis.call('HSET',KEYS[2],'state','completed_with_errors') end
 else redis.call('HSET',KEYS[2],'state','running') end
end
redis.call('XACK',KEYS[1],ARGV[1],ARGV[3])
redis.call('XDEL',KEYS[1],ARGV[3])
return 1
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use proto::batch_client::BatchClient;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::transport::Server;

    const TOKEN_A: &str = "fixture-tenant-a-000000000000000000";
    const TOKEN_B: &str = "fixture-tenant-b-000000000000000000";

    fn pdf_fixture(lines: &[&str]) -> Vec<u8> {
        let mut objects = vec!["<< /Type /Catalog /Pages 2 0 R >>".to_string()];
        let kids = (0..lines.len())
            .map(|i| format!("{} 0 R", 4 + 2 * i))
            .collect::<Vec<_>>()
            .join(" ");
        objects.push(format!(
            "<< /Type /Pages /Count {} /Kids [{}] >>",
            lines.len(),
            kids
        ));
        objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string());
        for (i, line) in lines.iter().enumerate() {
            objects.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /Font << /F1 3 0 R >> >> /Contents {} 0 R >>",5+2*i));
            let stream = format!("BT /F1 14 Tf 20 100 Td ({line}) Tj ET\n");
            objects.push(format!(
                "<< /Length {} >>\nstream\n{}endstream",
                stream.len(),
                stream
            ));
        }
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = vec![0];
        for (i, obj) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend(format!("{} 0 obj\n{}\nendobj\n", i + 1, obj).as_bytes());
        }
        let xref = pdf.len();
        pdf.extend(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes());
        for off in &offsets[1..] {
            pdf.extend(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                offsets.len()
            )
            .as_bytes(),
        );
        pdf
    }
    fn artifact(handle: &str, lines: &[&str]) -> Artifact {
        let bytes = pdf_fixture(lines);
        Artifact::from_bytes(
            handle.into(),
            hex::encode(Sha256::digest(&bytes)),
            lines.len() as u32,
            bytes,
        )
        .unwrap()
    }
    fn auth<T>(token: &str, body: T) -> Request<T> {
        let mut r = Request::new(body);
        r.metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        r
    }

    #[test]
    fn actual_pdf_page_text_and_manifest_validation() {
        let doc = artifact("safe", &["alpha", "beta"]);
        assert_eq!(doc.page_bytes(1).unwrap(), 5);
        assert_eq!(doc.page_bytes(2).unwrap(), 4);
        assert!(doc.page_bytes(3).is_err());
        let bytes = pdf_fixture(&["alpha", "beta"]);
        let hash = hex::encode(Sha256::digest(&bytes));
        assert!(Artifact::from_bytes("safe".into(), hash, 1, bytes.clone()).is_err());
        assert!(Artifact::from_bytes("safe".into(), "0".repeat(64), 2, bytes).is_err());
        assert_ne!(job_id("a", "same"), job_id("b", "same"));
        assert!(
            redis::from_redis_value::<StreamReadReply>(redis::Value::Nil)
                .unwrap()
                .keys
                .is_empty()
        );
    }

    #[tokio::test]
    async fn real_grpc_redis_and_restart() {
        let port = std::env::var("F50_REDIS_PORT")
            .expect("real fixture Redis required")
            .parse::<u16>()
            .unwrap();
        let namespace = format!("test{}", std::process::id());
        let doc = artifact("doc", &["alpha", "beta"]);
        let alternate = artifact("other", &["different"]);
        let other_tenant = artifact("doc", &["gamma"]);
        let registry = Registry::new(
            vec![
                Credential {
                    tenant: "a".into(),
                    token_sha256: hex::encode(Sha256::digest(TOKEN_A)),
                },
                Credential {
                    tenant: "b".into(),
                    token_sha256: hex::encode(Sha256::digest(TOKEN_B)),
                },
            ],
            vec![
                ("a".into(), doc.clone()),
                ("a".into(), alternate.clone()),
                ("b".into(), other_tenant),
            ],
        )
        .unwrap();
        let broker = Broker::connect(port, &namespace).await.unwrap();
        let api = BatchApi {
            broker: broker.clone(),
            registry: registry.clone(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(
            Server::builder()
                .add_service(
                    proto::batch_server::BatchServer::new(api).max_decoding_message_size(4096),
                )
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let mut client = BatchClient::connect(format!("http://{addr}"))
            .await
            .unwrap();
        let submit = || SubmitRequest {
            object_handle: "doc".into(),
            idempotency_key: "same".into(),
        };
        let resp = client.submit(submit()).await.unwrap_err();
        assert_eq!(resp.code(), tonic::Code::Unauthenticated);
        let first = client
            .submit(auth(TOKEN_A, submit()))
            .await
            .unwrap()
            .into_inner();
        assert!(!first.replayed);
        let replay = client
            .submit(auth(TOKEN_A, submit()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(replay.job_id, first.job_id);
        assert!(replay.replayed);
        let conflict = client
            .submit(auth(
                TOKEN_A,
                SubmitRequest {
                    object_handle: "other".into(),
                    idempotency_key: "same".into(),
                },
            ))
            .await
            .unwrap_err();
        assert_eq!(conflict.code(), tonic::Code::AlreadyExists);
        assert_eq!(
            client
                .submit(auth(
                    TOKEN_A,
                    SubmitRequest {
                        object_handle: "https://example.invalid".into(),
                        idempotency_key: "evil".into()
                    }
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let s = || StatusRequest {
            job_id: first.job_id.clone(),
        };
        assert_eq!(
            client.status(auth(TOKEN_B, s())).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            client.cancel(auth(TOKEN_B, s())).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        let separate = client
            .submit(auth(TOKEN_B, submit()))
            .await
            .unwrap()
            .into_inner();
        assert_ne!(separate.job_id, first.job_id);
        let pending = broker.claim("dead-worker", 30000).await.unwrap().unwrap();
        let page: u32 = pending.get("page").unwrap();
        assert_eq!(page, 1);
        // Force reclaim in this isolated fixture; verify stale worker cannot
        // commit a forged result and current worker accounts exactly once.
        let claimed = broker.claim("replacement", 0).await.unwrap().unwrap();
        assert_eq!(claimed.id, pending.id);
        assert!(
            !broker
                .finish(
                    "replacement",
                    &claimed.id,
                    "b",
                    &separate.job_id,
                    page,
                    Ok(999)
                )
                .await
                .unwrap()
        );

        assert!(
            !broker
                .finish(
                    "dead-worker",
                    &pending.id,
                    "a",
                    &first.job_id,
                    page,
                    Ok(999)
                )
                .await
                .unwrap()
        );
        assert!(
            broker
                .finish(
                    "replacement",
                    &claimed.id,
                    "a",
                    &first.job_id,
                    page,
                    doc.page_bytes(page)
                )
                .await
                .unwrap()
        );
        assert!(
            !broker
                .finish(
                    "replacement",
                    &claimed.id,
                    "a",
                    &first.job_id,
                    page,
                    Ok(999)
                )
                .await
                .unwrap()
        );
        // Another page was claimed but unacknowledged before the fixture's
        // persistent Redis container restarts.
        let abandoned = broker
            .claim("crashed-worker", 30000)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(abandoned.get::<u32>("page"), Some(2));
        server.abort();
        drop(client);
        drop(broker);
        assert_eq!(
            std::env::var("F50_REDIS_CONTAINER").as_deref(),
            Ok("f50-redis-fixture")
        );
        let status = Command::new("docker")
            .args(["restart", "f50-redis-fixture"])
            .status()
            .unwrap();
        assert!(status.success());
        let mut reopened = None;
        for _ in 0..30 {
            if let Ok(b) = Broker::connect(port, &namespace).await {
                reopened = Some(b);
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let broker = reopened.expect("persistent Redis restarted");
        assert_eq!(
            broker
                .get("a", &first.job_id)
                .await
                .unwrap()
                .completed_pages,
            1
        );
        assert!(broker.enqueue("a", &first.job_id, &doc).await.unwrap());
        assert!(
            broker
                .worker_step_with_lease(&registry, "restarted", 0)
                .await
                .unwrap()
        );
        assert!(broker.worker_step(&registry, "restarted").await.unwrap());
        let a = broker.get("a", &first.job_id).await.unwrap();
        let b = broker.get("b", &separate.job_id).await.unwrap();
        assert_eq!(
            (
                a.state.as_str(),
                a.completed_pages,
                a.failed_pages,
                a.text_bytes
            ),
            ("completed", 2, 0, 9)
        );
        assert_eq!(
            (
                b.state.as_str(),
                b.completed_pages,
                b.failed_pages,
                b.text_bytes
            ),
            ("completed", 1, 0, 5)
        );
        assert!(!broker.worker_step(&registry, "restarted").await.unwrap());
        // Cancelled batch is terminal; pending pages are removed without
        // adding extracted text or completed counts.
        let cancelled = job_id("a", "cancel");
        broker.enqueue("a", &cancelled, &doc).await.unwrap();
        assert_eq!(
            broker.cancel("a", &cancelled).await.unwrap().state,
            "cancelled"
        );
        assert!(broker.worker_step(&registry, "restarted").await.unwrap());
        assert!(broker.worker_step(&registry, "restarted").await.unwrap());
        let stopped = broker.get("a", &cancelled).await.unwrap();
        assert_eq!(
            (
                stopped.state.as_str(),
                stopped.completed_pages,
                stopped.text_bytes
            ),
            ("cancelled", 0, 0)
        );
        // Failure on an artifact that is no longer registered must not
        // fabricate page success or prevent independent queued work.
        let missing = job_id("a", "missing");
        let no_longer_registered = artifact("retired", &["stale"]);
        broker
            .enqueue("a", &missing, &no_longer_registered)
            .await
            .unwrap();
        assert!(broker.worker_step(&registry, "restarted").await.unwrap());
        let failed = broker.get("a", &missing).await.unwrap();
        assert_eq!(
            (
                failed.state.as_str(),
                failed.failed_pages,
                failed.completed_pages
            ),
            ("completed_with_errors", 1, 0)
        );
        // Exhaust crash redelivery attempts, then terminally fail instead
        // of repeatedly running a poisoned job forever.
        let exhausted = job_id("a", "retry-limit");
        broker.enqueue("a", &exhausted, &alternate).await.unwrap();
        for n in 0..4 {
            assert!(
                broker
                    .claim(&format!("crashed-{n}"), 0)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        assert!(
            broker
                .worker_step_with_lease(&registry, "restarted", 0)
                .await
                .unwrap()
        );
        let failed = broker.get("a", &exhausted).await.unwrap();
        assert_eq!(
            (
                failed.state.as_str(),
                failed.failed_pages,
                failed.completed_pages
            ),
            ("completed_with_errors", 1, 0)
        );
        // Check admission's capacity branch without producing thousands
        // of duplicate fixture pages.
        let mut conn = broker.conn.clone();
        let key = broker.key("a", &job_id("a", "cap"));
        let denied: i32 = redis::Script::new(ENQUEUE)
            .key(broker.stream())
            .key(&key)
            .key(broker.jobs())
            .arg("a")
            .arg(job_id("a", "cap"))
            .arg(&doc.handle)
            .arg(&doc.sha256)
            .arg(doc.pages)
            .arg(fingerprint(&doc))
            .arg(1)
            .arg(MAX_JOBS)
            .invoke_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(denied, -2);
        let exists: bool = conn.exists(key).await.unwrap();
        assert!(!exists);
        let length: u64 = conn.xlen(broker.stream()).await.unwrap();
        assert_eq!(length, 0);
    }
}
