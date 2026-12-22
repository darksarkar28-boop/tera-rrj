//! Operator-only local batch service. No production credentials or public binding.
use serde::Deserialize;
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};
use tera_rrj_grpc_batch::transport::{
    Artifact, BatchApi, Broker, Credential, Registry, proto::batch_server::BatchServer,
};
use tonic::transport::Server;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen_port: u16,
    redis_port: u16,
    namespace: String,
    worker_id: String,
    credentials: Vec<Auth>,
    artifacts: Vec<Source>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    tenant: String,
    token_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    tenant: String,
    handle: String,
    sha256: String,
    pages: u32,
    path: PathBuf,
}

#[tokio::main]
async fn main() {
    if run().await.is_err() {
        eprintln!("Local batch service could not start or stopped.");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let config = args.next().ok_or("operator config required")?;
    if args.next().is_some() {
        return Err("one operator config required".into());
    }
    let fd = rustix::fs::open(
        config,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )?;
    let f = std::fs::File::from(fd);
    if !f.metadata()?.is_file() {
        return Err("invalid config".into());
    }
    let mut data = Vec::new();
    f.take(65537).read_to_end(&mut data)?;
    if data.len() > 65536 {
        return Err("configuration too large".into());
    }
    let c: Config = serde_json::from_slice(&data)?;
    if c.listen_port == 0
        || c.artifacts.len() > 64
        || c.worker_id.is_empty()
        || c.worker_id.len() > 64
        || !c
            .worker_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid operator config".into());
    }
    let mut artifacts = Vec::new();
    let mut total_artifact_bytes = 0usize;
    for a in c.artifacts {
        let artifact = Artifact::from_file(a.handle, a.sha256, a.pages, &a.path)?;
        total_artifact_bytes = total_artifact_bytes
            .checked_add(artifact.byte_len())
            .ok_or("artifact size overflow")?;
        if total_artifact_bytes > 64 * 1024 * 1024 {
            return Err("artifact registry too large".into());
        }
        artifacts.push((a.tenant, artifact));
    }
    let registry = Registry::new(
        c.credentials
            .into_iter()
            .map(|a| Credential {
                tenant: a.tenant,
                token_sha256: a.token_sha256,
            })
            .collect(),
        artifacts,
    )?;
    let broker = Broker::connect(c.redis_port, &c.namespace).await?;
    let api = BatchApi {
        broker: broker.clone(),
        registry: registry.clone(),
    };
    let worker = tokio::spawn(async move {
        loop {
            match broker.worker_step(&registry, &c.worker_id).await {
                Ok(true) => {}
                Ok(false) => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        }
    });
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), c.listen_port);
    let result = Server::builder()
        .concurrency_limit_per_connection(8)
        .add_service(
            BatchServer::new(api)
                .max_decoding_message_size(4096)
                .max_encoding_message_size(4096),
        )
        .serve_with_shutdown(addr, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    worker.abort();
    result?;
    Ok(())
}
