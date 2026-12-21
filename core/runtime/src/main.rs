use std::{env, net::SocketAddr, process::ExitCode, time::Duration};

use native_tls::TlsConnector;
use postgres_native_tls::MakeTlsConnector;
use r2d2_postgres::{
    PostgresConnectionManager,
    postgres::{Config, config::SslMode},
    r2d2::Pool,
};
use tera_rrj_auth::BearerConfig;

#[tokio::main]
async fn main() -> ExitCode {
    match serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("tera-rrj-runtime: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn serve() -> Result<(), &'static str> {
    let dsn = env::var("TERA_RRJ_DATABASE_URL").map_err(|_| "missing TERA_RRJ_DATABASE_URL")?;
    let auth = BearerConfig::from_env().map_err(|_| "invalid bearer signing configuration")?;
    let features = env::var("TERA_RRJ_ENABLED_FEATURES")
        .map_err(|_| "missing TERA_RRJ_ENABLED_FEATURES")?
        .split(',')
        .map(str::trim)
        .map(str::to_owned)
        .collect();
    let address: SocketAddr = env::var("TERA_RRJ_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .map_err(|_| "invalid TERA_RRJ_BIND")?;
    let size: u32 = env::var("TERA_RRJ_POOL_SIZE")
        .unwrap_or_else(|_| "8".into())
        .parse()
        .map_err(|_| "invalid TERA_RRJ_POOL_SIZE")?;
    if !(1..=64).contains(&size) {
        return Err("TERA_RRJ_POOL_SIZE must be between 1 and 64");
    }
    let mut db: Config = dsn.parse().map_err(|_| "invalid database configuration")?;
    db.ssl_mode(SslMode::Require)
        .connect_timeout(Duration::from_secs(5))
        .options("-c statement_timeout=5000 -c lock_timeout=4000");
    let pool = tokio::task::spawn_blocking(move || {
        let tls = TlsConnector::new().map_err(|_| "cannot configure database TLS")?;
        let pool = Pool::builder()
            .max_size(size)
            .min_idle(Some(1))
            .connection_timeout(Duration::from_secs(5))
            .build(PostgresConnectionManager::new(
                db,
                MakeTlsConnector::new(tls),
            ))
            .map_err(|_| "database pool unavailable")?;
        {
            let mut connection = pool.get().map_err(|_| "database connection unavailable")?;
            tera_rrj_runtime::check_database(&mut connection)?;
        }
        Ok::<_, &'static str>(pool)
    })
    .await
    .map_err(|_| "database worker unavailable")??;
    let app = tera_rrj_runtime::router(pool, auth, features, size as usize)?;
    let app = match env::var("TERA_RRJ_ENABLE_CONSOLE") {
        Err(env::VarError::NotPresent) => app,
        Ok(value) if value == "0" => app,
        Ok(value) if value == "1" => tera_rrj_runtime::console::mount(app),
        _ => return Err("TERA_RRJ_ENABLE_CONSOLE must be 0 or 1"),
    };
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|_| "cannot bind HTTP listener")?;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "cannot register termination signal")?;
    eprintln!("tera-rrj-runtime listening on {address}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            #[cfg(unix)]
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|_| "HTTP server failed")
}
