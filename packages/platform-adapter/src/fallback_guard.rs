//! Best-effort platform reads with a bounded, independently authorized local path.
use std::{future::Future, time::Duration};
use tokio::{
    sync::Mutex,
    time::{Instant, timeout_at},
};

const PEER_BUDGET: Duration = Duration::from_millis(125);
const TOTAL_BUDGET: Duration = Duration::from_millis(475);
const COOLDOWN: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadMode {
    Standalone,
    PreferPlatform,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerError {
    Unavailable,
    Denied,
    InvalidResponse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError {
    Denied,
    InvalidPeerResponse,
    LocalUnavailable,
    Deadline,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    Platform,
    Standalone,
    PeerTimeout,
    PeerUnavailable,
    CircuitOpen,
    PeerBusy,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ReadResult<T> {
    pub value: T,
    pub origin: Origin,
}

/// Own one guard per trusted platform peer and authorization scope. This guard
/// is for read operations only. Both supplied adapters must authenticate and
/// authorize independently; denial and invalid peer data never trigger fallback.
/// Futures must be cancellation-safe and avoid blocking the async executor.
#[derive(Default)]
pub struct FallbackGuard {
    // An in-flight read owns the lock. A competing request uses the bounded
    // local path rather than queueing or launching another peer probe.
    blocked_until: Mutex<Option<Instant>>,
}

impl FallbackGuard {
    pub async fn read<T, P, PF, L, LF>(
        &self,
        mode: ReadMode,
        peer: P,
        local: L,
    ) -> Result<ReadResult<T>, ReadError>
    where
        P: FnOnce() -> PF,
        PF: Future<Output = Result<T, PeerError>>,
        L: FnOnce() -> LF,
        LF: Future<Output = Result<T, ReadError>>,
    {
        let start = Instant::now();
        let deadline = start + TOTAL_BUDGET;
        let origin = if mode == ReadMode::Standalone {
            Origin::Standalone
        } else if let Ok(mut blocked_until) = self.blocked_until.try_lock() {
            if blocked_until.is_some_and(|until| until > Instant::now()) {
                Origin::CircuitOpen
            } else {
                let peer_deadline = start + PEER_BUDGET;
                match timeout_at(peer_deadline, async { peer().await }).await {
                    Ok(Ok(value)) if Instant::now() < peer_deadline => {
                        *blocked_until = None;
                        return Ok(ReadResult {
                            value,
                            origin: Origin::Platform,
                        });
                    }
                    Ok(Err(PeerError::Denied)) => return Err(ReadError::Denied),
                    Ok(Err(PeerError::InvalidResponse)) => {
                        return Err(ReadError::InvalidPeerResponse);
                    }
                    Ok(Err(PeerError::Unavailable)) => {
                        *blocked_until = Some(Instant::now() + COOLDOWN);
                        Origin::PeerUnavailable
                    }
                    Ok(Ok(_)) | Err(_) => {
                        *blocked_until = Some(Instant::now() + COOLDOWN);
                        Origin::PeerTimeout
                    }
                }
            }
        } else {
            Origin::PeerBusy
        };
        if Instant::now() >= deadline {
            return Err(ReadError::Deadline);
        }
        let value = timeout_at(deadline, async { local().await })
            .await
            .map_err(|_| ReadError::Deadline)??;
        if Instant::now() >= deadline {
            return Err(ReadError::Deadline);
        }
        Ok(ReadResult { value, origin })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::oneshot,
        time::{advance, sleep},
    };

    #[tokio::test]
    async fn stalled_loopback_peer_returns_real_local_result() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (received_tx, received_rx) = oneshot::channel();
        let responder = tokio::spawn(async move {
            let (mut open, _) = listener.accept().await.unwrap();
            assert_eq!(open.read_u8().await.unwrap(), b'R');
            received_tx.send(()).unwrap();
            // Keep the connection open until the client times out and drops it.
            assert_eq!(open.read(&mut [0]).await.unwrap(), 0);
        });
        let guard = FallbackGuard::default();
        let result = guard
            .read(
                ReadMode::PreferPlatform,
                || async {
                    let mut stream = TcpStream::connect(addr)
                        .await
                        .map_err(|_| PeerError::Unavailable)?;
                    stream
                        .write_all(b"R")
                        .await
                        .map_err(|_| PeerError::Unavailable)?;
                    stream
                        .read_u8()
                        .await
                        .map(usize::from)
                        .map_err(|_| PeerError::Unavailable)
                },
                || async { Ok("synthetic local text".split_whitespace().count()) },
            )
            .await
            .unwrap();
        assert_eq!(
            result,
            ReadResult {
                value: 3,
                origin: Origin::PeerTimeout
            }
        );
        timeout_at(Instant::now() + Duration::from_secs(1), async {
            received_rx.await.unwrap();
            responder.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn breaker_recovers_after_one_cooldown() {
        let guard = FallbackGuard::default();
        let local = || async { Ok(7) };
        let first = guard
            .read(
                ReadMode::PreferPlatform,
                || async { Err(PeerError::Unavailable) },
                local,
            )
            .await
            .unwrap();
        assert_eq!(first.origin, Origin::PeerUnavailable);
        let next = guard
            .read(
                ReadMode::PreferPlatform,
                || async { panic!("open circuit must not start a peer call") },
                local,
            )
            .await
            .unwrap();
        assert_eq!(next.origin, Origin::CircuitOpen);
        advance(COOLDOWN).await;
        let recovered = guard
            .read(
                ReadMode::PreferPlatform,
                || async { Ok(12) },
                || async { panic!("healthy peer must not run local fallback") },
            )
            .await
            .unwrap();
        assert_eq!(
            recovered,
            ReadResult {
                value: 12,
                origin: Origin::Platform
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn no_fallback_on_denial_or_invalid_response() {
        let guard = FallbackGuard::default();
        for (peer, expected) in [
            (PeerError::Denied, ReadError::Denied),
            (PeerError::InvalidResponse, ReadError::InvalidPeerResponse),
        ] {
            let error = guard
                .read::<(), _, _, _, _>(
                    ReadMode::PreferPlatform,
                    || async { Err(peer) },
                    || async { panic!("must not fall back") },
                )
                .await
                .unwrap_err();
            assert_eq!(error, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn standalone_starts_no_peer_and_honors_the_total_deadline() {
        let guard = FallbackGuard::default();
        let result = guard
            .read(
                ReadMode::Standalone,
                || async { panic!("standalone must not invoke a peer") },
                || async { Ok("offline") },
            )
            .await
            .unwrap();
        assert_eq!(result.origin, Origin::Standalone);
        let start = Instant::now();
        let timeout = guard
            .read(
                ReadMode::PreferPlatform,
                || async {
                    sleep(Duration::from_secs(1)).await;
                    Ok(())
                },
                || async {
                    sleep(Duration::from_secs(1)).await;
                    Ok(())
                },
            )
            .await;
        assert_eq!(timeout, Err(ReadError::Deadline));
        assert!(start.elapsed() <= Duration::from_millis(480));
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_reads_do_not_add_peer_requests() {
        let guard = std::sync::Arc::new(FallbackGuard::default());
        let remote = guard.clone();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let first = tokio::spawn(async move {
            remote
                .read(
                    ReadMode::PreferPlatform,
                    || async {
                        started_tx.send(()).unwrap();
                        release_rx.await.unwrap();
                        Ok(1)
                    },
                    || async { Ok(9) },
                )
                .await
        });
        started_rx.await.unwrap();
        let second = guard
            .read(
                ReadMode::PreferPlatform,
                || async { panic!("must not start a second peer probe") },
                || async { Ok(7) },
            )
            .await
            .unwrap();
        assert_eq!(
            second,
            ReadResult {
                value: 7,
                origin: Origin::PeerBusy
            }
        );
        release_tx.send(()).unwrap();
        assert_eq!(first.await.unwrap().unwrap().origin, Origin::Platform);
    }
}
