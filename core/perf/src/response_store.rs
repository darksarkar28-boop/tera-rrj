//! Bounded, tenant-scoped caching for immutable, policy-approved results.
use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

/// Construct from authenticated application context, never from request headers.
/// Include content version, representation and authorization scope in the variant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopedResponseKey {
    tenant: String,
    variant: String,
}
impl ScopedResponseKey {
    pub fn new(tenant: &str, variant: &str) -> Option<Self> {
        fn valid(value: &str, max: usize) -> bool {
            !value.is_empty()
                && value.len() <= max
                && value.trim() == value
                && !value.chars().any(char::is_control)
        }
        (valid(tenant, 128) && valid(variant, 512)).then(|| Self {
            tenant: tenant.into(),
            variant: variant.into(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ResponseCacheLimits {
    pub entries: usize,
    pub bytes: usize,
    pub in_flight: usize,
    pub ttl: Duration,
    pub wait_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCacheMode {
    /// Never read, retain or coalesce this result (e.g. no-retention or private streams).
    Bypass,
    /// Caller has authorized caching for the exact tenant and visibility scope.
    Allow,
}

#[derive(Debug)]
pub enum ResponseLoadError<E> {
    Origin(Arc<E>),
    Busy,
    WaitTimeout,
    Invalidated,
    Aborted,
}

impl<E> Clone for ResponseLoadError<E> {
    fn clone(&self) -> Self {
        match self {
            Self::Origin(error) => Self::Origin(Arc::clone(error)),
            Self::Busy => Self::Busy,
            Self::WaitTimeout => Self::WaitTimeout,
            Self::Invalidated => Self::Invalidated,
            Self::Aborted => Self::Aborted,
        }
    }
}

type LoadResult<E> = Result<Arc<[u8]>, ResponseLoadError<E>>;
struct Flight<E> {
    ready: Mutex<Option<LoadResult<E>>>,
    changed: Condvar,
}

impl<E> Flight<E> {
    fn new() -> Self {
        Self {
            ready: Mutex::new(None),
            changed: Condvar::new(),
        }
    }

    fn publish(&self, result: LoadResult<E>) {
        *self.ready.lock().expect("flight lock poisoned") = Some(result);
        self.changed.notify_all();
    }

    fn wait(&self, timeout: Duration) -> LoadResult<E> {
        let state = self.ready.lock().expect("flight lock poisoned");
        let (state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |result| result.is_none())
            .expect("flight lock poisoned");
        state
            .as_ref()
            .cloned()
            .unwrap_or(Err(ResponseLoadError::WaitTimeout))
    }
}

struct Entry {
    body: Arc<[u8]>,
    expiry: Instant,
    order: u128,
}

struct State<E> {
    entries: HashMap<ScopedResponseKey, Entry>,
    lru: BTreeSet<(u128, ScopedResponseKey)>,
    expiry: BTreeSet<(Instant, ScopedResponseKey)>,
    active: HashMap<ScopedResponseKey, Arc<Flight<E>>>,
    order: u128,
    bytes: usize,
    running: usize,
}
impl<E> State<E> {
    fn remove(&mut self, key: &ScopedResponseKey) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.bytes -= entry.body.len();
        self.lru.remove(&(entry.order, key.clone()));
        self.expiry.remove(&(entry.expiry, key.clone()));
        Some(entry)
    }

    fn expire(&mut self, now: Instant) {
        while let Some((expiry, key)) = self.expiry.first().cloned() {
            if expiry > now {
                break;
            }
            self.remove(&key);
        }
    }

    fn insert(&mut self, key: ScopedResponseKey, body: Arc<[u8]>, expiry: Instant) {
        self.order += 1;
        self.bytes += body.len();
        self.lru.insert((self.order, key.clone()));
        self.expiry.insert((expiry, key.clone()));
        self.entries.insert(
            key,
            Entry {
                body,
                expiry,
                order: self.order,
            },
        );
    }
}

/// Bounds retained bytes, not origin allocations or bodies still owned by consumers.
/// Enforce origin body/deadline limits separately and run against a bounded blocking executor.
pub struct ResponseCache<E> {
    limits: ResponseCacheLimits,
    state: Mutex<State<E>>,
}
impl<E> ResponseCache<E> {
    pub fn new(limits: ResponseCacheLimits) -> Option<Self> {
        if limits.entries == 0
            || limits.bytes == 0
            || limits.in_flight == 0
            || limits.ttl.is_zero()
            || limits.wait_timeout.is_zero()
            || Instant::now().checked_add(limits.ttl).is_none()
            || Instant::now().checked_add(limits.wait_timeout).is_none()
        {
            return None;
        }
        Some(Self {
            limits,
            state: Mutex::new(State {
                entries: HashMap::new(),
                lru: BTreeSet::new(),
                expiry: BTreeSet::new(),
                active: HashMap::new(),
                order: 0,
                bytes: 0,
                running: 0,
            }),
        })
    }

    /// Forget a result and wake current waiters. An invalidated loader cannot repopulate it.
    pub fn invalidate(&self, key: &ScopedResponseKey) {
        let mut state = self.state.lock().expect("cache lock poisoned");
        state.remove(key);
        if let Some(flight) = state.active.remove(key) {
            flight.publish(Err(ResponseLoadError::Invalidated));
        }
    }

    /// One origin load per concurrent cached miss; errors never become cached entries.
    pub fn get_or_load(
        &self,
        key: ScopedResponseKey,
        mode: ResponseCacheMode,
        load: impl FnOnce() -> Result<Vec<u8>, E>,
    ) -> LoadResult<E> {
        let call = || {
            load()
                .map(Arc::<[u8]>::from)
                .map_err(|error| ResponseLoadError::Origin(Arc::new(error)))
        };
        if mode == ResponseCacheMode::Bypass {
            return call();
        }
        let flight = {
            let mut state = self.state.lock().expect("cache lock poisoned");
            state.expire(Instant::now());
            if let Some(entry) = state.remove(&key) {
                let body = Arc::clone(&entry.body);
                state.insert(key, entry.body, entry.expiry);
                return Ok(body);
            }
            if let Some(flight) = state.active.get(&key).cloned() {
                drop(state);
                return flight.wait(self.limits.wait_timeout);
            }
            if state.running >= self.limits.in_flight {
                return Err(ResponseLoadError::Busy);
            }
            let flight = Arc::new(Flight::new());
            state.active.insert(key.clone(), Arc::clone(&flight));
            state.running += 1;
            flight
        };
        let mut leader = Leader {
            cache: self,
            key,
            flight,
            finished: false,
        };
        leader.finish(call())
    }
}

struct Leader<'a, E> {
    cache: &'a ResponseCache<E>,
    key: ScopedResponseKey,
    flight: Arc<Flight<E>>,
    finished: bool,
}
impl<E> Leader<'_, E> {
    fn finish(&mut self, result: LoadResult<E>) -> LoadResult<E> {
        let mut state = self.cache.state.lock().expect("cache lock poisoned");
        self.finished = true;
        state.running -= 1;
        if !state
            .active
            .get(&self.key)
            .is_some_and(|active| Arc::ptr_eq(active, &self.flight))
        {
            return Err(ResponseLoadError::Invalidated);
        }
        state.active.remove(&self.key);
        let now = Instant::now();
        state.expire(now);
        if let Ok(body) = &result
            && body.len() <= self.cache.limits.bytes
            && let Some(expiry) = now.checked_add(self.cache.limits.ttl)
        {
            while state.entries.len() >= self.cache.limits.entries
                || state.bytes > self.cache.limits.bytes - body.len()
            {
                let Some((_, oldest)) = state.lru.first().cloned() else {
                    break;
                };
                state.remove(&oldest);
            }
            state.insert(self.key.clone(), Arc::clone(body), expiry);
        }
        self.flight.publish(result.clone());
        result
    }
}
impl<E> Drop for Leader<'_, E> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.finish(Err(ResponseLoadError::Aborted));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::mpsc,
        thread,
    };
    const ALLOW: ResponseCacheMode = ResponseCacheMode::Allow;

    fn limits() -> ResponseCacheLimits {
        ResponseCacheLimits {
            entries: 2,
            bytes: 6,
            in_flight: 1,
            ttl: Duration::from_secs(2),
            wait_timeout: Duration::from_secs(2),
        }
    }
    fn key(t: &str, v: &str) -> ScopedResponseKey {
        ScopedResponseKey::new(t, v).unwrap()
    }
    fn cache() -> ResponseCache<&'static str> {
        ResponseCache::new(limits()).unwrap()
    }

    #[test]
    fn isolates_tenants_and_bypass_never_reads_or_populates() {
        let cache = cache();
        let a = key("a", "doc/role-a");
        let b = key("b", "doc/role-a");
        assert_eq!(
            &*cache.get_or_load(a.clone(), ALLOW, || Ok(vec![1])).unwrap(),
            &[1]
        );
        assert_eq!(&*cache.get_or_load(b, ALLOW, || Ok(vec![2])).unwrap(), &[2]);
        assert_eq!(
            &*cache
                .get_or_load(a.clone(), ResponseCacheMode::Bypass, || Ok(vec![9]))
                .unwrap(),
            &[9]
        );
        assert_eq!(
            &*cache.get_or_load(a, ALLOW, || panic!("cached")).unwrap(),
            &[1]
        );
    }

    #[test]
    fn enforces_lru_bytes_expiry_and_never_retains_oversize_values() {
        let cache = cache();
        let a = key("a", "one");
        let b = key("a", "two");
        let c = key("a", "three");
        cache
            .get_or_load(a.clone(), ALLOW, || Ok(vec![1, 1]))
            .unwrap();
        cache
            .get_or_load(b.clone(), ALLOW, || Ok(vec![2, 2]))
            .unwrap();
        cache
            .get_or_load(a.clone(), ALLOW, || panic!("cache hit"))
            .unwrap();
        cache.get_or_load(c, ALLOW, || Ok(vec![3; 4])).unwrap();
        assert!(!cache.state.lock().unwrap().entries.contains_key(&b));
        assert_eq!(cache.state.lock().unwrap().bytes, 6);
        cache
            .get_or_load(b.clone(), ALLOW, || Ok(vec![9; 7]))
            .unwrap();
        assert!(!cache.state.lock().unwrap().entries.contains_key(&b));
        let mut state = cache.state.lock().unwrap();
        state.expire(Instant::now() + Duration::from_secs(3));
        assert!(state.entries.is_empty() && state.bytes == 0);
        drop(state);
        assert_eq!(&*cache.get_or_load(a, ALLOW, || Ok(vec![9])).unwrap(), &[9]);
    }

    #[test]
    fn waiters_share_the_same_body_and_distinct_loads_are_bounded() {
        let cache = cache();
        let a = key("a", "one");
        let (started, ready) = mpsc::channel();
        let (release, paused) = mpsc::channel();
        thread::scope(|s| {
            let leader = s.spawn(|| {
                cache
                    .get_or_load(a.clone(), ALLOW, move || {
                        started.send(()).unwrap();
                        paused.recv().unwrap();
                        Ok(vec![4])
                    })
                    .unwrap()
            });
            ready.recv_timeout(Duration::from_secs(2)).unwrap();
            let waiter = s.spawn(|| cache.get_or_load(a.clone(), ALLOW, || Ok(vec![0])).unwrap());
            let deadline = Instant::now() + Duration::from_secs(1);
            let joined = loop {
                if Arc::strong_count(cache.state.lock().unwrap().active.get(&a).unwrap()) >= 3 {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
                thread::yield_now();
            };
            let other = cache.get_or_load(key("b", "two"), ALLOW, || Ok(vec![3]));
            release.send(()).unwrap();
            assert!(joined);
            assert!(matches!(other, Err(ResponseLoadError::Busy)));
            assert!(Arc::ptr_eq(
                &leader.join().unwrap(),
                &waiter.join().unwrap()
            ));
        });
    }

    #[test]
    fn timed_out_waiter_does_not_start_a_second_load_and_invalidation_cannot_reseed() {
        let cache = ResponseCache::<&str>::new(ResponseCacheLimits {
            wait_timeout: Duration::from_millis(5),
            ..limits()
        })
        .unwrap();
        let a = key("a", "one");
        let (started, ready) = mpsc::channel();
        let (release, paused) = mpsc::channel();
        thread::scope(|s| {
            let leader = s.spawn(|| {
                cache.get_or_load(a.clone(), ALLOW, move || {
                    started.send(()).unwrap();
                    paused.recv().unwrap();
                    Ok(vec![4])
                })
            });
            ready.recv_timeout(Duration::from_secs(2)).unwrap();
            let timeout = cache.get_or_load(a.clone(), ALLOW, || Ok(vec![0]));
            cache.invalidate(&a);
            let still_busy = cache.get_or_load(a.clone(), ALLOW, || Ok(vec![0]));
            release.send(()).unwrap();
            assert!(matches!(timeout, Err(ResponseLoadError::WaitTimeout)));
            assert!(matches!(still_busy, Err(ResponseLoadError::Busy)));
            assert!(matches!(
                leader.join().unwrap(),
                Err(ResponseLoadError::Invalidated)
            ));
        });
        assert_eq!(&*cache.get_or_load(a, ALLOW, || Ok(vec![8])).unwrap(), &[8]);
    }

    #[test]
    fn failures_and_panics_release_the_flight_without_caching() {
        let cache = cache();
        let a = key("a", "doc");
        assert!(matches!(
            cache.get_or_load(a.clone(), ALLOW, || Err("down")),
            Err(ResponseLoadError::Origin(_))
        ));
        assert!(
            catch_unwind(AssertUnwindSafe(|| cache.get_or_load(
                a.clone(),
                ALLOW,
                || panic!("bad loader")
            )))
            .is_err()
        );
        assert_eq!(&*cache.get_or_load(a, ALLOW, || Ok(vec![5])).unwrap(), &[5]);
    }
}
