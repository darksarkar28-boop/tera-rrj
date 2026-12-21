# Tenant-scoped response cache

`response_store::ResponseCache` is the actual in-process response store. The
older `AdaptiveLruCache` in the benchmark adapter indexes local benchmark
metadata; its client-supplied timings are not evidence about this store.

- Authorize every request before the cache lookup. Construct the key from the
  verified tenant plus immutable document version, route/representation, and
  output visibility. Never join different permission scopes.
- Only use `Allow` for cacheable complete responses. Use `Bypass` for no-retention
  jobs, partial streams, or anything whose visibility cannot be safely keyed.
  Caller-side streaming is not buffered by the cache unless the caller explicitly
  collects the complete, bounded response for storage.
- Configure entry, byte and concurrent-origin budgets, TTL and waiter timeout.
  Limits cover retained body bytes and running cacheable loaders, not caller
  allocations, bypass requests, or downstream copies; use a bounded blocking pool
  and independent origin body/time limits.
- A single loader supplies all waiters for an exact key. Failure is returned to
  waiters but is not cached. Timeout does not start a duplicate load. Hot entries
  become recent without extending their TTL. Expired entries are purged on
  cache activity; the store is not a secure erasure mechanism.
- Invalidate old cacheable variants on deletion or a policy change and ensure
  all caller-authorized variants use current policy/version before every lookup.
  Invalidation wakes waiters and prevents an older loader repopulating its key.

Production integration still needs the authenticated runtime route, cancellation
and streaming backpressure, and explicit distributed-cache invalidation/no-retention
semantics before Redis is enabled. Measure real P95 on the same warm/cold document
workloads with the cache on and off; the 40% target is not inferred from unit tests.
