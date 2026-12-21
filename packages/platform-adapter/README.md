# Platform read fallback

The runtime adapter can own a `FallbackGuard` per trusted peer and
authorization scope. Pass lazy asynchronous read adapters. Both the peer
and the standalone reader must authorize independently; never use fallback
to retry a write or to provide data denied by the peer. Synchronous
blocking work and detached side effects are not cancellable by this guard.

The guard allocates 125 ms for the platform attempt within a 475 ms
combined budget. Availability and timeout failures open a two-second
cooldown. A competing request does not start another peer call or wait
behind it; it tries the independently authorized local path. Denials and
invalid peer responses are surfaced rather than falling back. Explicit
standalone mode never invokes the peer callback.

This module does not connect to an upstream SDK or OIDC provider. Tests
exercise a disposable loopback peer that accepts a request but does not
respond, plus bounded local time, recovery, contention and refusal.
