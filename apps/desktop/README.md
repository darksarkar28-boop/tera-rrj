# R34-F39 offline queue

The desktop crate exposes a bounded SQLCipher queue for pending native
operations. The shell supplies a private app-owned database path, a
high-entropy key from its native vault, and the authenticated workspace
and device identifiers. Never pass production keys on a command line or
log them. The queue rejects a bad key or mismatched workspace or device
rather than replacing data. It does not import plaintext databases.

Stage operations with stable IDs; an identical retry returns the original
sequence while conflicting payloads are rejected. Read bounded pages in
sequence order before reconciliation. Reads do not acknowledge or remove
pending operations. This module does not supply OS keychain integration,
cloud authentication, delta transport, conflict resolution, or installers.

Run `cargo test --locked --manifest-path apps/desktop/Cargo.toml`.
Bundled SQLCipher requires an OpenSSL development package in the build
environment (for example `libssl-dev` on Ubuntu).
