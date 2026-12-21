# Yjs v1 room document layer

`yjs_room::YjsRoomStore` stores real Yjs v1 document updates and computes missing
updates from the peer's encoded state vector. It is separate from the old
benchmark snapshot DTO, which only merges counters and stores client-provided
text. Do not reinterpret an old snapshot as a genuine Yjs update.

- Resolve the tenant and document from authenticated, authorized host context to
  create a `RoomKey`. Authorize reads/writes before calling the store; constructing
  a key does not grant a permission.
- Share one store instance per WAL path. `create` initializes a room idempotently;
  `sync` returns a version, state vector and binary update from the same read.
- Submit a bounded v1 message to `apply` with the room version. On conflict, refresh
  state then retry the original update. Duplicate CRDT operations do not duplicate
  text, but a successful apply can advance the local storage version.
- The local WAL stores full snapshots, including waiting dependencies from offline
  clients. A vector describes insertion clocks, so a peer with the same vector can
  still need a deletion update. Deletion tombstones prevent replay resurrection;
  they do not erase old WAL frames.
- Apply host authentication, size/rate/deadline bounds and retention policy before
  exposing binary inputs. This is a local store, not distributed PostgreSQL state
  or the R11 WebSocket/awareness protocol. The portable fixture covers Yjs v1 only.

`fixtures/yjs_v1.json` comes from the JavaScript Yjs implementation (`yjs@13.6.27`).
`fixtures/generate_yjs_v1.mjs` regenerates it when run in an isolated directory
with that npm package installed. To verify the reverse direction, pass the
output of `cargo run --locked --manifest-path collab/crdt/Cargo.toml --example js_peer_delta`
as its first argument. Format background: [Yjs document updates](https://docs.yjs.dev/api/document-updates).

Still needed for production: bind this operation to the authenticated R11 gateway
and its negotiated WebSocket contract, expire and rate-limit ephemeral awareness,
add shared persistence and reconnect/backpressure across replicas, and measure
actual P95 propagation with 25 concurrent editors. Local CRDT convergence is not a
latency result.
