# R34-F50 local gRPC + persistent Redis batch queue

Opt-in implementation of actual Tonic HTTP/2 protobuf Submit/Status/Cancel
RPCs, Redis Streams consumer groups and isolated born-digital PDF page
text extraction. This is separate from the legacy WAL metadata adapter.
The worker extracts real text with Poppler and persists only per-page
success/failure receipts and total trimmed UTF-8 byte count; no extracted
text is stored in the broker. It is not a complete production OCR
pipeline, S3/R2 upload/download implementation or 1,000-page SLA proof.

## Run locally

On Linux with `pdfinfo`, `pdftotext`, `timeout`, `prlimit`, and a
dedicated local Redis 7.2+ instance configured for persistent AOF, use:

```sh
cargo run --locked --manifest-path Cargo.toml --features transport --bin batch-server -- operator-config.json
```

Operator config (replace example placeholders before use):

```json
{
  "listen_port": 50051,
  "redis_port": 6379,
  "namespace": "dedicated-local-batch",
  "worker_id": "unique-per-live-process",
  "credentials": [{"tenant":"tenant-a","token_sha256":"<64 lowercase hex SHA-256 of a high-entropy token>"}],
  "artifacts": [{"tenant":"tenant-a","handle":"approved-pdf","sha256":"<64 lowercase hex SHA-256 of approved PDF>","pages":2,"path":"/operator/approved.pdf"}]
}
```

The daemon only binds IPv4 loopback. The Redis endpoint is fixed to
operator-selected loopback port; use a dedicated private Redis with
protected storage and no untrusted writers. Do not expose either
service to a network without integrating production TLS, Redis ACLs,
tenant authorization and revocation. Real credentials and source
manifests belong in protected operator configuration outside Git.
Bearer tokens must be high-entropy and at least 32 visible ASCII
characters; the registry compares SHA-256 digests in constant time.
Tenant identity is derived from verified metadata, not request text.
Each live worker needs a unique consumer name; do not reuse it while
an older worker could still be alive.

Use `proto/batch.proto` with generated client, sending
`authorization: Bearer <token>` metadata. Submit accepts only the
tenant-registered object handle and a bounded idempotency key, not a
presigned URL, filename, page count or worker-supplied measurement.
The registry verifies the exact source bytes, SHA-256 and Poppler
page count before admission. Source files are operator-approved,
regular nofollow files, held in bounded process memory; callers cannot
change paths or URLs.

The broker atomically admits the job and one stream entry per page,
deduplicates request keys within each tenant and rejects changed
artifact fingerprints. Job/status/cancel keys are tenant-scoped.
The queue is capped at 4,096 outstanding stream entries and 4,096 job
records, each PDF at 1,000 pages/16 MiB, registry at 64 MiB. Completed
job records are retained until an operator-defined lifecycle is added;
no silent eviction. One page executes per worker loop. Each page uses
anonymous descriptors, fixed executable/flags, bounded subprocess CPU,
address space, output and deadline, with no source-bearing logs.
Empty pages are not an OCR success guarantee. No claim of OS-enforced
network isolation or zero retention is made.

AOF persistence plus consumer group pending entries enable redelivery
after process/broker interruption; the worker scans reclaim cursors,
caps crashed-page redelivery attempts and commits the accounting receipt
and ACK/delete atomically. Stale consumers cannot finish another
consumer's pending entry; a repeated completion cannot inflate totals.
Cancellation prevents later page results from counting; a running
process may finish but its receipt is discarded. Broker reconnects
after transient disconnects. Physical extraction can be repeated
(at-least-once); only receipt accounting is once, not exactly-once
execution or financial billing. No automatic external charge occurs.
AOF fsync/durability and backup policies are operator responsibilities.

## Verification

The dedicated CI uses a digest-pinned disposable Redis 7.2.12 with
appendonly/appendfsync always, real loopback Tonic requests, actual
two-page synthetic PDFs, worker reclaim/duplicate receipt, Redis
container restart with pending data, rejection of cross-tenant reads
and cancellation, idempotency conflict, retry cap, poison/missing
artifact failure and admission capacity. No customer documents are
processed. The test checks actual extracted byte counts and durable
state, not caller-reported throughput.

Legacy WAL records remain metadata-only and cannot assert gRPC dispatch,
zero-copy, isolation, discount, measured SLA or public URL safety.
Legacy URL structural checks are not SSRF authorization; no URL is
fetched. Remaining: R03/R43 authenticated source and result contracts,
actual broker and object-store TLS/ACL/KMS, streaming S3/R2 with trusted
handles, multi-worker throughput, rendered OCR pages, scheduled retention,
dead-letter/operational telemetry and representative <18s/1,000-page
benchmark. No production deployment, discount or merge is implied.
