# R34-F54 local authenticated HITL review

The opt-in loopback adapter serves a bundled React side-by-side source crop and extracted value review client. It uses the repository's central `AuthGuard` for explicit bearer/API credentials, tenant scoping and read/write roles. Browser input is a short-lived bearer token and queue ID; no cookie, local/session storage, third-party client script or raw credential persistence. Crop requests are authenticated, served as bounded PNGs generated from operator-provisioned page bytes whose SHA-256 was checked at startup. The queue binds the exact source-page digest, field geometry and tenant. No client-provided URL is retrieved. A stale version blocks mutations; the UI shows an error and requires refresh before another decision.

```sh
cd ocr/hitl-review/web
npm ci --ignore-scripts
npm run build
cd ..
cargo build --locked --features serve --bin review-server
# Export a real operator-provisioned TERA_RRJ_SIGNING_SECRET, supply a central
# file-auth snapshot and private WAL directory; no default secret.
./target/debug/review-server /operator/registry.json /operator/review-data /operator/auth.json web/dist/app.js 18758
```

The registry is trusted operator JSON, `{"queues":[{"tenant":"tenant-id","request":<HitlReviewRequest>,"pages":[{"index":0,"file":"page.png","sha256":"..."}]}]}`. Each request has a stable opaque queue ID and field IDs, confidence threshold at least 0.85, and normalized `[x,y,width,height]` bounds wholly inside the source page. Page paths are registry-relative, separate from client requests. Only PNG pages, at most eight per queue, 2048px per side and bounded decoded allocation, crop area and total crop bytes. Reprovisioning with changed source bytes or metadata under the same queue ID is rejected. The tenant-bound internal queue ID protects this service from the older WAL's globally indexed IDs; do not point it at historical releases' un-migrated review store. The single-process WAL adapter is not a distributed production database.

Keyboard shortcuts A/E/R/S (approve/edit/reject/escalate) apply only outside text controls. Source crop must decode before UI submit. Only edits change values. Reviewer identity comes from the verified principal, not submitted JSON; optimistic versions and duplicate-decision rejection protect whole batches. An expressly rejected/escalated field blocks readiness at **any confidence**; only admin with a resolution note can approve/edit it later. Only admin may raise threshold, never lower it. Unverified historic decisions cannot satisfy low-confidence review. Degraded or invalid geometry blocks readiness. This is a local review-readiness result, not authorization to post to ERP. The service never posts invoices or sends correction data to an external model; the local feedback records and minimally scoped generic event do not claim R38 delivery. Client-supplied timing is not an attested SLA.

Tests use actual synthetic PNGs and centrally verified signed credentials, real browser keyboard and same-origin API calls, cross-tenant crops and values, read-only/forged identity denial and stale-version recovery. Remaining: authenticated production R01/R20/R22 source/identity contracts, centralized PostgreSQL and append-only durable R38 delivery, real ERP transaction gate and independently representative browser latency/3s-per-field validation. No deployment or live documents are implied.
