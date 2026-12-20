import test from "node:test";
import assert from "node:assert/strict";
import {
  validatePrBody,
  validateDiff,
  validateTestReport,
} from "./verify-pr-evidence.mjs";

const VALID_PR_BODY = `
## Summary
Part of #1 (R34-F01..R34-F05)

## Acceptance Evidence
| Requirement / Feature | Implementation Files | Persistence / Migration | Auth & Tenant Isolation | Mounted UI / Contract | Verification Command & Result |
| :--- | :--- | :--- | :--- | :--- | :--- |
| R34-F01 | core/adaptive | WAL + SQL | core/auth | /ui/r34-batch-1 | 54/54 passed |

## Negative-Case & Before-Fix Proof
- **Unauthenticated / Spoofed-Header Request (401)**: \`auth_rejects_spoofed_headers_401\` verified HTTP 401 UNAUTHENTICATED.
- **Cross-Tenant / Insufficient-Role Request (403)**: \`auth_rejects_cross_tenant_403\` verified HTTP 403 TENANT_MISMATCH.
- **Validation / Cyclic DAG / Conflict (400/409)**: \`dag_rejects_cycle_400\` verified HTTP 400 and 409 conflict envelope.

## Exact Verification Commands & Results
\`\`\`text
cargo test --all-targets -> 100% passed
\`\`\`

## Mandatory 8-Item Checklist
- [x] Real persistent storage + SQL migration wired
- [x] Real cryptography only
- [x] Centralized core/auth guard enforced
- [x] Dedicated validated REST route + alias mounted
- [x] Mounted interactive CRUD UI page wired
- [x] Positive AND negative regression tests passing
- [x] Formatter and strict linter pass
- [x] Master tracker safety verified
`;

test("validatePrBody accepts complete valid PR body", () => {
  const errors = validatePrBody(VALID_PR_BODY);
  assert.deepEqual(errors, []);
});

test("validatePrBody rejects Closes #1 on master tracker", () => {
  const bad = VALID_PR_BODY.replace("Part of #1", "Closes #1");
  const errors = validatePrBody(bad);
  assert.ok(errors.some((e) => e.includes("Forbidden auto-close keyword")));
});

test("validatePrBody rejects Fixes #2 on master tracker", () => {
  const bad = VALID_PR_BODY.replace("Part of #1", "Fixes #2");
  const errors = validatePrBody(bad);
  assert.ok(errors.some((e) => e.includes("Forbidden auto-close keyword")));
});

test("validatePrBody rejects unchecked checklist items", () => {
  const bad = VALID_PR_BODY.replace("- [x] Real cryptography only", "- [ ] Real cryptography only");
  const errors = validatePrBody(bad);
  assert.ok(errors.some((e) => e.includes("unchecked checklist")));
});

test("validatePrBody rejects missing negative-case proof", () => {
  const bad = VALID_PR_BODY.replace(
    /## Negative-Case & Before-Fix Proof[\s\S]*?## Exact Verification/,
    "## Negative-Case & Before-Fix Proof\n- **Only header:**\n\n## Exact Verification"
  );
  const errors = validatePrBody(bad);
  assert.ok(errors.some((e) => e.includes("at least 2 concrete negative")));
});

test("validateDiff accepts clean Rust source diff", () => {
  const diff = `
+++ b/core/auth/src/lib.rs
+pub fn verify_hmac(secret: &[u8], data: &[u8]) -> bool {
+    !secret.is_empty() && !data.is_empty()
+}
`;
  assert.deepEqual(validateDiff(diff), []);
});

test("validateDiff rejects spoofable x-actor-roles header in API handler", () => {
  const diff = `
+++ b/core/adaptive/src/handler.rs
+let roles = headers.get("x-actor-roles");
`;
  const errors = validateDiff(diff);
  assert.ok(errors.some((e) => e.includes("spoofable identity/role header")));
});

test("validateDiff rejects FNV-1a placeholder hash in source", () => {
  const diff = `
+++ b/core/adaptive/src/hash.rs
+const OFFSET: u64 = 14695981039346656037;
`;
  const errors = validateDiff(diff);
  assert.ok(errors.some((e) => e.includes("non-cryptographic placeholder hash")));
});

test("validateDiff rejects unresolved TODO and continue-on-error: true", () => {
  const diff = `
+++ b/core/adaptive/src/service.rs
+// TODO: implement real persistence later
+++ b/.github/workflows/tera-rrj-verification-gate.yml
+        continue-on-error: true
`;
  const errors = validateDiff(diff);
  assert.ok(errors.some((e) => e.includes("unresolved TODO")));
  assert.ok(errors.some((e) => e.includes("continue-on-error: true")));
});

test("validateDiff rejects it.skip and Rust #[ignore]", () => {
  const diff = `
+++ b/packages/node/tests/example.test.ts
+it.skip("broken test", () => {});
+++ b/core/adaptive/tests/sample.rs
+#[ignore]
`;
  const errors = validateDiff(diff);
  assert.ok(errors.some((e) => e.includes("forbidden skipped/focused")));
  assert.ok(errors.some((e) => e.includes("forbidden #[ignore]")));
});

test("validateTestReport accepts 100% passing report and rejects empty/failing/skipped", () => {
  assert.deepEqual(
    validateTestReport(JSON.stringify({ total: 24, passed: 24, failed: 0, skipped: 0 })),
    []
  );
  assert.ok(
    validateTestReport(JSON.stringify({ total: 0, passed: 0, failed: 0, skipped: 0 })).length > 0
  );
  assert.ok(
    validateTestReport(JSON.stringify({ total: 10, passed: 9, failed: 1, skipped: 0 })).length > 0
  );
  assert.ok(
    validateTestReport(JSON.stringify({ total: 10, passed: 9, failed: 0, skipped: 1 })).length > 0
  );
});
