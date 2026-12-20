# Engineering Controls Inventory (`tera-rrj`)

## 1. In-Repo Automated Controls
| Control | Path | Enforcement |
| :--- | :--- | :--- |
| Fail-closed PR evidence & diff validator | `scripts/ci/verify-pr-evidence.mjs` | Blocks missing PR evidence, master-tracker auto-close keywords, skipped tests, `continue-on-error: true`, `TODO`/`FIXME` in added source, spoofable identity/role headers, FNV-1a/MD5 placeholder hashes, and failing/empty JSON test reports |
| Validator regression test suite | `scripts/ci/verify-pr-evidence.test.mjs` | Executed in CI via `node --test` |
| Hardened two-job verification gate | `.github/workflows/tera-rrj-verification-gate.yml` | Read-only `pull_request` + `push` + `workflow_dispatch`; pinned action SHAs; `step-security/harden-runner`; single stable required check `tera-rrj Verification Gate` |
| Centralized fail-closed auth & RBAC guard | `core/auth/src/lib.rs` | Real SHA-256 API key lookup, SHA-256 session cookie lookup, HMAC-SHA256 signed Bearer tokens, validated `TERA_RRJ_SIGNING_SECRET`, `401`/`403` JSON responses with `Cache-Control: no-store` |
| PR evidence template | `.github/pull_request_template.md` | Enforces Acceptance Evidence table, before-fix/negative-case proof, 8-item checklist, and `Part of #<tracker>` |
| Code ownership protection | `CODEOWNERS` | Protects `.github/workflows/`, `scripts/ci/`, `ci/`, `docs/engineering/`, `core/auth/`, `AGENTS.md`, `CONTRIBUTING.md` |

## 2. Host-Side Activation Commands (Run Locally by Repo Maintainer)
```bash
# 1. Apply branch protection ruleset to main (requires gh CLI authenticated with repo admin scope)
bash ci/protect-main.sh darksarkar28-boop/tera-rrj

# 2. Install/update the standing engineering guide issue
bash ci/install-standing-guide.sh darksarkar28-boop/tera-rrj
```
