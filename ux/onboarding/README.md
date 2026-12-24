# Onboarding starter import

The onboarding adapter supports a self-contained, offline-safe synthetic starter import.
The caller must supply an authenticated tenant from the host application's verified
context, not a tenant identifier accepted from an HTTP request body.

1. Load a bundled template preview with `starter_template(template_id)`.
2. Create a session with `import_source: "starter_demo"` and `sample_doc_count: 1`.
3. Advance to `source_connected`, then `template_selected`, using the current session version.
4. Call `import_starter(tenant_id, session_id, expected_version)`. The bundled preview, import
   receipt, audit transition and session version are stored in the same WAL record.
5. Display the receipt and advance to `completed`. On a stale version, reload existing progress
   instead of indicating that the import failed or retrying blindly.

The fixtures contain synthetic demo data only. The demo does not access an account, read
a tenant's PDF, or fetch an external URL. A client-submitted stage or checklist does not
substitute for an import receipt. The adapter deliberately rejects using the demo import to
certify a PDF or connector source.

Production host integration remains separate: authenticate and authorize the session
before dispatch, mount the wizard and upload routes, issue receipts for real successful
imports, and use the shared PostgreSQL admission/usage path. The `source_connected`
stage in this crate records the workflow's source selection, not verified credentials
at an external provider. Measure actual browser LCP and verify failure/retry and tenant
isolation in the mounted flow before rollout.
