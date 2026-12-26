# Offline metadata verification

Run `python -m pytest hub/tests` after installing the minimal test dependencies
in .github/workflows/ci.yml, and `node --test tests/telemetry.test.mjs` with Node
24. CI runs metadata fixture tests only, without scanning artifacts, using the
production database, provisioning a deployment, or contacting AI providers.

## Before deployment

- Python and TypeScript classifiers currently disagree on suspicious verdicts,
  unknown ground truth and error precedence. Decide on a single published
  classification policy and retain cross-language golden cases before
  changing benchmark counts. This patch preserves current scoring policy.
- Telemetry parsing can silently ignore non-object lines, and defaults some
  missing data. Define a strict schema for ingestion and a separate tolerant
  import path; reject malformed payloads atomically.
- Add authentication, authorization and per-user data isolation before any
  real telemetry is uploaded. Current deployment controls are not a role model.
- Move generated local corpora, cached files, historical backups and bytecode
  out of Git after reviewing data retention and provenance. No historical data
  is inspected or removed by this patch.
- Add frontend build checks with locked dependencies and test isolated,
  disposable migrations; no production DB calls belong in CI.
