# Vigilant project architecture

This is a TanStack Start / React 19 application deployed to Netlify. The design is a light engineering console with a fixed navigation rail, forest-green accents, DM Sans text, IBM Plex Mono code, and compact operational panels. Preserve responsive layouts and keyboard-accessible actions.

## Main directories

- `src/routes/index.tsx`: console views, upload workflow, run selection, filters, paging, charts, regression control, and sample inspector.
- `src/styles.css`: shared tokens, responsive layout, panel and modal styling.
- `src/routes/__root.tsx`: document shell and product metadata. No explicit og:image; the platform supplies it.
- `src/lib/telemetry.ts`: shared record types, runtime upload validation, classification, metrics, and signature clustering.
- `src/lib/demo.ts`: deterministic illustrative runs. Never present these as real executions or persist them automatically.
- `netlify/functions/telemetry.mts`: versioned ingestion/query API and honest hosted regression unavailability response.
- `db/schema.ts`, `db/index.ts`, `drizzle.config.ts`: Postgres schema and Drizzle client. Use the beta Drizzle adapter packages required by Netlify Database.
- `netlify/database/migrations`: generated schema migrations, applied by the platform at deploy time.
- `batch_triage_runner.py`: independent local hashing/profiling/dispatcher adapter. Never deserialize an artifact in the host process.
- `hub/`: local Python analysis helpers, FastAPI proxy to hosted persistence, Streamlit companion, fixture, and metadata tests.

## Data and implementation conventions

All persisted records use Netlify Database, never local JSON or SQLite. Transient UI state uses React state. Validate every JSONL record before entering a single transaction; batch large inserts inside that transaction. Schema edits require a generated migration. Never apply a migration directly.

Keep TypeScript and Python classifications aligned. ERROR and TIMEOUT override expected labels. MALICIOUS/SUSPICIOUS is FN; BENIGN/SUSPICIOUS and unknown ground truth are UNKNOWN rather than passing. Accuracy is correct classifications divided by all evaluated samples. Root-cause grouping counts a token once per failing sample.

Keep all uploaded strings in React text or Streamlit safe text/JSON rendering. Do not use dangerouslySetInnerHTML or unsafe_allow_html. Hosted functions never execute model or baseline binaries. The fixed local baseline runner must return machine-readable metrics, execute unprivileged, and remain bounded to 120 seconds. An unavailable runner never means a passed gate.

The Python dispatcher is a trusted external integration. It must enforce Docker isolation and cleanup; the runner only bounds the adapter subprocess. 7z static extraction is intentionally unsupported and reported in telemetry. Do not imply full AST reconstruction from opcode token pairing.

Uploaded runs replace example data. Do not seed the database with demo evaluations. Upload ceiling is 4 MB / 15,000 records. Hosted run history currently returns the latest 100 runs and all their records; for larger deployments introduce paginated record endpoints and SQL aggregations.

The generated project has no authentication layer. Do not imply access isolation beyond deployment controls.

Follow run-specific platform restrictions for validation. This generation used file inspection only, without starting servers, building, or running tests.
