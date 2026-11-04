# Vigilant Telemetry & Evaluation Hub

A shared engineering workspace for distributed model security evaluations. Teammate hardware handles model artifacts; the hub accepts JSONL metadata, stores evaluation runs, computes outcome metrics, and clusters failure signatures.

The hosted application uses React 19, TanStack Start, TypeScript, Netlify Functions, and Netlify Database (Postgres) through Drizzle ORM. The responsive console includes latency and outcome charts, run selection, searchable failure tables, sample inspection, root-cause clusters, telemetry export, and a regression controller. Initial examples are explicitly labeled and are replaced by uploaded runs.

## Run locally

Use Node 22.13+ and pnpm:

```bash
pnpm install
netlify dev --port 8889
```

The platform provisions the database and applies generated migrations during deployment. Schema definitions live in `db/schema.ts`; migration files live in `netlify/database/migrations`. Do not manually apply migrations.

## Distributed runner

Python 3.10+ is recommended. The runner uses the standard library:

```bash
python3 batch_triage_runner.py ./models --expected BENIGN --output telemetry.jsonl
python3 batch_triage_runner.py ./models --expected BENIGN --output telemetry.jsonl --resume
```

Use separate labeled directories or runs for benign and malicious artifacts. Unknown labels are counted separately, never treated as passing negatives. Hashes cover every artifact byte, including ZIP and 7z files. Static profiling reads bounded pickle streams and ZIP pickle members without deserializing them. 7z opcode extraction is explicitly marked unsupported and delegated to the sandbox dispatcher. STACK_GLOBAL resolution is best-effort token pairing, not a complete pickle virtual machine.

Supply a trusted local `container_dispatcher.py` exposing `detonate_in_container(path: str) -> dict`. The dictionary must contain `verdict`, `confidence`, and `summary`, with an optional `error`. The dispatcher must perform execution inside isolated Docker containers, enforce its own container lifetime, and clean containers on timeout. The runner bounds the dispatcher process to 15 seconds by default. An absent dispatcher produces ERROR telemetry. No core scanning engine or Docker sandbox is bundled, and no real model evaluation is represented by the example workspace.

Uploads accept `.jsonl` files up to 4 MB and 15,000 records, allowing multipart requests to fit the hosted function payload limit. Split larger telemetry streams into separate runs. Invalid records reject the entire upload; database writes use one transaction with batched inserts.

A six-outcome golden fixture is provided in `hub/fixtures/sample_telemetry.jsonl` and can also be downloaded from the console documentation.

## API

- `POST /api/v1/telemetry/upload`: multipart `file` field; optional `environment_info` field.
- `GET /api/v1/runs`: latest 100 runs, including telemetry and computed metrics.
- `GET /api/v1/runs/{run_id}/failures`: failing records, metrics, and import clusters.
- `POST /api/v1/regression/verify`: returns UNAVAILABLE on the hosted node because the local baseline runner is absent.

## Optional Python services

The Python tools use the same hosted database through the API, rather than creating a separate SQLite store. Configure `VIGILANT_HUB_URL` to target another deployment if required.

```bash
python3 -m pip install -r hub/requirements.txt
uvicorn hub.app:app --host 127.0.0.1 --port 8000
streamlit run hub/dashboard.py --server.port 8501
```

The local FastAPI regression endpoint executes only the fixed `~/run_eval_94.py` script, as an unprivileged user, with a 120-second timeout. It requires a machine-readable JSON summary line with `total_evaluated: 94` and a `metrics` object containing integer `true_positives`, `true_negatives`, `false_positives`, `false_negatives`, `errors`, and `timeouts` values. Passing requires 94 correct classifications and zero failures in every failure category. Missing or malformed evidence blocks promotion. The hosted browser console does not connect to a visitor's localhost; use the Streamlit companion for local baseline execution.

## Verification

Metadata tests in `hub/tests/test_hub_flow.py` cover all six outcomes, unknown labels, signature deduplication, streaming SHA-256 integrity, and non-executing static opcode extraction. Run with `python3 -m pytest hub/tests` in a configured development environment. Tests, builds, and local servers were not executed during project generation; the deployment pipeline performs build validation.

Telemetry text is rendered using React or Streamlit text/JSON components, without raw HTML. The application accepts metadata only and does not deserialize models on the hub. This initial shared workspace has no user authentication or role model; deployment access controls should match the intended audience before ingesting private operational telemetry.
