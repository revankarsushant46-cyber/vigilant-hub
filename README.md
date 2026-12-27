<div align="center">

# Vigilant · Telemetry & Evaluation Hub

**Bring model-security evaluation evidence into one engineering workspace.**

Distributed runner · JSONL contract · Outcome analysis · Regression verification

`Python` · `React 19` · `TanStack Start` · `PostgreSQL` · `TypeScript`

[Runner](#distributed-runner) · [Run locally](#run-locally) · [API](#api) · [Verification](#verification)

</div>

---

Teammate hardware handles the model artifacts; Vigilant accepts JSONL metadata, stores evaluation runs, computes outcome metrics and clusters failure signatures. The hub does not execute model artifacts.

## Architecture

```text
Trusted local dispatcher + bounded static profiling
                    │
              JSONL metadata
                    │
     Upload validation → transactional persistence
                    │
          PostgreSQL runs + evaluation records
                    │
      Outcome metrics → Failure clusters → Console
```

| Layer | Implementation |
| --- | --- |
| Runner | `batch_triage_runner.py` hashes inputs, extracts bounded static features and hands execution to an independently supplied dispatcher. |
| Data model | `db/schema.ts` stores runs and evaluation records in Postgres via Drizzle ORM. |
| Evaluation | `src/lib/telemetry.ts` separates TP, TN, FP, FN, REVIEW, ERR, TIMEOUT and UNKNOWN; cluster signatures group investigations, not proven root causes. |
| Interfaces | Browser console; optional FastAPI/Streamlit companion; metadata-only upload, failure and run endpoints. |

> **Security boundary:** no scanner or sandbox is distributed with this hub. It has no authentication or role model yet. Run local experiments only with authorized sample artifacts and an independently trusted, isolated dispatcher; do not ingest private operational data into an unprotected deployment.

The hosted application uses React 19, TanStack Start, TypeScript, Netlify Functions, and Netlify Database (Postgres) through Drizzle ORM. The responsive console includes latency and outcome charts, run selection, searchable failure tables, sample inspection, root-cause clusters, telemetry export, and a regression controller. Initial examples are explicitly labeled and are replaced by uploaded runs.

## Run locally

Use Node 22.13+ and pnpm:

```bash
pnpm install
pnpm exec netlify dev --port 8888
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

Metadata tests in `hub/tests/test_hub_flow.py` cover all six outcomes, unknown labels, signature deduplication, streaming SHA-256 integrity, and non-executing static opcode extraction. Run with `python3 -m pytest hub/tests` in a configured development environment. The [offline CI workflow](.github/workflows/ci.yml) runs Python metadata fixtures and the TypeScript telemetry checks on pushes and pull requests. For a local verification run:

```sh
python3 -m pip install -r hub/requirements.txt
python3 -m pytest hub/tests
node --test tests/telemetry.test.mjs
```

These fixtures do not invoke a real dispatcher, validate the hosted database or establish a scanner's real-world detection rate. The application build and authorized end-to-end deployment tests remain separate release checks.

Telemetry text is rendered using React or Streamlit text/JSON components, without raw HTML. The application accepts metadata only and does not deserialize models on the hub. This initial shared workspace has no user authentication or role model; deployment access controls should match the intended audience before ingesting private operational telemetry.
