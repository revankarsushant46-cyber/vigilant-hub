import json
import hashlib
import os
import re
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter, defaultdict

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / ".local_runs.json"
OUTPUT = ROOT / ".global_corpus.json"

ELIGIBLE = {
    "run-mvr24cfi",
    "run-mvp7tqjy",
    "run-mvp6lfzm",
    "run-mvp6ko13",
}

EXCLUDED = {
    "vigilant-v2-master-102",
    "vigilant-v2-multiformat-8",
}

EXPECTED_TOTAL = 696


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def parse_timestamp(value):
    if not value:
        raise ValueError("Missing phase timestamp")

    value = value.replace("Z", "+00:00")
    return datetime.fromisoformat(value)


def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"))


def main():
    if OUTPUT.exists():
        raise RuntimeError(
            f"{OUTPUT.name} already exists. Refusing to overwrite it."
        )

    original_bytes = SOURCE.read_bytes()
    original_hash = sha256_bytes(original_bytes)
    runs = json.loads(original_bytes)

    found = {
        run["run_id"]: run
        for run in runs
        if run.get("run_id") in ELIGIBLE
    }

    if set(found) != ELIGIBLE:
        raise RuntimeError(
            f"Eligible run mismatch. Missing: {ELIGIBLE - set(found)}"
        )

    current = {}
    duplicate_report = {}

    for run_id in ELIGIBLE:
        run = found[run_id]
        records = run.get("records", [])
        phases = run.get("phases", [])

        if not phases:
            raise RuntimeError(f"No phases found in {run['name']}")

        latest_phase = phases[-1]
        phase_records = latest_phase.get("records", [])

        if Counter(map(canonical, records)) != Counter(
            map(canonical, phase_records)
        ):
            raise RuntimeError(
                f"Current records do not match latest phase: {run['name']}"
            )

        phase_timestamp = latest_phase.get("timestamp")
        timestamp_key = parse_timestamp(phase_timestamp)

        seen_in_run = set()
        duplicate_count = 0

        for index, record in enumerate(records):
            sid = record.get("sample_id")

            if not isinstance(sid, str) or not re.fullmatch(
                r"[a-fA-F0-9]{64}", sid
            ):
                raise ValueError(
                    f"Invalid SHA-256 in {run['name']}, record {index}"
                )

            sid = sid.lower()

            if sid in seen_in_run:
                duplicate_count += 1
                continue

            seen_in_run.add(sid)

            candidate = {
                "sample_id": sid,
                "record": record,
                "source": {
                    "run_id": run_id,
                    "run_name": run["name"],
                    "phase_id": latest_phase["phase_id"],
                    "phase_timestamp": phase_timestamp,
                    "record_index": index,
                },
                "_timestamp_key": timestamp_key,
            }

            existing = current.get(sid)

            if (
                existing is None
                or timestamp_key > existing["_timestamp_key"]
            ):
                current[sid] = candidate

        duplicate_report[run["name"]] = duplicate_count

    if len(current) != EXPECTED_TOTAL:
        raise RuntimeError(
            f"Expected {EXPECTED_TOTAL} unique identities, "
            f"found {len(current)}. Nothing written."
        )

    for entry in current.values():
        entry.pop("_timestamp_key")

    created_at = datetime.now(timezone.utc).isoformat()

    # One entry per SHA, ordered deterministically.
    ordered_records = [
        current[sid]
        for sid in sorted(current)
    ]

    corpus = {
        "schema_version": 1,
        "corpus_id": "vigilant-global",
        "created_at": created_at,
        "updated_at": created_at,

        "source_policy": {
            "eligible_run_ids": sorted(ELIGIBLE),
            "excluded_run_ids": sorted(EXCLUDED),
            "selection_rule": (
                "Newest eligible run latest-phase timestamp wins "
                "for each SHA-256 identity."
            ),
            "within_run_duplicate_rule": (
                "First occurrence wins in the global copy; "
                "original individual records remain unchanged."
            ),
        },

        "total_samples": len(current),
        "current_records": current,

        "snapshots": [
            {
                "snapshot_id": "global-phase-1",
                "phase_id": 1,
                "name": "Initial Global Baseline",
                "created_at": created_at,
                "total_samples": len(current),
                "records": ordered_records,
            }
        ],

        "bootstrap_audit": {
            "source_file": ".local_runs.json",
            "source_sha256": original_hash,
            "eligible_runs": len(ELIGIBLE),
            "excluded_runs": len(EXCLUDED),
            "duplicate_records_skipped_in_global_copy": duplicate_report,
        },
    }

    output_bytes = json.dumps(
        corpus, indent=2, ensure_ascii=False
    ).encode("utf-8")

    # Atomic creation in the same directory.
    fd, temp_name = tempfile.mkstemp(
        prefix=".global_corpus.",
        suffix=".tmp",
        dir=ROOT,
    )

    try:
        with os.fdopen(fd, "wb") as temp_file:
            temp_file.write(output_bytes)
            temp_file.flush()
            os.fsync(temp_file.fileno())

        if OUTPUT.exists():
            raise RuntimeError("Global corpus appeared during bootstrap.")

        os.replace(temp_name, OUTPUT)

    except Exception:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
        raise

    if sha256_bytes(SOURCE.read_bytes()) != original_hash:
        raise RuntimeError(
            "WARNING: Source dataset changed during bootstrap!"
        )

    print("\nGLOBAL CORPUS CREATED SUCCESSFULLY")
    print("-" * 45)
    print("File:", OUTPUT.name)
    print("Unique identities:", len(current))
    print("Snapshots:", len(corpus["snapshots"]))
    print("Initial phase:", corpus["snapshots"][0]["name"])
    print("\nDuplicate rows skipped in global copy:")

    for name, count in duplicate_report.items():
        print(f"  {name}: {count}")

    print("\nOriginal dataset SHA-256:", original_hash)
    print("Original dataset remains unchanged.")


if __name__ == "__main__":
    main()
