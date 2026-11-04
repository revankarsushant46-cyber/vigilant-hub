import json
import copy
import os
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

LOCAL = Path(".local_runs.json")
GLOBAL = Path(".global_corpus.json")
BACKUP_DIR = Path("rollback-safety")

RUN_ID = "run-mvp6ko13"
OLD_PHASE6_SOURCE = ("run-mvp6ko13", "sandesh1i", 6)

# First run with False. Change to True only after reviewing the report.
APPLY = True


def read_json(path):
    return json.loads(path.read_text())


def write_atomic(path, data):
    temp = path.with_name(path.name + ".repair-tmp")
    temp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(temp, path)


def get_runs(data):
    return data if isinstance(data, list) else data.get("runs", [])


def sample_id(record):
    return str(record.get("sample_id", "")).strip().lower()


def main():
    local = read_json(LOCAL)
    global_data = read_json(GLOBAL)

    runs = get_runs(local)
    run = next(r for r in runs if r.get("run_id") == RUN_ID)

    phases = run.get("phases", [])
    phase_map = {p["phase_id"]: p for p in phases}

    required = {1, 2, 3, 4, 5, 6}
    if not required.issubset(phase_map):
        raise RuntimeError("Expected phases 1–6; refusing to modify data.")

    p1 = phase_map[1]
    p2 = phase_map[2]
    p3 = phase_map[3]
    p4 = phase_map[4]
    p5 = phase_map[5]
    p6 = phase_map[6]

    # Phase 1 is the original authoritative 266-record history.
    baseline_records = p1.get("records", [])
    baseline_ids = {sample_id(r) for r in baseline_records}

    if len(baseline_records) != 266 or len(baseline_ids) != 259:
        raise RuntimeError(
            f"Unexpected baseline: {len(baseline_records)} records, "
            f"{len(baseline_ids)} unique IDs. Refusing."
        )

    # Phases 2 and 3 must remain exact copies of the original baseline set.
    for number, phase in ((2, p2), (3, p3)):
        records = phase.get("records", [])
        if len(records) != 266 or {sample_id(r) for r in records} != baseline_ids:
            raise RuntimeError(
                f"Phase {number} does not match the original baseline. Refusing."
            )

    # Phases 4 and 5 must contain the 259 baseline identities plus 106 extras.
    filtered_phases = {}
    for number, phase in ((4, p4), (5, p5)):
        records = phase.get("records", [])
        ids = {sample_id(r) for r in records}
        extras = ids - baseline_ids
        missing = baseline_ids - ids

        if len(records) != 365 or len(ids) != 365:
            raise RuntimeError(f"Phase {number} count changed. Refusing.")
        if len(extras) != 106 or missing:
            raise RuntimeError(
                f"Phase {number} identity mismatch: "
                f"{len(extras)} extras, {len(missing)} missing. Refusing."
            )

        filtered = [r for r in records if sample_id(r) in baseline_ids]

        if len(filtered) != 259:
            raise RuntimeError(f"Phase {number} did not filter to 259 records.")

        filtered_phases[number] = filtered

    # Phase 6 is the 617-record collective suite.
    collective = p6.get("records", [])
    collective_ids = {sample_id(r) for r in collective}

    if len(collective) != 617 or len(collective_ids) != 617:
        raise RuntimeError("Phase 6 is not exactly 617 unique records. Refusing.")

    if not baseline_ids.issubset(collective_ids):
        raise RuntimeError("Phase 6 is missing baseline identities. Refusing.")

    # Find the exact Overall Phase 2 snapshot.
    snapshots = global_data.get("snapshots", [])
    snapshot = next(
        (s for s in snapshots if s.get("snapshot_id") == "global-phase-2"),
        None
    )
    if snapshot is None:
        raise RuntimeError("Overall Phase 2 snapshot not found. Refusing.")

    if len(snapshot.get("records", [])) != 696:
        raise RuntimeError("Overall Phase 2 snapshot is not 696 records.")

    current_records = global_data.get("current_records", {})
    if len(current_records) != 696:
        raise RuntimeError("Global current corpus is not 696 records.")

    # Locate the 617 current records attributed to sandesh1i Phase 6.
    matching = []
    for key, item in current_records.items():
        source = item.get("source") or {}
        identity = (
            source.get("run_id"),
            source.get("run_name"),
            source.get("phase_id")
        )
        if identity == OLD_PHASE6_SOURCE:
            matching.append((key, item))

    if len(matching) != 617:
        raise RuntimeError(
            f"Expected 617 globally attributed Phase 6 records; "
            f"found {len(matching)}. Refusing."
        )

    global_ids = {sample_id(item.get("record", {})) for _, item in matching}
    if global_ids != collective_ids:
        raise RuntimeError("Global Phase 6 identities do not match. Refusing.")

    # Prepare copies; original loaded data remains untouched until validation.
    new_local = copy.deepcopy(local)
    new_global = copy.deepcopy(global_data)

    new_run = next(r for r in get_runs(new_local) if r.get("run_id") == RUN_ID)
    new_phases = []

    for phase in new_run["phases"]:
        number = phase["phase_id"]

        if number == 6:
            continue

        updated_phase = phase
        if number in (4, 5):
            updated_phase["records"] = copy.deepcopy(filtered_phases[number])

            if "total_samples" in updated_phase:
                updated_phase["total_samples"] = 259

            if "labeled_samples" in updated_phase:
                updated_phase["labeled_samples"] = sum(
                    1 for r in updated_phase["records"]
                    if str(r.get("expected") or "").strip().upper()
                    not in ("", "UNKNOWN", "UNLABELED", "NONE", "NULL")
                )

            if "unlabeled_samples" in updated_phase:
                updated_phase["unlabeled_samples"] = sum(
                    1 for r in updated_phase["records"]
                    if str(r.get("expected") or "").strip().upper()
                    in ("", "UNKNOWN", "UNLABELED", "NONE", "NULL")
                )

        new_phases.append(updated_phase)

    new_run["phases"] = new_phases

    # The latest valid individual-run state is filtered Phase 5.
    new_run["records"] = copy.deepcopy(filtered_phases[5])
    if "total_samples" in new_run:
        new_run["total_samples"] = 259

    # Reattribute only the 617 current global wrappers.
    new_current = new_global["current_records"]
    timestamp = snapshot["created_at"]

    for key, item in new_current.items():
        source = item.get("source") or {}
        identity = (
            source.get("run_id"),
            source.get("run_name"),
            source.get("phase_id")
        )

        if identity == OLD_PHASE6_SOURCE:
            source["run_id"] = new_global["corpus_id"]
            source["run_name"] = "Overall"
            source["phase_id"] = 2
            source["phase_timestamp"] = timestamp
            # Preserve record_index and the actual record.
            item["source"] = source

    # Validate the proposed result before any file is written.
    check_run = next(
        r for r in get_runs(new_local) if r.get("run_id") == RUN_ID
    )
    check_phases = {p["phase_id"]: p for p in check_run["phases"]}

    if set(check_phases) != {1, 2, 3, 4, 5}:
        raise RuntimeError("Individual run phase list is incorrect.")

    if any(len(check_phases[n]["records"]) != 266 for n in (1, 2, 3)):
        raise RuntimeError("Original phases were altered.")

    if any(len(check_phases[n]["records"]) != 259 for n in (4, 5)):
        raise RuntimeError("Filtered phase counts are incorrect.")

    if len(check_run["records"]) != 259:
        raise RuntimeError("Individual current records are not 259.")

    if len(new_global["current_records"]) != 696:
        raise RuntimeError("Global corpus size changed.")

    new_sources = Counter()
    for item in new_global["current_records"].values():
        source = item.get("source") or {}
        new_sources[(
            source.get("run_id"),
            source.get("run_name"),
            source.get("phase_id")
        )] += 1

    if new_sources.get(("vigilant-global", "Overall", 2)) != 617:
        raise RuntimeError("Overall attribution validation failed.")

    if new_sources.get(("run-mvp7tqjy", "manoj1", 2)) != 79:
        raise RuntimeError("The other run's attribution changed.")

    if len(new_global["snapshots"]) != len(global_data["snapshots"]):
        raise RuntimeError("Snapshot count changed.")

    for old_snap, new_snap in zip(global_data["snapshots"], new_global["snapshots"]):
        if old_snap["records"] != new_snap["records"]:
            raise RuntimeError("A historical snapshot was modified.")

    print("\nVALIDATION PASSED")
    print("Individual run:")
    print("  Phases 1–3: 266 records each, unchanged")
    print("  Phases 4–5: 259 records each")
    print("  Phase 6: removed from individual run")
    print("  Current records: 259")
    print("\nOverall:")
    print("  Current records: 696")
    print("  Overall Phase 2 attribution: 617")
    print("  manoj1 Phase 2 attribution: 79")
    print("  Historical snapshots: unchanged")

    if not APPLY:
        print("\nDRY RUN ONLY — no files changed.")
        print("After reviewing, set APPLY = True and run this script again.")
        return

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    local_backup = BACKUP_DIR / f"local-before-attribution-repair-{stamp}.json"
    global_backup = BACKUP_DIR / f"global-before-attribution-repair-{stamp}.json"

    local_backup.write_text(LOCAL.read_text())
    global_backup.write_text(GLOBAL.read_text())

    write_atomic(LOCAL, new_local)
    write_atomic(GLOBAL, new_global)

    print("\nREPAIR APPLIED")
    print("Backups:")
    print(" ", local_backup)
    print(" ", global_backup)


if __name__ == "__main__":
    main()
