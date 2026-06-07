from __future__ import annotations

import argparse
import time
from pathlib import Path
from typing import Any

from kibana_client import (
    EXPORTS_DIR,
    KibanaClient,
    load_config_from_env,
    read_json,
    timestamp,
    utc_now_iso,
    write_execution_log,
    write_json,
)


def main() -> int:
    script_name = "delete_rules"
    run_stamp = timestamp()
    started_at = utc_now_iso()
    start_perf = time.perf_counter()

    parser = argparse.ArgumentParser(description="Delete Kibana detection rules by rule_id.")
    parser.add_argument("--rule-id", help="Single rule_id to delete.")
    parser.add_argument("--rule-ids", help="Path to JSON file containing a list of rule_id values.")
    parser.add_argument("--backup-dir", default=str(EXPORTS_DIR / "deleted-rule-backups"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not args.rule_id and not args.rule_ids:
        raise SystemExit("Provide either --rule-id or --rule-ids")

    status = "success"
    error: str | None = None
    deleted_count = 0
    missing_count = 0
    failed_count = 0
    actions: list[dict[str, Any]] = []
    backup_dir: Path | None = None
    summary_path: Path | None = None

    try:
        cfg = load_config_from_env()
        client = KibanaClient(**cfg)

        rule_ids: list[str] = []

        if args.rule_id:
            rule_ids.append(args.rule_id)

        if args.rule_ids:
            loaded = read_json(Path(args.rule_ids))
            if not isinstance(loaded, list):
                raise ValueError("--rule-ids file must contain a JSON array of rule_id strings.")
            rule_ids.extend(str(item) for item in loaded)

        rule_ids = sorted(set(rule_ids))

        backup_dir = Path(args.backup_dir) / f"delete-backup-{run_stamp}"
        backup_dir.mkdir(parents=True, exist_ok=True)

        for rule_id in rule_ids:
            print(f"Deleting: {rule_id}")

            try:
                rule = client.get_rule_by_rule_id(rule_id)

                if not rule:
                    print(f"  Not found: {rule_id}")
                    missing_count += 1
                    actions.append({
                        "rule_id": rule_id,
                        "action": "delete",
                        "status": "missing",
                    })
                    continue

                backup_path = backup_dir / f"{rule_id}.json"
                write_json(backup_path, rule)

                if args.dry_run:
                    print(f"  DRY RUN: would delete {rule_id}")
                    actions.append({
                        "rule_id": rule_id,
                        "action": "delete",
                        "status": "dry_run",
                        "backup": str(backup_path),
                    })
                    continue

                response = client.request(
                    "DELETE",
                    "/api/detection_engine/rules",
                    params={"rule_id": rule_id},
                )
                response.raise_for_status()

                deleted_count += 1
                actions.append({
                    "rule_id": rule_id,
                    "action": "delete",
                    "status": "success",
                    "backup": str(backup_path),
                })

                print(f"  Deleted: {rule_id}")

            except Exception as exc:
                failed_count += 1
                actions.append({
                    "rule_id": rule_id,
                    "action": "delete",
                    "status": "failed",
                    "error": str(exc),
                })
                print(f"  FAILED: {rule_id} :: {exc}")

        if args.dry_run:
            status = "dry_run"
        elif failed_count:
            status = "partial_failure"

        summary = {
            "run_stamp": run_stamp,
            "dry_run": args.dry_run,
            "deleted": deleted_count,
            "missing": missing_count,
            "failed": failed_count,
            "backup_dir": str(backup_dir),
            "actions": actions,
        }

        summary_path = backup_dir / f"delete-summary-{run_stamp}.json"
        write_json(summary_path, summary)

        print(f"\nDelete complete: {summary}")
        return_code = 1 if failed_count else 0

    except Exception as exc:
        status = "failed"
        error = str(exc)
        print(f"FAILED: {error}")
        return_code = 1

    finally:
        finished_at = utc_now_iso()
        duration = round(time.perf_counter() - start_perf, 3)

        execution_log: dict[str, Any] = {
            "script": script_name,
            "run_stamp": run_stamp,
            "started_at_utc": started_at,
            "finished_at_utc": finished_at,
            "duration_seconds": duration,
            "status": status,
            "error": error,
            "outputs": {
                "backup_dir": str(backup_dir) if backup_dir else None,
                "summary": str(summary_path) if summary_path else None,
            },
            "metrics": {
                "deleted": deleted_count,
                "missing": missing_count,
                "failed": failed_count,
            },
            "arguments": {
                "rule_id": args.rule_id,
                "rule_ids": args.rule_ids,
                "backup_dir": args.backup_dir,
                "dry_run": args.dry_run,
            },
            "actions": actions,
        }

        write_execution_log(script_name, run_stamp, execution_log)

    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
