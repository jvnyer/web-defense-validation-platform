from __future__ import annotations

import argparse
import time
from pathlib import Path
from typing import Any

from kibana_client import (
    EXPORTS_DIR,
    RULES_DIR,
    KibanaClient,
    load_config_from_env,
    read_json,
    timestamp,
    utc_now_iso,
    write_execution_log,
    write_json,
)


def backup_existing_rule(
    client: KibanaClient,
    rule_id: str,
    backup_dir: Path,
) -> dict[str, Any] | None:
    existing = client.get_rule_by_rule_id(rule_id)

    if existing:
        backup_dir.mkdir(parents=True, exist_ok=True)
        write_json(backup_dir / f"{rule_id}.json", existing)

    return existing


def main() -> int:
    script_name = "deploy_rules"
    run_stamp = timestamp()
    started_at = utc_now_iso()
    start_perf = time.perf_counter()

    parser = argparse.ArgumentParser(description="Deploy Kibana detection rules from JSON files.")
    parser.add_argument("--rules-dir", default=str(RULES_DIR))
    parser.add_argument("--backup-dir", default=str(EXPORTS_DIR / "pre-deploy-backups"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    status = "success"
    error: str | None = None
    created = 0
    updated = 0
    failed = 0
    scanned = 0
    actions: list[dict[str, Any]] = []
    summary_path: Path | None = None
    backup_dir: Path | None = None

    try:
        cfg = load_config_from_env()
        client = KibanaClient(**cfg)

        rules_dir = Path(args.rules_dir)
        backup_dir = Path(args.backup_dir) / f"pre-deploy-backup-{run_stamp}"

        rule_files = sorted(rules_dir.rglob("*.json"))
        scanned = len(rule_files)

        if not rule_files:
            raise FileNotFoundError(f"No JSON rule files found in: {rules_dir}")

        for path in rule_files:
            try:
                rule = read_json(path)
                rule_id = rule.get("rule_id")

                if not rule_id:
                    raise ValueError(f"Rule file missing rule_id: {path}")

                print(f"Processing: {rule_id} ({path})")

                existing = backup_existing_rule(client, rule_id, backup_dir)
                action = "update" if existing else "create"

                if args.dry_run:
                    print(f"  DRY RUN: would {action.upper()}")
                    actions.append({
                        "rule_id": rule_id,
                        "file": str(path),
                        "action": action,
                        "status": "dry_run",
                    })
                    continue

                if existing:
                    client.update_rule(rule)
                    updated += 1
                    print("  Updated")
                else:
                    client.create_rule(rule)
                    created += 1
                    print("  Created")

                actions.append({
                    "rule_id": rule_id,
                    "file": str(path),
                    "action": action,
                    "status": "success",
                    "backup": str(backup_dir / f"{rule_id}.json") if existing else None,
                })

            except Exception as exc:
                failed += 1
                print(f"  FAILED: {path} :: {exc}")
                actions.append({
                    "file": str(path),
                    "action": "unknown",
                    "status": "failed",
                    "error": str(exc),
                })

        if args.dry_run:
            status = "dry_run"
        elif failed:
            status = "partial_failure"

        backup_dir.mkdir(parents=True, exist_ok=True)
        summary_path = backup_dir / f"deploy-summary-{run_stamp}.json"

        summary = {
            "run_stamp": run_stamp,
            "created": created,
            "updated": updated,
            "failed": failed,
            "dry_run": args.dry_run,
            "rules_scanned": scanned,
            "rules_dir": str(rules_dir),
            "backup_dir": str(backup_dir),
            "actions": actions,
        }

        write_json(summary_path, summary)

        print(f"\nDeploy complete. Created={created}, Updated={updated}, Failed={failed}, DryRun={args.dry_run}")
        print(f"Summary written to: {summary_path}")

        return_code = 1 if failed else 0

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
                "rules_scanned": scanned,
                "created": created,
                "updated": updated,
                "failed": failed,
            },
            "arguments": {
                "rules_dir": args.rules_dir,
                "backup_dir": args.backup_dir,
                "dry_run": args.dry_run,
            },
            "actions": actions,
        }

        write_execution_log(script_name, run_stamp, execution_log)

    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
