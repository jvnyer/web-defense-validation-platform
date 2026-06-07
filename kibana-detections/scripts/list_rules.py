from __future__ import annotations

import argparse
import time
from pathlib import Path
from typing import Any

from kibana_client import (
    EXPORTS_DIR,
    KibanaClient,
    load_config_from_env,
    timestamp,
    utc_now_iso,
    write_execution_log,
    write_json,
)


def main() -> int:
    script_name = "list_rules"
    run_stamp = timestamp()
    started_at = utc_now_iso()
    start_perf = time.perf_counter()

    parser = argparse.ArgumentParser(description="List Kibana detection rules.")
    parser.add_argument("--out-dir", default=str(EXPORTS_DIR))
    args = parser.parse_args()

    status = "success"
    error: str | None = None
    out_path: Path | None = None
    rule_count = 0

    try:
        cfg = load_config_from_env()
        client = KibanaClient(**cfg)

        data = client.find_rules(per_page=1000)
        rule_count = len(data.get("data", []))

        out_path = Path(args.out_dir) / f"rules-list-{run_stamp}.json"
        write_json(out_path, data)

        print(f"\nSaved full rule list to: {out_path}\n")

        print(
            f"{'ENABLED':<8} {'TYPE':<12} {'SEVERITY':<10} {'RISK':<5} "
            f"{'RULE_ID':<55} NAME"
        )
        print("-" * 140)

        for rule in data.get("data", []):
            print(
                f"{str(rule.get('enabled')):<8} "
                f"{str(rule.get('type')):<12} "
                f"{str(rule.get('severity')):<10} "
                f"{str(rule.get('risk_score')):<5} "
                f"{str(rule.get('rule_id')):<55} "
                f"{rule.get('name')}"
            )

        return_code = 0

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
                "rules_list": str(out_path) if out_path else None,
            },
            "metrics": {
                "rules_returned": rule_count,
            },
            "arguments": {
                "out_dir": args.out_dir,
            },
        }

        write_execution_log(script_name, run_stamp, execution_log)

    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
