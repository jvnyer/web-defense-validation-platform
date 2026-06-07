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
)


def main() -> int:
    script_name = "export_rules"
    run_stamp = timestamp()
    started_at = utc_now_iso()
    start_perf = time.perf_counter()

    parser = argparse.ArgumentParser(description="Export Kibana detection rules as NDJSON.")
    parser.add_argument("--out-dir", default=str(EXPORTS_DIR))
    parser.add_argument("--per-page", type=int, default=1000)
    args = parser.parse_args()

    status = "success"
    error: str | None = None
    out_path: Path | None = None
    bytes_written = 0
    rules_found = 0

    try:
        cfg = load_config_from_env()
        client = KibanaClient(**cfg)

        found = client.find_rules(per_page=args.per_page)
        rules = found.get("data", [])
        rules_found = len(rules)

        objects = []
        for rule in rules:
            rule_id = rule.get("rule_id")
            if rule_id:
                objects.append({"rule_id": rule_id})

        if not objects:
            raise RuntimeError("No rule_id values found to export.")

        out_path = Path(args.out_dir) / f"archived-rules-{run_stamp}.ndjson"
        out_path.parent.mkdir(parents=True, exist_ok=True)

        response = client.request(
            "POST",
            "/api/detection_engine/rules/_export",
            params={"exclude_export_details": "false"},
            json_body={"objects": objects},
        )

        response.raise_for_status()
        out_path.write_bytes(response.content)
        bytes_written = len(response.content)

        print(f"Found rules: {rules_found}")
        print(f"Exported rules to: {out_path}")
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
                "export_ndjson": str(out_path) if out_path else None,
            },
            "metrics": {
                "rules_found": rules_found,
                "bytes_written": bytes_written,
            },
            "arguments": {
                "out_dir": args.out_dir,
                "per_page": args.per_page,
            },
        }

        write_execution_log(script_name, run_stamp, execution_log)

    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
