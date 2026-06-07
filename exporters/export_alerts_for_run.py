#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List

import pandas as pd
import requests
from requests.auth import HTTPBasicAuth
from urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)


SCENARIO_RULES_BY_MODE = {
    "enumeration": ["Reconnaissance Activity"],
    "fuzzing": ["Parameter Fuzzing Activity"],
    "burst": ["SQLi Flood", "High Volume Attack from Single IP"],
    "multistage": ["Multi-Attack Behavior", "Multi-Stage Attack"],
}


@dataclass
class ExportConfig:
    es_url: str
    username: str
    password: str
    index_pattern: str
    run_csv: Path
    output_csv: Path
    time_pad_seconds: int
    max_results: int
    verify_ssl: bool
    rule_name_field: str
    source_ip_field: str
    endpoint_field: str
    reason_field: str
    group_id_field: str
    event_action_field: str
    run_id: str | None


def parse_args() -> ExportConfig:
    parser = argparse.ArgumentParser(description="Export Elasticsearch alerts for a simulator run")

    parser.add_argument("--run-csv", required=True)
    parser.add_argument("--output-csv", required=True)

    parser.add_argument("--es-url", default=os.getenv("ES_URL"))
    parser.add_argument("--username", default=os.getenv("ES_USERNAME"))
    parser.add_argument("--password", default=os.getenv("ES_PASSWORD"))

    parser.add_argument("--index-pattern", default=".internal.alerts-security*")
    parser.add_argument("--time-pad-seconds", type=int, default=600)
    parser.add_argument("--max-results", type=int, default=5000)
    parser.add_argument("--verify-ssl", action="store_true")

    parser.add_argument("--rule-name-field", default="kibana.alert.rule.name")
    parser.add_argument("--source-ip-field", default="source.ip")
    parser.add_argument("--endpoint-field", default="url.path")
    parser.add_argument("--reason-field", default="kibana.alert.reason")
    parser.add_argument("--group-id-field", default="kibana.alert.group.id")
    parser.add_argument("--event-action-field", default="event.action")

    parser.add_argument("--run_id", default=None, help="Only export alerts for this simulator run_id")

    args = parser.parse_args()

    missing = []
    if not args.es_url:
        missing.append("--es-url or ES_URL")
    if not args.username:
        missing.append("--username or ES_USERNAME")
    if not args.password:
        missing.append("--password or ES_PASSWORD")

    if missing:
        raise ValueError(f"Missing required Elasticsearch config: {', '.join(missing)}")

    return ExportConfig(
        es_url=args.es_url.rstrip("/"),
        username=args.username,
        password=args.password,
        index_pattern=args.index_pattern,
        run_csv=Path(args.run_csv),
        output_csv=Path(args.output_csv),
        time_pad_seconds=args.time_pad_seconds,
        max_results=args.max_results,
        verify_ssl=args.verify_ssl,
        rule_name_field=args.rule_name_field,
        source_ip_field=args.source_ip_field,
        endpoint_field=args.endpoint_field,
        reason_field=args.reason_field,
        group_id_field=args.group_id_field,
        event_action_field=args.event_action_field,
        run_id=args.run_id,
    )


def load_run_metadata(run_csv: Path, time_pad_seconds: int):
    if not run_csv.exists():
        raise FileNotFoundError(f"Run CSV not found: {run_csv}")

    df = pd.read_csv(run_csv)

    timestamp_col = next(
        (c for c in ["timestamp", "@timestamp", "time", "event_time"] if c in df.columns),
        None,
    )

    if not timestamp_col:
        raise ValueError("No timestamp column found in run CSV.")

    ts = pd.to_datetime(df[timestamp_col], utc=True, errors="coerce")

    if ts.isna().any():
        raise ValueError("Failed to parse one or more run timestamps.")

    start = ts.min() - pd.Timedelta(seconds=time_pad_seconds)
    end = ts.max() + pd.Timedelta(seconds=time_pad_seconds)

    mode = ""
    if "mode" in df.columns and not df.empty:
        mode = str(df["mode"].iloc[0]).strip().lower()

    run_id = ""
    if "run_id" in df.columns and not df.empty:
        run_id = str(df["run_id"].iloc[0]).strip()

    return start, end, mode, run_id


def build_query(start, end, run_mode: str, cfg: ExportConfig) -> Dict[str, Any]:
    source_fields = [
        "@timestamp",
        "kibana.alert.original_time",
        "kibana.alert.start",
        "kibana.alert.last_detected",

        cfg.rule_name_field,
        cfg.source_ip_field,
        cfg.endpoint_field,
        cfg.reason_field,
        cfg.group_id_field,
        "kibana.alert.uuid",
        "kibana.alert.instance.id",
        cfg.event_action_field,

        "attack_type",
        "attack_subtype",
        "impact",
        "tags",
        "rule_id",
        "modsec.unique_id",
        "modsec_unique_id",
        "url.original",
        "url.path",
        "msg",
        "modsec.msg",
        "message",
        "event.category",
        "event.kind",
        "event.action",
        "http.request.method",
        "http.response.status_code",
        "kibana.alert.severity",
        "kibana.alert.risk_score",
        "kibana.alert.rule.type",
        "kibana.alert.rule.category",
        "kibana.alert.threshold_result",
        "threat.framework",
        "threat.tactic.name",
        "threat.technique.name",

        "sim.run_id",
        "sim.mode",
        "sim.stage",
        "sim.attack_type",
        "sim.behavior_type",
        "sim.expected_event_detection",
        "sim.expected_scenario_detection",
    ]

    filters: list[dict[str, Any]] = [
        {"exists": {"field": "kibana.alert.rule.name"}}
    ]

    if cfg.run_id:
        should_clauses: list[dict[str, Any]] = [
            {"match_phrase": {"message": cfg.run_id}}
        ]

        scenario_rules = SCENARIO_RULES_BY_MODE.get(run_mode, [])

        if scenario_rules:
            should_clauses.append({
                "bool": {
                    "filter": [
                        {
                            "terms": {
                                cfg.rule_name_field: scenario_rules
                            }
                        },
                        {
                            "range": {
                                "kibana.alert.original_time": {
                                    "gte": start.isoformat(),
                                    "lte": end.isoformat()
                                }
                            }
                        }
                    ]
                }
            })

        filters.append({
            "bool": {
                "should": should_clauses,
                "minimum_should_match": 1
            }
        })

    else:
        filters.append({
            "range": {
                "kibana.alert.original_time": {
                    "gte": start.isoformat(),
                    "lte": end.isoformat()
                }
            }
        })

    return {
        "_source": source_fields,
        "size": cfg.max_results,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {
            "bool": {
                "filter": filters
            }
        },
    }


def extract_nested(source: Dict[str, Any], dotted_key: str, default: str = ""):
    if dotted_key in source:
        return source.get(dotted_key, default)

    current = source

    for part in dotted_key.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return default

    return current


def query_alerts(cfg: ExportConfig, query: Dict[str, Any]) -> List[Dict[str, Any]]:
    url = f"{cfg.es_url}/{cfg.index_pattern}/_search"

    response = requests.post(
        url,
        auth=HTTPBasicAuth(cfg.username, cfg.password),
        headers={"Content-Type": "application/json"},
        data=json.dumps(query),
        verify=cfg.verify_ssl,
        timeout=60,
    )

    response.raise_for_status()
    return response.json().get("hits", {}).get("hits", [])


def normalize_alert(hit: Dict[str, Any], cfg: ExportConfig) -> Dict[str, Any]:
    src = hit.get("_source", {})

    alert_time = (
        extract_nested(src, "kibana.alert.original_time", "")
        or extract_nested(src, "kibana.alert.start", "")
        or extract_nested(src, "@timestamp", "")
    )

    group_id = (
        extract_nested(src, cfg.group_id_field, "")
        or extract_nested(src, "kibana.alert.uuid", "")
        or extract_nested(src, "kibana.alert.instance.id", "")
        or hit.get("_id", "")
    )

    threshold_result = extract_nested(src, "kibana.alert.threshold_result", "")
    if isinstance(threshold_result, dict):
        threshold_result = json.dumps(threshold_result)

    tags = extract_nested(src, "tags", "")
    if isinstance(tags, list):
        tags = ";".join(map(str, tags))

    event_category = extract_nested(src, "event.category", "")
    if isinstance(event_category, list):
        event_category = ";".join(map(str, event_category))

    return {
        "@timestamp": alert_time,
        "alert_created_at": extract_nested(src, "@timestamp", ""),
        "alert_start": extract_nested(src, "kibana.alert.start", ""),
        "alert_last_detected": extract_nested(src, "kibana.alert.last_detected", ""),

        "rule.name": extract_nested(src, cfg.rule_name_field, ""),
        "source.ip": extract_nested(src, cfg.source_ip_field, ""),
        "url.path": extract_nested(src, cfg.endpoint_field, ""),
        "url.original": extract_nested(src, "url.original", ""),
        "kibana.alert.reason": extract_nested(src, cfg.reason_field, ""),
        "kibana.alert.group.id": group_id,
        "event.action": extract_nested(src, cfg.event_action_field, ""),

        "attack_type": extract_nested(src, "attack_type", ""),
        "attack_subtype": extract_nested(src, "attack_subtype", ""),
        "impact": extract_nested(src, "impact", ""),
        "tags": tags,
        "rule_id": extract_nested(src, "rule_id", ""),
        "modsec.unique_id": extract_nested(src, "modsec.unique_id", "") or extract_nested(src, "modsec_unique_id", ""),
        "msg": extract_nested(src, "msg", "") or extract_nested(src, "modsec.msg", ""),
        "message": extract_nested(src, "message", ""),
        "event.category": event_category,
        "event.kind": extract_nested(src, "event.kind", ""),
        "http.request.method": extract_nested(src, "http.request.method", ""),
        "http.response.status_code": extract_nested(src, "http.response.status_code", ""),
        "kibana.alert.severity": extract_nested(src, "kibana.alert.severity", ""),
        "kibana.alert.risk_score": extract_nested(src, "kibana.alert.risk_score", ""),
        "kibana.alert.rule.type": extract_nested(src, "kibana.alert.rule.type", ""),
        "kibana.alert.rule.category": extract_nested(src, "kibana.alert.rule.category", ""),
        "kibana.alert.threshold_result": threshold_result,
        "threat.framework": extract_nested(src, "threat.framework", ""),
        "threat.tactic.name": extract_nested(src, "threat.tactic.name", ""),
        "threat.technique.name": extract_nested(src, "threat.technique.name", ""),

        "sim.run_id": extract_nested(src, "sim.run_id", ""),
        "sim.mode": extract_nested(src, "sim.mode", ""),
        "sim.stage": extract_nested(src, "sim.stage", ""),
        "sim.attack_type": extract_nested(src, "sim.attack_type", ""),
        "sim.behavior_type": extract_nested(src, "sim.behavior_type", ""),
        "sim.expected_event_detection": extract_nested(src, "sim.expected_event_detection", ""),
        "sim.expected_scenario_detection": extract_nested(src, "sim.expected_scenario_detection", ""),
    }


def write_alerts_csv(rows: Iterable[Dict[str, Any]], output_csv: Path) -> int:
    output_csv.parent.mkdir(parents=True, exist_ok=True)

    rows = list(rows)

    fieldnames = [
        "@timestamp",
        "alert_created_at",
        "alert_start",
        "alert_last_detected",
        "rule.name",
        "source.ip",
        "url.path",
        "url.original",
        "kibana.alert.reason",
        "kibana.alert.group.id",
        "event.action",
        "attack_type",
        "attack_subtype",
        "impact",
        "tags",
        "rule_id",
        "modsec.unique_id",
        "msg",
        "message",
        "event.category",
        "event.kind",
        "http.request.method",
        "http.response.status_code",
        "kibana.alert.severity",
        "kibana.alert.risk_score",
        "kibana.alert.rule.type",
        "kibana.alert.rule.category",
        "kibana.alert.threshold_result",
        "threat.framework",
        "threat.tactic.name",
        "threat.technique.name",
        "sim.run_id",
        "sim.mode",
        "sim.stage",
        "sim.attack_type",
        "sim.behavior_type",
        "sim.expected_event_detection",
        "sim.expected_scenario_detection",
    ]

    with output_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    return len(rows)


def main() -> int:
    try:
        cfg = parse_args()

        start, end, run_mode, inferred_run_id = load_run_metadata(
            cfg.run_csv,
            cfg.time_pad_seconds
        )

        if not cfg.run_id and inferred_run_id:
            cfg.run_id = inferred_run_id

        query = build_query(start, end, run_mode, cfg)
        hits = query_alerts(cfg, query)
        normalized = [normalize_alert(hit, cfg) for hit in hits]
        count = write_alerts_csv(normalized, cfg.output_csv)

        summary = {
            "run_csv": str(cfg.run_csv),
            "output_csv": str(cfg.output_csv),
            "index_pattern": cfg.index_pattern,
            "run_id": cfg.run_id,
            "run_mode": run_mode,
            "start_time": start.isoformat(),
            "end_time": end.isoformat(),
            "alerts_exported": count,
        }

        print(json.dumps(summary, indent=2))
        return 0

    except requests.HTTPError as exc:
        print(f"HTTP error querying Elasticsearch: {exc}", file=sys.stderr)
        if exc.response is not None:
            print(exc.response.text[:2000], file=sys.stderr)
        return 1

    except Exception as exc:
        print(f"Failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
