from __future__ import annotations

from pathlib import Path
from typing import Dict, Iterable

import pandas as pd


RUN_ALIASES = {
    "timestamp": ["timestamp", "@timestamp", "time", "event_time"],
    "run_id": ["run_id", "runid"],
    "mode": ["mode"],
    "stage": ["stage"],
    "attack_type": ["attack_type", "attack", "attack.kind"],
    "payload_type": ["payload_type"],
    "endpoint": ["endpoint", "url.path", "path"],
    "payload": ["payload", "request_payload", "query"],
    "expected_detection": ["expected_detection", "expected alert", "expected_rule", "expected rule"],
    "source_ip": ["source_ip", "source.ip", "client.ip"],
    "behavior_type": ["behavior_type", "mode", "scenario"],
    "expected_event_detection": ["expected_event_detection", "expected_detection"],
    "expected_scenario_detection": ["expected_scenario_detection"],
    "expected_attack_subtype": ["expected_attack_subtype"],
    "expected_impact": ["expected_impact"],
    "http_method": ["http_method", "http.request.method"],
}

ALERT_ALIASES = {
    "alert_timestamp": ["@timestamp", "kibana.alert.original_time", "timestamp"],
    "rule_name": ["rule.name", "kibana.alert.rule.name"],
    "source_ip": ["source.ip", "client.ip", "src_ip"],
    "endpoint": ["url.path", "path", "request.path"],
    "url_original": ["url.original"],
    "reason": ["kibana.alert.reason", "reason", "message"],
    "group_id": ["kibana.alert.group.id", "kibana.alert.uuid", "kibana.alert.instance.id"],
    "event_action": ["event.action", "kibana.alert.workflow_status"],
    "attack_type_alert": ["attack_type"],
    "attack_subtype": ["attack_subtype"],
    "impact": ["impact"],
    "tags": ["tags"],
    "http_method": ["http.request.method"],
    "rule_id": ["rule_id"],
    "modsec_unique_id": ["modsec.unique_id", "modsec_unique_id"],
    "msg": ["msg", "modsec.msg"],
    "message": ["message"],
    "severity": ["kibana.alert.severity"],
    "risk_score": ["kibana.alert.risk_score"],
    "rule_type": ["kibana.alert.rule.type"],
    "threshold_result": ["kibana.alert.threshold_result"],
    "threat_framework": ["threat.framework"],
    "threat_tactic": ["threat.tactic.name"],
    "threat_technique": ["threat.technique.name"],
}


def _normalize_columns(df: pd.DataFrame, aliases: Dict[str, list[str]]) -> pd.DataFrame:
    column_map = {}
    lower_map = {str(c).strip().lower(): c for c in df.columns}

    for canonical, candidates in aliases.items():
        for candidate in candidates:
            actual = lower_map.get(candidate.lower())
            if actual:
                column_map[actual] = canonical
                break

    return df.rename(columns=column_map)


def _ensure_columns(df: pd.DataFrame, required: Iterable[str], kind: str) -> None:
    missing = [c for c in required if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required {kind} columns: {missing}")


def load_runs_csv(path: str | Path) -> pd.DataFrame:
    df = pd.read_csv(path)
    df = _normalize_columns(df, RUN_ALIASES)

    _ensure_columns(df, ["timestamp", "attack_type", "endpoint", "expected_detection"], "run")

    defaults = {
        "run_id": "unknown_run",
        "source_ip": "",
        "payload": "",
        "payload_type": "",
        "mode": "",
        "stage": "",
        "behavior_type": "",
        "expected_event_detection": "",
        "expected_scenario_detection": "",
        "expected_attack_subtype": "",
        "expected_impact": "",
        "http_method": "",
    }

    for col, default in defaults.items():
        if col not in df.columns:
            df[col] = default

    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")

    if df["timestamp"].isna().any():
        raise ValueError("One or more run timestamps could not be parsed.")

    if df["behavior_type"].fillna("").astype(str).eq("").all():
        df["behavior_type"] = df.get("mode", "")

    if df["expected_event_detection"].fillna("").astype(str).eq("").all():
        df["expected_event_detection"] = df.get("expected_detection", "")

    return df


def load_alerts_csv(path: str | Path) -> pd.DataFrame:
    df = pd.read_csv(path)
    df = _normalize_columns(df, ALERT_ALIASES)

    _ensure_columns(df, ["alert_timestamp", "rule_name"], "alert")

    optional_columns = [
        "source_ip",
        "endpoint",
        "url_original",
        "reason",
        "group_id",
        "event_action",
        "attack_type_alert",
        "attack_subtype",
        "impact",
        "tags",
        "http_method",
        "rule_id",
        "modsec_unique_id",
        "msg",
        "message",
        "severity",
        "risk_score",
        "rule_type",
        "threshold_result",
        "threat_framework",
        "threat_tactic",
        "threat_technique",
    ]

    for col in optional_columns:
        if col not in df.columns:
            df[col] = ""

    df["alert_timestamp"] = pd.to_datetime(
        df["alert_timestamp"],
        utc=True,
        errors="coerce"
    )

    if df["alert_timestamp"].isna().any():
        raise ValueError("One or more alert timestamps could not be parsed.")

    return df
