from __future__ import annotations

from dataclasses import asdict
from typing import Any

import pandas as pd
from rapidfuzz import fuzz

from .classification import classify_alert, classify_run
from .models import ValidationConfig


def _safe_str(value: Any) -> str:
    if pd.isna(value):
        return ""
    return str(value)


def _time_score(run_time: pd.Timestamp, alert_time: pd.Timestamp, time_window_seconds: int) -> float:
    delta = abs((alert_time - run_time).total_seconds())
    if delta > time_window_seconds:
        return 0.0
    return max(0.0, 1.0 - (delta / time_window_seconds))


def _text_similarity(a: str, b: str) -> float:
    a = _safe_str(a).strip()
    b = _safe_str(b).strip()
    if not a or not b:
        return 0.0
    return fuzz.token_set_ratio(a, b) / 100.0


def _endpoint_score(run_endpoint: str, alert_endpoint: str) -> float:
    run_endpoint = _safe_str(run_endpoint).strip().lower()
    alert_endpoint = _safe_str(alert_endpoint).strip().lower()

    if not run_endpoint or not alert_endpoint:
        return 0.0

    if run_endpoint == alert_endpoint:
        return 1.0

    if run_endpoint in alert_endpoint or alert_endpoint in run_endpoint:
        return 0.7

    return fuzz.partial_ratio(run_endpoint, alert_endpoint) / 100.0


def _ip_score(run_ip: str, alert_ip: str) -> float:
    run_ip = _safe_str(run_ip).strip()
    alert_ip = _safe_str(alert_ip).strip()

    if not run_ip or not alert_ip:
        return 0.0

    return 1.0 if run_ip == alert_ip else 0.0


def _exact_score(expected: str, actual: str) -> float:
    expected = _safe_str(expected).strip().lower()
    actual = _safe_str(actual).strip().lower()

    if not expected:
        return 0.0

    if not actual:
        return 0.0

    return 1.0 if expected == actual else 0.0


def _classification_score(run_labels: set[str], alert_labels: set[str]) -> float:
    if not run_labels or not alert_labels:
        return 0.0

    overlap = run_labels.intersection(alert_labels)

    if not overlap:
        return 0.0

    return len(overlap) / max(len(run_labels), 1)


def score_candidate(run_row: pd.Series, alert_row: pd.Series, config: ValidationConfig) -> dict[str, Any]:
    run_labels = classify_run(
        run_row.get("attack_type", ""),
        run_row.get("payload", ""),
        run_row.get("expected_detection", ""),
    )

    alert_labels = classify_alert(
        alert_row.get("rule_name", ""),
        alert_row.get("reason", ""),
        alert_row.get("message", ""),
        alert_row.get("attack_type_alert", ""),
        " ".join([
            str(alert_row.get("threshold_result", "")),
            str(alert_row.get("attack_subtype", "")),
            str(alert_row.get("impact", "")),
            str(alert_row.get("tags", "")),
        ])
    )

    detection_text_score = _text_similarity(
        run_row.get("expected_detection", ""),
        alert_row.get("rule_name", "")
    )

    time_score = _time_score(
        run_row["timestamp"],
        alert_row["alert_timestamp"],
        config.time_window_seconds
    )

    ip_score = _ip_score(
        run_row.get("source_ip", ""),
        alert_row.get("source_ip", "")
    )

    endpoint_score = max(
        _endpoint_score(run_row.get("endpoint", ""), alert_row.get("endpoint", "")),
        _endpoint_score(run_row.get("endpoint", ""), alert_row.get("url_original", "")),
    )

    payload_classification_score = _classification_score(run_labels, alert_labels)

    attack_type_hint_score = _classification_score(
        {str(run_row.get("attack_type", "")).lower()},
        alert_labels
    )

    subtype_score = _exact_score(
        run_row.get("expected_attack_subtype", ""),
        alert_row.get("attack_subtype", "")
    )

    impact_score = _exact_score(
        run_row.get("expected_impact", ""),
        alert_row.get("impact", "")
    )

    components = {
        "detection_text_score": detection_text_score,
        "time_score": time_score,
        "ip_score": ip_score,
        "endpoint_score": endpoint_score,
        "payload_classification_score": payload_classification_score,
        "attack_type_hint_score": attack_type_hint_score,
        "subtype_score": subtype_score,
        "impact_score": impact_score,
    }

    w = config.weights

    confidence = (
        detection_text_score * w.detection_text
        + time_score * w.time_window
        + ip_score * w.source_ip
        + endpoint_score * w.endpoint
        + payload_classification_score * w.payload_classification
        + attack_type_hint_score * w.attack_type_hint
        + subtype_score * w.subtype_weight
        + impact_score * w.impact_weight
    )

    grouped = bool(_safe_str(alert_row.get("group_id", "")).strip())

    if confidence >= config.strong_match:
        decision = "strong_match"
    elif confidence >= config.min_confidence:
        decision = "match"
    else:
        decision = "reject"

    return {
        "run_index": int(run_row.name),
        "alert_index": int(alert_row.name),
        "run_id": run_row.get("run_id", ""),
        "run_timestamp": run_row["timestamp"],
        "alert_timestamp": alert_row["alert_timestamp"],
        "attack_type": run_row.get("attack_type", ""),
        "expected_detection": run_row.get("expected_detection", ""),
        "expected_attack_subtype": run_row.get("expected_attack_subtype", ""),
        "expected_impact": run_row.get("expected_impact", ""),
        "rule_name": alert_row.get("rule_name", ""),
        "alert_attack_type": alert_row.get("attack_type_alert", ""),
        "alert_attack_subtype": alert_row.get("attack_subtype", ""),
        "alert_impact": alert_row.get("impact", ""),
        "source_ip_run": run_row.get("source_ip", ""),
        "source_ip_alert": alert_row.get("source_ip", ""),
        "endpoint_run": run_row.get("endpoint", ""),
        "endpoint_alert": alert_row.get("endpoint", ""),
        "url_original_alert": alert_row.get("url_original", ""),
        "group_id": alert_row.get("group_id", ""),
        "grouped_alert": grouped,
        "confidence": round(confidence, 4),
        "decision": decision,
        **components,
    }


def build_candidate_matches(
    runs_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    config: ValidationConfig
) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []

    for _, run_row in runs_df.iterrows():
        start = run_row["timestamp"] - pd.Timedelta(seconds=config.time_window_seconds)
        end = run_row["timestamp"] + pd.Timedelta(seconds=config.time_window_seconds)

        scoped = alerts_df[
            (alerts_df["alert_timestamp"] >= start)
            & (alerts_df["alert_timestamp"] <= end)
        ]

        for _, alert_row in scoped.iterrows():
            rows.append(score_candidate(run_row, alert_row, config))

    if not rows:
        return pd.DataFrame(columns=[
            "run_index",
            "alert_index",
            "run_id",
            "run_timestamp",
            "alert_timestamp",
            "attack_type",
            "expected_detection",
            "expected_attack_subtype",
            "expected_impact",
            "rule_name",
            "alert_attack_type",
            "alert_attack_subtype",
            "alert_impact",
            "source_ip_run",
            "source_ip_alert",
            "endpoint_run",
            "endpoint_alert",
            "url_original_alert",
            "group_id",
            "grouped_alert",
            "confidence",
            "decision",
            "detection_text_score",
            "time_score",
            "ip_score",
            "endpoint_score",
            "payload_classification_score",
            "attack_type_hint_score",
            "subtype_score",
            "impact_score",
        ])

    return pd.DataFrame(rows)


def resolve_matches(candidate_df: pd.DataFrame, config: ValidationConfig) -> pd.DataFrame:
    if candidate_df.empty:
        return candidate_df.assign(final_status=pd.Series(dtype="object"))

    candidate_df = candidate_df.sort_values(
        by=["confidence", "grouped_alert", "alert_timestamp"],
        ascending=[False, False, True],
    ).copy()

    used_runs: set[int] = set()
    used_alerts: set[int] = set()
    used_groups: dict[str, int] = {}
    chosen_rows = []

    for _, row in candidate_df.iterrows():
        if row["decision"] == "reject":
            continue

        run_index = int(row["run_index"])
        alert_index = int(row["alert_index"])
        group_id = str(row.get("group_id", "") or "").strip()

        if run_index in used_runs:
            continue

        if alert_index in used_alerts:
            continue

        if group_id and config.allow_grouped_alert_reuse:
            used_count = used_groups.get(group_id, 0)

            if used_count >= 1 and row["confidence"] < config.strong_match:
                continue

            used_groups[group_id] = used_count + 1

        used_runs.add(run_index)
        used_alerts.add(alert_index)
        chosen_rows.append(row)

    if not chosen_rows:
        return candidate_df.iloc[0:0].assign(final_status=pd.Series(dtype="object"))

    result = pd.DataFrame(chosen_rows).copy()

    result["final_status"] = result["confidence"].apply(
        lambda c: "matched" if c >= config.min_confidence else "rejected"
    )

    return result