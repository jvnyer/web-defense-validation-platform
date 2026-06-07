from __future__ import annotations

from typing import Any

import pandas as pd
from rapidfuzz import fuzz

from .classification import (
    canonical_from_rule,
    classify_alert,
    classify_run,
    expand_expected,
    rule_kind,
)
from .models import ValidationConfig


def _safe_str(value: Any) -> str:
    if value is None:
        return ""
    try:
        if pd.isna(value):
            return ""
    except Exception:
        pass
    return str(value)


def _first_existing(row: pd.Series, names: list[str], default: str = "") -> str:
    for name in names:
        if name in row.index:
            value = _safe_str(row.get(name, "")).strip()
            if value:
                return value
    return default


def _time_score(run_time: pd.Timestamp, alert_time: pd.Timestamp, time_window_seconds: int) -> float:
    if pd.isna(run_time) or pd.isna(alert_time):
        return 0.0
    delta = abs((alert_time - run_time).total_seconds())
    if delta > time_window_seconds:
        return 0.0
    return max(0.0, 1.0 - (delta / time_window_seconds))


def _text_similarity(a: Any, b: Any) -> float:
    a = _safe_str(a).strip()
    b = _safe_str(b).strip()
    if not a or not b:
        return 0.0
    if a.lower() == b.lower():
        return 1.0
    return fuzz.token_set_ratio(a, b) / 100.0


def _endpoint_score(run_endpoint: Any, alert_endpoint: Any) -> float:
    run_endpoint = _safe_str(run_endpoint).strip().lower()
    alert_endpoint = _safe_str(alert_endpoint).strip().lower()
    if not run_endpoint or not alert_endpoint:
        return 0.0
    if run_endpoint == alert_endpoint:
        return 1.0
    if run_endpoint in alert_endpoint or alert_endpoint in run_endpoint:
        return 0.7
    return fuzz.partial_ratio(run_endpoint, alert_endpoint) / 100.0


def _ip_score(run_ip: Any, alert_ip: Any) -> float:
    run_ip = _safe_str(run_ip).strip()
    alert_ip = _safe_str(alert_ip).strip()
    if not run_ip or not alert_ip:
        return 0.0
    return 1.0 if run_ip == alert_ip else 0.0


def _exact_score(expected: Any, actual: Any) -> float:
    expected = _safe_str(expected).strip().lower()
    actual = _safe_str(actual).strip().lower()
    if not expected or not actual:
        return 0.0
    return 1.0 if expected == actual else 0.0


def _classification_score(run_labels: set[str], alert_labels: set[str]) -> float:
    if not run_labels or not alert_labels:
        return 0.0
    overlap = run_labels.intersection(alert_labels)
    if not overlap:
        return 0.0
    return min(1.0, len(overlap) / max(min(len(run_labels), len(alert_labels)), 1))


def _rule_catalog_score(run_row: pd.Series, alert_row: pd.Series) -> float:
    expected_event = _first_existing(run_row, ["expected_detection", "expected_event_detection"])
    expected_scenario = _first_existing(run_row, ["expected_scenario_detection"])
    rule_id = _first_existing(alert_row, ["rule_id", "kibana.alert.rule.rule_id", "alert_rule_id"])
    rule_name = _first_existing(alert_row, ["rule_name", "kibana.alert.rule.name", "alert_rule_name"])
    canonical = canonical_from_rule(rule_id, rule_name)
    kind = rule_kind(rule_id, rule_name)

    if kind == "event" and expected_event:
        expected_aliases = expand_expected(expected_event)
        if canonical.lower() in expected_aliases or _text_similarity(expected_event, canonical) >= 0.90:
            return 1.0
        return _text_similarity(expected_event, canonical)

    if kind == "scenario" and expected_scenario:
        scenario_values = expand_expected(expected_scenario)
        if canonical.lower() in scenario_values or _text_similarity(expected_scenario, canonical) >= 0.90:
            return 1.0
        # expected_scenario may be semicolon-separated; score against each part.
        parts = [p.strip() for p in str(expected_scenario).split(";") if p.strip()]
        return max([_text_similarity(p, canonical) for p in parts] or [0.0])

    # If no expected scenario/event is present, fall back to attack-type labels.
    attack_type = _first_existing(run_row, ["attack_type"])
    if attack_type and attack_type.lower() in classify_alert(rule_name=rule_name, rule_id=rule_id):
        return 0.65
    return 0.0


def score_candidate(run_row: pd.Series, alert_row: pd.Series, config: ValidationConfig) -> dict[str, Any]:
    expected_event = _first_existing(run_row, ["expected_detection", "expected_event_detection"])
    expected_scenario = _first_existing(run_row, ["expected_scenario_detection"])
    rule_id = _first_existing(alert_row, ["rule_id", "kibana.alert.rule.rule_id", "alert_rule_id"])
    rule_name = _first_existing(alert_row, ["rule_name", "kibana.alert.rule.name", "alert_rule_name"])
    canonical_rule = canonical_from_rule(rule_id, rule_name)

    run_labels = classify_run(
        run_row.get("attack_type", ""),
        run_row.get("payload", ""),
        expected_event,
        expected_scenario,
    )

    alert_labels = classify_alert(
        rule_name=rule_name,
        reason=_first_existing(alert_row, ["reason", "kibana.alert.reason"]),
        message=_first_existing(alert_row, ["message"]),
        attack_type=_first_existing(alert_row, ["attack_type_alert", "attack_type"]),
        threshold_result=" ".join([
            _first_existing(alert_row, ["threshold_result", "kibana.alert.threshold_result"]),
            _first_existing(alert_row, ["attack_subtype"]),
            _first_existing(alert_row, ["impact"]),
            _first_existing(alert_row, ["tags"]),
        ]),
        rule_id=rule_id,
    )

    detection_text_score = max(
        _text_similarity(expected_event, canonical_rule),
        _text_similarity(expected_event, rule_name),
        _text_similarity(expected_scenario, canonical_rule),
        _text_similarity(expected_scenario, rule_name),
    )

    run_time = run_row.get("timestamp")
    alert_time = alert_row.get("alert_timestamp")
    time_score = _time_score(run_time, alert_time, config.time_window_seconds)

    ip_score = _ip_score(
        _first_existing(run_row, ["source_ip", "source.ip", "client_ip"]),
        _first_existing(alert_row, ["source_ip", "source.ip", "client_ip"]),
    )

    endpoint_score = max(
        _endpoint_score(_first_existing(run_row, ["endpoint", "url_path", "url.path"]), _first_existing(alert_row, ["endpoint", "url_path", "url.path"])),
        _endpoint_score(_first_existing(run_row, ["endpoint", "url_path", "url.path"]), _first_existing(alert_row, ["url_original", "url.original"])),
    )

    payload_classification_score = _classification_score(run_labels, alert_labels)

    attack_type_hint_score = _classification_score(
        {str(run_row.get("attack_type", "")).lower()} if _safe_str(run_row.get("attack_type", "")).strip() else set(),
        alert_labels,
    )

    subtype_score = _exact_score(
        run_row.get("expected_attack_subtype", ""),
        alert_row.get("attack_subtype", "")
    )

    impact_score = _exact_score(
        run_row.get("expected_impact", ""),
        alert_row.get("impact", "")
    )

    rule_catalog_score = _rule_catalog_score(run_row, alert_row)

    components = {
        "detection_text_score": detection_text_score,
        "rule_catalog_score": rule_catalog_score,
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
        + rule_catalog_score * w.rule_catalog
        + time_score * w.time_window
        + ip_score * w.source_ip
        + endpoint_score * w.endpoint
        + payload_classification_score * w.payload_classification
        + attack_type_hint_score * w.attack_type_hint
        + subtype_score * w.subtype_weight
        + impact_score * w.impact_weight
    )

    # Strong exact catalog match should pass even if IP/endpoint are absent from threshold alerts.
    if rule_catalog_score >= 1.0 and time_score > 0:
        confidence = max(confidence, 0.86)

    grouped = bool(_first_existing(alert_row, ["group_id", "kibana.alert.uuid"]).strip())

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
        "run_timestamp": run_time,
        "alert_timestamp": alert_time,
        "attack_type": run_row.get("attack_type", ""),
        "expected_detection": expected_event,
        "expected_scenario_detection": expected_scenario,
        "expected_attack_subtype": run_row.get("expected_attack_subtype", ""),
        "expected_impact": run_row.get("expected_impact", ""),
        "rule_id": rule_id,
        "rule_name": rule_name,
        "canonical_rule": canonical_rule,
        "rule_kind": rule_kind(rule_id, rule_name),
        "alert_attack_type": _first_existing(alert_row, ["attack_type_alert", "attack_type"]),
        "alert_attack_subtype": alert_row.get("attack_subtype", ""),
        "alert_impact": alert_row.get("impact", ""),
        "source_ip_run": _first_existing(run_row, ["source_ip", "source.ip", "client_ip"]),
        "source_ip_alert": _first_existing(alert_row, ["source_ip", "source.ip", "client_ip"]),
        "endpoint_run": _first_existing(run_row, ["endpoint", "url_path", "url.path"]),
        "endpoint_alert": _first_existing(alert_row, ["endpoint", "url_path", "url.path"]),
        "url_original_alert": _first_existing(alert_row, ["url_original", "url.original"]),
        "group_id": _first_existing(alert_row, ["group_id", "kibana.alert.uuid"]),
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

    if runs_df.empty or alerts_df.empty:
        return _empty_candidates()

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
        return _empty_candidates()
    return pd.DataFrame(rows)


def _empty_candidates() -> pd.DataFrame:
    return pd.DataFrame(columns=[
        "run_index", "alert_index", "run_id", "run_timestamp", "alert_timestamp",
        "attack_type", "expected_detection", "expected_scenario_detection",
        "expected_attack_subtype", "expected_impact", "rule_id", "rule_name",
        "canonical_rule", "rule_kind", "alert_attack_type", "alert_attack_subtype",
        "alert_impact", "source_ip_run", "source_ip_alert", "endpoint_run",
        "endpoint_alert", "url_original_alert", "group_id", "grouped_alert",
        "confidence", "decision", "detection_text_score", "rule_catalog_score",
        "time_score", "ip_score", "endpoint_score", "payload_classification_score",
        "attack_type_hint_score", "subtype_score", "impact_score",
    ])


def resolve_matches(candidate_df: pd.DataFrame, config: ValidationConfig) -> pd.DataFrame:
    if candidate_df.empty:
        return candidate_df.assign(final_status=pd.Series(dtype="object"))

    candidate_df = candidate_df.sort_values(
        by=["confidence", "rule_catalog_score", "grouped_alert", "alert_timestamp"],
        ascending=[False, False, False, True],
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
