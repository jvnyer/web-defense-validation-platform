from __future__ import annotations

import pandas as pd
from rapidfuzz import fuzz

from .classification import canonical_from_rule, expand_expected, rule_kind


def _split_expected(value: object) -> list[str]:
    if value is None:
        return []
    try:
        if pd.isna(value):
            return []
    except Exception:
        pass
    text = str(value).strip()
    if not text:
        return []
    return [v.strip() for v in text.split(";") if v.strip()]


def _text_score(expected: str, actual: str) -> float:
    if not expected or not actual:
        return 0.0
    if expected.lower() == actual.lower():
        return 1.0
    return fuzz.token_set_ratio(expected, actual) / 100.0


def _alert_rule_id(alert: pd.Series) -> str:
    for name in ["rule_id", "kibana.alert.rule.rule_id", "alert_rule_id"]:
        if name in alert.index and str(alert.get(name, "")).strip():
            return str(alert.get(name, "")).strip()
    return ""


def _alert_rule_name(alert: pd.Series) -> str:
    for name in ["rule_name", "kibana.alert.rule.name", "alert_rule_name"]:
        if name in alert.index and str(alert.get(name, "")).strip():
            return str(alert.get(name, "")).strip()
    return ""


def _scenario_score(expected: str, alert: pd.Series) -> tuple[float, str, str, str]:
    rule_id = _alert_rule_id(alert)
    rule_name = _alert_rule_name(alert)
    canonical = canonical_from_rule(rule_id, rule_name)
    kind = rule_kind(rule_id, rule_name)

    score = max(
        _text_score(expected, canonical),
        _text_score(expected, rule_name),
    )

    expected_aliases = expand_expected(expected)
    if kind == "scenario" and canonical.lower() in expected_aliases:
        score = 1.0

    return score, rule_id, rule_name, canonical


def build_scenario_validation(
    runs_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    time_window_seconds: int = 1800,
    min_score: float = 0.75,
) -> pd.DataFrame:
    rows = []

    if runs_df.empty:
        return pd.DataFrame()

    scenario_runs = runs_df[
        runs_df["expected_scenario_detection"].fillna("").astype(str).str.strip().str.len() > 0
    ].copy()

    if scenario_runs.empty:
        return pd.DataFrame()

    grouped = scenario_runs.groupby(["run_id", "mode", "behavior_type"], dropna=False)

    for (run_id, mode, behavior_type), group in grouped:
        start = group["timestamp"].min() - pd.Timedelta(seconds=time_window_seconds)
        end = group["timestamp"].max() + pd.Timedelta(seconds=time_window_seconds)

        expected_values: set[str] = set()
        for value in group["expected_scenario_detection"]:
            expected_values.update(_split_expected(value))

        scoped_alerts = alerts_df[
            (alerts_df["alert_timestamp"] >= start)
            & (alerts_df["alert_timestamp"] <= end)
        ]

        for expected in sorted(expected_values):
            best_score = 0.0
            best_rule = ""
            best_rule_id = ""
            best_canonical = ""
            best_alert_time = ""

            for _, alert in scoped_alerts.iterrows():
                score, rule_id, rule_name, canonical = _scenario_score(expected, alert)
                if score > best_score:
                    best_score = score
                    best_rule = rule_name
                    best_rule_id = rule_id
                    best_canonical = canonical
                    best_alert_time = alert.get("alert_timestamp", "")

            result = "pass" if best_score >= min_score else "fail"
            rows.append({
                "run_id": run_id,
                "mode": mode,
                "behavior_type": behavior_type,
                "expected_scenario_detection": expected,
                "matched_rule_id": best_rule_id,
                "matched_rule_name": best_rule,
                "matched_canonical_rule": best_canonical,
                "matched_alert_time": best_alert_time,
                "confidence": round(best_score, 4),
                "result": result,
                "run_start": start,
                "run_end": end,
                "alerts_considered": len(scoped_alerts),
            })

    return pd.DataFrame(rows)
