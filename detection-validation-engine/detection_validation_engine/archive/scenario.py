from __future__ import annotations

import pandas as pd
from rapidfuzz import fuzz


def _split_expected(value: str) -> list[str]:
    if pd.isna(value) or not str(value).strip():
        return []
    return [v.strip() for v in str(value).split(";") if v.strip()]


def _text_score(expected: str, actual: str) -> float:
    if not expected or not actual:
        return 0.0
    return fuzz.token_set_ratio(expected, actual) / 100.0


def build_scenario_validation(
    runs_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    time_window_seconds: int = 7200,
    min_score: float = 0.75,
) -> pd.DataFrame:
    rows = []

    scenario_runs = runs_df[
        runs_df["expected_scenario_detection"].fillna("").astype(str).str.len() > 0
    ].copy()

    if scenario_runs.empty:
        return pd.DataFrame()

    grouped = scenario_runs.groupby(["run_id", "mode", "behavior_type"], dropna=False)

    for (run_id, mode, behavior_type), group in grouped:
        start = group["timestamp"].min() - pd.Timedelta(seconds=time_window_seconds)
        end = group["timestamp"].max() + pd.Timedelta(seconds=time_window_seconds)

        expected_values = set()
        for value in group["expected_scenario_detection"]:
            expected_values.update(_split_expected(value))

        scoped_alerts = alerts_df[
            (alerts_df["alert_timestamp"] >= start)
            & (alerts_df["alert_timestamp"] <= end)
        ]

        for expected in expected_values:
            best_score = 0.0
            best_rule = ""
            best_alert_time = ""

            for _, alert in scoped_alerts.iterrows():
                actual_rule = str(alert.get("rule_name", ""))
                score = _text_score(expected, actual_rule)

                if score > best_score:
                    best_score = score
                    best_rule = actual_rule
                    best_alert_time = alert.get("alert_timestamp", "")

            result = "pass" if best_score >= min_score else "fail"

            rows.append({
                "run_id": run_id,
                "mode": mode,
                "behavior_type": behavior_type,
                "expected_scenario_detection": expected,
                "matched_rule_name": best_rule,
                "matched_alert_time": best_alert_time,
                "confidence": round(best_score, 4),
                "result": result,
                "run_start": start,
                "run_end": end,
                "alerts_considered": len(scoped_alerts),
            })

    return pd.DataFrame(rows)