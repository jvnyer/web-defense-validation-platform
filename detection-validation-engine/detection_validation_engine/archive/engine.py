from __future__ import annotations

from pathlib import Path

from .io import load_alerts_csv, load_runs_csv
from .matching import build_candidate_matches, resolve_matches
from .models import ValidationConfig
from .reporting import (
    build_outputs,
    plot_coverage_by_rule,
    plot_coverage_over_time,
    write_output_tables,
)
from .scenario import build_scenario_validation


def run_validation(
    runs_csv: str,
    alerts_csv: str,
    output_dir: str,
    time_window_seconds: int = 180,
    min_confidence: float = 0.55,
    strong_match: float = 0.80,
) -> dict:
    config = ValidationConfig(
        time_window_seconds=time_window_seconds,
        min_confidence=min_confidence,
        strong_match=strong_match,
    )

    runs_df = load_runs_csv(runs_csv)
    alerts_df = load_alerts_csv(alerts_csv)

    scenario_df = build_scenario_validation(
        runs_df,
        alerts_df,
        time_window_seconds=time_window_seconds,
        min_score=0.75,
    )

    event_runs_df = runs_df[
        runs_df["expected_event_detection"].fillna("").astype(str).str.len() > 0
    ].copy()

    event_runs_df["expected_detection"] = event_runs_df["expected_event_detection"]

    candidate_df = build_candidate_matches(event_runs_df, alerts_df, config)
    matched_df = resolve_matches(candidate_df, config)

    outputs = build_outputs(runs_df, alerts_df, candidate_df, matched_df)

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    write_output_tables(outputs, output_path)

    scenario_df.to_csv(output_path / "scenario_validation.csv", index=False)

    plot_coverage_over_time(runs_df, matched_df, output_path)
    plot_coverage_by_rule(outputs, output_path)

    summary = {
        "runs_total": int(len(runs_df)),
        "event_runs_total": int(len(event_runs_df)),
        "alerts_total": int(len(alerts_df)),
        "matches_total": int(outputs["matched"]["run_index"].nunique()) if not outputs["matched"].empty else 0,
        "unmatched_runs_total": int(len(outputs["unmatched_runs"])),
        "unexpected_alerts_total": int(len(outputs["unexpected_alerts"])),
        "candidate_pairs_total": int(len(candidate_df)),
        "output_dir": str(output_path),
        "scenario_total": int(len(scenario_df)),
        "scenario_passed": int((scenario_df["result"] == "pass").sum()) if not scenario_df.empty else 0,
        "scenario_failed": int((scenario_df["result"] == "fail").sum()) if not scenario_df.empty else 0,
    }

    return summary
