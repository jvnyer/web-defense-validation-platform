from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


def build_outputs(
    runs_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    candidate_df: pd.DataFrame,
    matched_df: pd.DataFrame,
) -> dict[str, pd.DataFrame]:
    matched_run_indices = set(matched_df["run_index"].tolist()) if not matched_df.empty else set()
    matched_alert_indices = set(matched_df["alert_index"].tolist()) if not matched_df.empty else set()

    matched = matched_df.copy()

    unmatched_runs = runs_df.copy()
    unmatched_runs["run_index"] = unmatched_runs.index
    unmatched_runs = unmatched_runs[~unmatched_runs["run_index"].isin(matched_run_indices)].copy()

    unexpected_alerts = alerts_df.copy()
    unexpected_alerts["alert_index"] = unexpected_alerts.index
    unexpected_alerts = unexpected_alerts[~unexpected_alerts["alert_index"].isin(matched_alert_indices)].copy()

    grouped_alert_summary = alerts_df.copy()
    if "group_id" not in grouped_alert_summary.columns:
        grouped_alert_summary["group_id"] = ""
    grouped_alert_summary["group_id"] = grouped_alert_summary["group_id"].fillna("")
    grouped_alert_summary = grouped_alert_summary[grouped_alert_summary["group_id"].astype(str).str.len() > 0]
    if not grouped_alert_summary.empty:
        grouped_alert_summary = (
            grouped_alert_summary.groupby("group_id", as_index=False)
            .agg(
                alert_count=("group_id", "count"),
                first_timestamp=("alert_timestamp", "min"),
                last_timestamp=("alert_timestamp", "max"),
                rules=("rule_name", lambda s: " | ".join(sorted(set(map(str, s)))))
            )
        )

    coverage_by_detection = runs_df.copy()
    coverage_by_detection["run_index"] = coverage_by_detection.index
    coverage_by_detection["matched"] = coverage_by_detection["run_index"].isin(matched_run_indices)
    det_col = "expected_event_detection" if "expected_event_detection" in coverage_by_detection.columns else "expected_detection"
    if det_col not in coverage_by_detection.columns:
        coverage_by_detection[det_col] = ""
    coverage_by_detection = coverage_by_detection[coverage_by_detection[det_col].fillna("").astype(str).str.len() > 0]
    if not coverage_by_detection.empty:
        coverage_by_detection = (
            coverage_by_detection.groupby(det_col, as_index=False)
            .agg(total_runs=("run_index", "count"), matched_runs=("matched", "sum"))
            .rename(columns={det_col: "expected_detection"})
        )
        coverage_by_detection["coverage_pct"] = (
            coverage_by_detection["matched_runs"] / coverage_by_detection["total_runs"] * 100.0
        ).round(2)
    else:
        coverage_by_detection = pd.DataFrame(columns=["expected_detection", "total_runs", "matched_runs", "coverage_pct"])

    coverage_by_attack_type = runs_df.copy()
    coverage_by_attack_type["run_index"] = coverage_by_attack_type.index
    coverage_by_attack_type["matched"] = coverage_by_attack_type["run_index"].isin(matched_run_indices)
    if "attack_type" not in coverage_by_attack_type.columns:
        coverage_by_attack_type["attack_type"] = ""
    coverage_by_attack_type = (
        coverage_by_attack_type.groupby("attack_type", as_index=False)
        .agg(total_runs=("run_index", "count"), matched_runs=("matched", "sum"))
    )
    coverage_by_attack_type["coverage_pct"] = (
        coverage_by_attack_type["matched_runs"] / coverage_by_attack_type["total_runs"] * 100.0
    ).round(2)

    return {
        "matched": matched,
        "unmatched_runs": unmatched_runs,
        "unexpected_alerts": unexpected_alerts,
        "grouped_alert_summary": grouped_alert_summary,
        "coverage_by_detection": coverage_by_detection,
        "coverage_by_attack_type": coverage_by_attack_type,
        "match_decisions": candidate_df,
    }


def write_output_tables(outputs: dict[str, pd.DataFrame], output_dir: str | Path) -> None:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, df in outputs.items():
        df.to_csv(output_dir / f"{name}.csv", index=False)


def plot_coverage_over_time(runs_df: pd.DataFrame, matched_df: pd.DataFrame, output_dir: str | Path) -> None:
    output_dir = Path(output_dir)
    if runs_df.empty or "timestamp" not in runs_df.columns:
        return
    df = runs_df.copy()
    df["run_index"] = df.index
    matched_run_indices = set(matched_df["run_index"].tolist()) if not matched_df.empty else set()
    df["matched"] = df["run_index"].isin(matched_run_indices)
    df["minute"] = df["timestamp"].dt.floor("min")
    summary = (
        df.groupby("minute", as_index=False)
        .agg(total_runs=("run_index", "count"), matched_runs=("matched", "sum"))
    )
    summary["coverage_pct"] = (summary["matched_runs"] / summary["total_runs"] * 100.0).fillna(0.0)

    plt.figure(figsize=(10, 4))
    plt.plot(summary["minute"], summary["coverage_pct"])
    plt.xlabel("Time")
    plt.ylabel("Coverage %")
    plt.title("Detection coverage over time")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(output_dir / "coverage_over_time.png", dpi=150)
    plt.close()


def plot_coverage_by_rule(outputs: dict[str, pd.DataFrame], output_dir: str | Path) -> None:
    output_dir = Path(output_dir)
    df = outputs.get("coverage_by_detection", pd.DataFrame()).copy()
    if df.empty:
        return
    df = df.sort_values("coverage_pct", ascending=False)

    plt.figure(figsize=(10, 4))
    plt.bar(df["expected_detection"].astype(str), df["coverage_pct"])
    plt.xlabel("Expected detection")
    plt.ylabel("Coverage %")
    plt.title("Coverage by expected detection")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(output_dir / "coverage_by_rule.png", dpi=150)
    plt.close()
