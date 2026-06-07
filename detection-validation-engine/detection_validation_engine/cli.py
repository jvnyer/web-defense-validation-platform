from __future__ import annotations

import argparse
import json

from .engine import run_validation


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detection Validation Engine")
    parser.add_argument("--runs", required=True, help="Path to simulator run CSV")
    parser.add_argument("--alerts", required=True, help="Path to Kibana alert export CSV")
    parser.add_argument("--output", required=True, help="Directory for output files")
    parser.add_argument("--time-window-seconds", type=int, default=180, help="Match time window in seconds")
    parser.add_argument("--min-confidence", type=float, default=0.55, help="Minimum confidence threshold")
    parser.add_argument("--strong-match", type=float, default=0.80, help="Strong match threshold")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    summary = run_validation(
        runs_csv=args.runs,
        alerts_csv=args.alerts,
        output_dir=args.output,
        time_window_seconds=args.time_window_seconds,
        min_confidence=args.min_confidence,
        strong_match=args.strong_match,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
