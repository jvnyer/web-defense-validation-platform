# Detection Validation Engine

A Python 3 validation engine for matching **simulator run CSVs** against **Kibana exported alerts CSVs**.

## Features

- Import simulator run CSV
- Import Kibana alert export CSV
- Match on:
  - time window
  - expected detection text
  - source IP
  - endpoint
  - payload-to-alert classification
- Fuzzy rule-name matching
- Confidence scoring
- Grouped alert handling
- Output:
  - matched
  - unmatched
  - unexpected alerts
- Coverage dashboards over time

## Install

```bash
pip install pandas rapidfuzz matplotlib python-dateutil
```

## Basic usage

```bash
python -m detection_validation_engine.cli \
  --runs examples/simulator_runs.csv \
  --alerts examples/kibana_alerts.csv \
  --output output \
  --time-window-seconds 180
```

## Recommended simulator CSV columns

- run_id
- timestamp
- mode
- stage
- attack_type
- endpoint
- payload
- expected_detection
- source_ip (recommended)

## Recommended Kibana alert CSV columns

The engine supports flexible column mapping, but these are ideal:

- @timestamp
- rule.name
- host.name
- source.ip
- url.path
- kibana.alert.reason
- kibana.alert.group.id
- kibana.alert.instance.id
- event.action

## Output

- `matched.csv`
- `unmatched_runs.csv`
- `unexpected_alerts.csv`
- `grouped_alert_summary.csv`
- `coverage_by_detection.csv`
- `coverage_by_attack_type.csv`
- `match_decisions.csv`
- `coverage_over_time.png`
- `coverage_by_rule.png`

## Notes

This engine is designed for **detection correctness validation** first.
It is useful in your current sequential-activation lab because it compares expected attack activity to alert evidence after ingestion.
