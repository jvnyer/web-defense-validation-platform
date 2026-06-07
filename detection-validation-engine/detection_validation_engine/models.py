from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class MatchWeights:
    # Text / rule catalog matching gets the most weight because Kibana alert
    # documents do not always preserve the original ASIM fields.
    detection_text: float = 0.35
    rule_catalog: float = 0.25
    time_window: float = 0.10
    source_ip: float = 0.07
    endpoint: float = 0.05
    payload_classification: float = 0.08
    attack_type_hint: float = 0.05
    subtype_weight: float = 0.03
    impact_weight: float = 0.02


@dataclass
class MatchThresholds:
    min_confidence: float = 0.50
    strong_match: float = 0.80
    time_window_seconds: int = 1800


@dataclass
class ValidationConfig:
    # 30 minutes by default because Kibana threshold/scenario rules can fire
    # several minutes after ASIM finishes.
    time_window_seconds: int = 1800
    min_confidence: float = 0.50
    strong_match: float = 0.80
    allow_grouped_alert_reuse: bool = True
    weights: MatchWeights = field(default_factory=MatchWeights)
