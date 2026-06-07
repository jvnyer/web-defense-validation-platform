from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class MatchWeights:
    detection_text: float = 0.30
    time_window: float = 0.12
    source_ip: float = 0.10
    endpoint: float = 0.08
    payload_classification: float = 0.15
    attack_type_hint: float = 0.10
    subtype_weight: float = 0.15
    impact_weight: float = 0.10


@dataclass
class MatchThresholds:
    min_confidence: float = 0.55
    strong_match: float = 0.80
    time_window_seconds: int = 180


@dataclass
class ValidationConfig:
    time_window_seconds: int = 180
    min_confidence: float = 0.55
    strong_match: float = 0.80
    allow_grouped_alert_reuse: bool = True
    weights: MatchWeights = field(default_factory=MatchWeights)