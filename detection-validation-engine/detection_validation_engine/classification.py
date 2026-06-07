from __future__ import annotations

import re
from typing import Iterable

# Canonical detection names used by ASIM run CSVs and the DVE.
EVENT_RULES: dict[str, str] = {
    "web-event-lfi-v1": "LFI Event Handler Detected",
    "web-event-rce-v1": "RCE Event Handler Detected",
    "web-event-shell-injection-v1": "Shell Injection Event Handler Detected",
    "web-event-xss-v1": "XSS Event Handler Detected",
    "web-event-path-traversal-v1": "Path Traversal Event Handler Detected",
    "web-event-sqli-v1": "SQLi Event Handler Detected",
    "web-event-open-redirect-v1": "Open Redirect Event Handler Detected",
    "web-event-sensitive-file-access-v1": "Sensitive File Access Event Handler Detected",
    "web-event-ssrf-v1": "SSRF Event Handler Detected",
    "web-event-header-injection-v1": "Header Injection Event Handler Detected",
    "web-event-http-method-tampering-v1": "HTTP Method Tampering Event Handler Detected",
    "web-event-cmdi-v1": "CMDi Event Handler Detected",
    "web-event-crlf-injection-v1": "CRLF Injection Event Handler Detected",
}

SCENARIO_RULES: dict[str, str] = {
    "web-scenario-multi-stage-v1": "Multi-Stage Attack",
    "web-scenario-sqli-flood-v1": "SQLi Flood",
    "web-scenario-reconnaissance-v1": "Reconnaissance Activity",
    "web-scenario-multi-attack-v1": "Multi-Attack Behavior",
    "web-scenario-high-volume-single-ip-v1": "High Volume Attack from Single IP",
    "web-scenario-parameter-fuzzing-v1": "Parameter Fuzzing Activity",
}

# Names can be matched either by exact rule_id, exact rule name, or fuzzy labels.
RULE_ID_TO_CANONICAL: dict[str, str] = {**EVENT_RULES, **SCENARIO_RULES}
RULE_NAME_TO_RULE_ID: dict[str, str] = {v.lower(): k for k, v in RULE_ID_TO_CANONICAL.items()}
RULE_NAME_TO_CANONICAL: dict[str, str] = {v.lower(): v for v in RULE_ID_TO_CANONICAL.values()}

# Extra aliases. These bridge ASIM vocabulary, normalized attack_type values, and Kibana names.
ALIASES: dict[str, set[str]] = {
    "SQLi Event Handler Detected": {"sqli", "sql injection", "sqli event handler detected", "sql injection event"},
    "XSS Event Handler Detected": {"xss", "cross site scripting", "xss event handler detected"},
    "Path Traversal Event Handler Detected": {"traversal", "path traversal", "path_escape", "path traversal event handler detected"},
    "LFI Event Handler Detected": {"lfi", "local file inclusion", "local_file_read", "lfi event handler detected"},
    "CMDi Event Handler Detected": {"cmdi", "command injection", "command injection event handler detected", "command_separator"},
    "Shell Injection Event Handler Detected": {"shell injection", "shell_injection", "shell injection event handler detected"},
    "RCE Event Handler Detected": {"rce", "remote code execution", "rce event handler detected", "execution_wrapper"},
    "SSRF Event Handler Detected": {"ssrf", "server side request forgery", "ssrf event handler detected"},
    "Open Redirect Event Handler Detected": {"open redirect", "open_redirect", "open redirect event handler detected"},
    "Header Injection Event Handler Detected": {"header injection", "header_injection", "header injection event handler detected"},
    "CRLF Injection Event Handler Detected": {"crlf", "crlf injection", "crlf injection event handler detected"},
    "HTTP Method Tampering Event Handler Detected": {"method_tampering", "http method tampering", "http method tampering event handler detected"},
    "Sensitive File Access Event Handler Detected": {"sensitive_file", "sensitive file", "sensitive file access event handler detected"},
    "Reconnaissance Activity": {"enumeration", "recon", "reconnaissance", "reconnaissance activity", "active scanning"},
    "SQLi Flood": {"sqli flood", "sql flood", "burst", "flood"},
    "High Volume Attack from Single IP": {"high volume", "single ip", "high volume attack from single ip", "burst"},
    "Parameter Fuzzing Activity": {"fuzzing", "parameter fuzzing", "parameter fuzzing activity"},
    "Multi-Stage Attack": {"multi-stage", "multi stage", "multistage", "multi-stage attack"},
    "Multi-Attack Behavior": {"multi-attack", "multi attack", "multi-attack behavior", "attack diversification"},
}

ATTACK_KEYWORDS = {
    "sqli": [r"\bsqli\b", r"sql injection", r"union\s+select", r"\bor\s+1=1\b", r"libinjection"],
    "xss": [r"\bxss\b", r"cross.?site", r"<script", r"onerror", r"alert\(", r"javascript:"],
    "traversal": [r"path traversal", r"directory traversal", r"path_escape", r"\.\./", r"\.\.%2f"],
    "lfi": [r"\blfi\b", r"local file", r"/etc/passwd", r"php://filter", r"file://"],
    "cmdi": [r"\bcmdi\b", r"command injection", r"command_separator", r";\s*whoami", r"\|\s*id", r"&&\s*whoami"],
    "shell_injection": [r"shell injection", r"shell_injection", r"/bin/sh", r"/bin/bash", r"bash\s+-c"],
    "rce": [r"\brce\b", r"remote code execution", r"execution_wrapper", r"\$\(", r"python\s+-c"],
    "header_injection": [r"header injection", r"header_manipulation", r"set-cookie:", r"x-injected:"],
    "crlf": [r"\bcrlf\b", r"%0d%0a", r"response splitting"],
    "ssrf": [r"\bssrf\b", r"server.?side request", r"169\.254\.169\.254", r"metadata", r"localhost", r"127\.0\.0\.1"],
    "open_redirect": [r"open redirect", r"redirect=", r"return=", r"next=", r"evil\.example"],
    "method_tampering": [r"method tampering", r"http method", r"\btrace\b", r"\bput\b", r"\bdelete\b", r"\bconnect\b"],
    "sensitive_file": [r"sensitive file", r"secret", r"\.env", r"wp-config", r"\.git/config", r"id_rsa"],
    "enumeration": [r"enumeration", r"recon", r"reconnaissance", r"discovery", r"admin", r"login", r"backup", r"config"],
    "fuzzing": [r"fuzz", r"probing", r"parameter fuzzing"],
    "burst": [r"high volume", r"threshold", r"burst", r"flood", r"single ip"],
    "multi-stage": [r"multi-stage", r"multi stage", r"multistage", r"multi-attack", r"multi attack", r"correlation"],
}


def _norm(value: object) -> str:
    return str(value or "").strip().lower()


def _tokens(value: object) -> set[str]:
    text = _norm(value)
    if not text:
        return set()
    return {p.strip() for p in re.split(r"[;|,]", text) if p.strip()}


def canonical_from_rule(rule_id: object = "", rule_name: object = "") -> str:
    rid = _norm(rule_id)
    rname = _norm(rule_name)
    if rid in RULE_ID_TO_CANONICAL:
        return RULE_ID_TO_CANONICAL[rid]
    if rname in RULE_NAME_TO_CANONICAL:
        return RULE_NAME_TO_CANONICAL[rname]
    if rname in RULE_NAME_TO_RULE_ID:
        return RULE_ID_TO_CANONICAL[RULE_NAME_TO_RULE_ID[rname]]
    return str(rule_name or rule_id or "").strip()


def rule_kind(rule_id: object = "", rule_name: object = "") -> str:
    rid = _norm(rule_id)
    canonical = canonical_from_rule(rule_id, rule_name)
    if rid in EVENT_RULES or canonical in EVENT_RULES.values():
        return "event"
    if rid in SCENARIO_RULES or canonical in SCENARIO_RULES.values():
        return "scenario"
    return "unknown"


def aliases_for_canonical(canonical: str) -> set[str]:
    if not canonical:
        return set()
    values = {canonical.lower()}
    values.update(ALIASES.get(canonical, set()))
    return {v.lower() for v in values if v}


def expand_expected(value: object) -> set[str]:
    expected = _tokens(value)
    expanded: set[str] = set()
    for item in expected:
        matched = False
        for canonical, aliases in ALIASES.items():
            search = {canonical.lower(), *{a.lower() for a in aliases}}
            if item in search:
                expanded.update(search)
                expanded.add(canonical.lower())
                matched = True
        if not matched:
            expanded.add(item)
    return expanded


def classify_text(text: object) -> set[str]:
    text_s = _norm(text)
    hits: set[str] = set()
    if not text_s:
        return hits
    for label, patterns in ATTACK_KEYWORDS.items():
        if any(re.search(pattern, text_s) for pattern in patterns):
            hits.add(label)
    for canonical, aliases in ALIASES.items():
        search = {canonical.lower(), *{a.lower() for a in aliases}}
        if any(alias and alias in text_s for alias in search):
            hits.add(canonical.lower())
            hits.update(search)
    return hits


def classify_run(attack_type: object = "", payload: object = "", expected_detection: object = "", expected_scenario: object = "") -> set[str]:
    labels: set[str] = set()
    for value in [attack_type, payload, expected_detection, expected_scenario]:
        labels.update(classify_text(value))
        labels.update(expand_expected(value))
    if attack_type:
        labels.add(_norm(attack_type))
    return {x for x in labels if x}


def classify_alert(
    rule_name: object = "",
    reason: object = "",
    message: object = "",
    attack_type: object = "",
    threshold_result: object = "",
    rule_id: object = "",
) -> set[str]:
    labels: set[str] = set()
    canonical = canonical_from_rule(rule_id, rule_name)
    if canonical:
        labels.add(canonical.lower())
        labels.update(aliases_for_canonical(canonical))
    for value in [rule_name, reason, message, attack_type, threshold_result, rule_id]:
        labels.update(classify_text(value))
    if attack_type:
        labels.add(_norm(attack_type))
    return {x for x in labels if x}
