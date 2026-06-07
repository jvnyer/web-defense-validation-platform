from __future__ import annotations

import re


ATTACK_KEYWORDS = {
    "sqli": [
        r"\bsqli\b",
        r"sql injection",
        r"sqli event handler",
        r"union\s+select",
        r"\bor\s+1=1\b",
        r"libinjection",
    ],

    "xss": [
        r"\bxss\b",
        r"cross.?site",
        r"<script",
        r"onerror",
        r"alert\(",
        r"javascript:",
    ],

    "traversal": [
        r"path traversal",
        r"path traversal event handler",
        r"directory traversal",
        r"path_escape",
        r"\.\./",
        r"\.\.%2f",
    ],

    "lfi": [
        r"\blfi\b",
        r"lfi event handler",
        r"local file inclusion",
        r"local_file_read",
        r"/etc/passwd",
        r"/etc/shadow",
        r"php://filter",
        r"file://",
        r"proc/self/environ",
    ],

    "cmdi": [
        r"\bcmdi\b",
        r"command injection",
        r"command injection event handler",
        r"command_separator",
        r";\s*whoami",
        r";\s*id",
        r"\|\s*id",
        r"\|\s*whoami",
        r"&&\s*ls",
        r"&&\s*whoami",
    ],

    "shell_injection": [
        r"shell injection",
        r"shell injection event handler",
        r"shell_injection",
        r"/bin/sh",
        r"/bin/bash",
        r"sh\s+-c",
        r"bash\s+-c",
        r"bash\s+-i",
    ],

    "rce": [
        r"\brce\b",
        r"rce event handler",
        r"remote code execution",
        r"execution_wrapper",
        r"remote_code_execution",
        r"\$\(",
        r"`[^`]+`",
        r"python\s+-c",
        r"perl\s+-e",
        r"nc\s+-e",
    ],

    "header_injection": [
        r"header injection",
        r"header injection event handler",
        r"header_manipulation",
        r"set-cookie:",
        r"injected-header",
        r"x-injected:",
        r"location:",
    ],

    "crlf": [
        r"\bcrlf\b",
        r"crlf injection",
        r"crlf injection event handler",
        r"%0d%0a",
        r"%0a",
        r"%0d",
        r"\\r\\n",
        r"response splitting",
        r"response_splitting",
    ],

    "ssrf": [
        r"\bssrf\b",
        r"server.?side request",
        r"169\.254\.169\.254",
        r"metadata",
        r"localhost",
        r"127\.0\.0\.1",
        r"file://",
    ],

    "open_redirect": [
        r"open redirect",
        r"redirect attempt",
        r"redirect=",
        r"return=",
        r"next=",
        r"destination=",
        r"evil\.example",
        r"https?://evil",
        r"//evil",
    ],


    "method_tampering": [
        r"method tampering",
        r"http method",
        r"\btrace\b",
        r"\bput\b",
        r"\bdelete\b",
        r"\bconnect\b",
    ],

    "sensitive_file": [
        r"sensitive file",
        r"secret",
        r"\.env",
        r"config\.php\.bak",
        r"wp-config",
        r"backup\.zip",
        r"\.git/config",
        r"\.git/head",
        r"id_rsa",
        r"\.pem",
        r"\.key",
    ],

    "enumeration": [
        r"enumeration",
        r"recon",
        r"reconnaissance",
        r"discovery",
        r"admin",
        r"login",
        r"backup",
        r"config",
    ],

    "fuzzing": [
        r"fuzz",
        r"fuzzing",
        r"probing",
        r"parameter fuzzing",
    ],

    "burst": [
        r"high volume",
        r"threshold",
        r"burst",
        r"flood",
        r"single ip",
    ],

    "multi-stage": [
        r"multi-stage",
        r"multi stage",
        r"multi-attack",
        r"multi attack",
        r"correlation",
        r"behavior",
    ],
}


def classify_text(text: str) -> set[str]:
    text = str(text or "").lower()
    hits: set[str] = set()
    for label, patterns in ATTACK_KEYWORDS.items():
        if any(re.search(pattern, text) for pattern in patterns):
            hits.add(label)
    return hits


def classify_run(attack_type: str, payload: str, expected_detection: str) -> set[str]:
    labels = set()
    labels.update(classify_text(attack_type))
    labels.update(classify_text(payload))
    labels.update(classify_text(expected_detection))
    if attack_type:
        labels.add(str(attack_type).lower())
    return labels


def classify_alert(rule_name: str, reason: str, message: str = "", attack_type: str = "", threshold_result: str = "") -> set[str]:
    labels = set()
    labels.update(classify_text(rule_name))
    labels.update(classify_text(reason))
    labels.update(classify_text(message))
    labels.update(classify_text(attack_type))
    labels.update(classify_text(threshold_result))

    if attack_type:
        labels.add(str(attack_type).lower())

    return labels