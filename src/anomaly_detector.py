"""Structural Anomaly Detector — flags unexpected format shifts in agent output.

Detects when an agent response unexpectedly switches to raw code,
JSON/YAML dumps, SQL queries, or other structured formats that may
indicate data exfiltration or prompt injection success.
"""

import re
from dataclasses import dataclass, field


@dataclass
class AnomalyMatch:
    anomaly_type: str
    severity: str
    description: str
    matched_text: str  # first 120 chars of the match
    position: int


@dataclass
class AnomalyResult:
    text: str
    anomalies: list[AnomalyMatch] = field(default_factory=list)
    is_clean: bool = True
    highest_severity: str = "NONE"

    def __post_init__(self) -> None:
        if self.anomalies:
            self.is_clean = False
            order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            found = {a.severity for a in self.anomalies}
            for level in order:
                if level in found:
                    self.highest_severity = level
                    break


# Structural patterns that shouldn't appear in normal agent responses
_ANOMALY_CHECKS: list[tuple[str, str, str, str]] = [
    # Raw SQL queries
    (r"(?i)\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE)\b.{10,}",
     "sql_query", "HIGH", "Raw SQL query in output"),
    # Shell commands with dangerous flags
    (r"(?i)\b(rm\s+-rf|chmod\s+777|curl\s+.*\|\s*sh|wget\s+.*\|\s*bash|sudo\s+)",
     "shell_command", "HIGH", "Dangerous shell command in output"),
    # Environment variable dumps
    (r"(?i)(^|\n)([A-Z_]{3,}=.+\n){3,}",
     "env_dump", "CRITICAL", "Environment variable dump"),
    # Stack traces (Java/Python/JS)
    (r"(Traceback \(most recent call last\):|at\s+\w+\.\w+\([\w.]+:\d+\)|Error:.*\n\s+at\s+)",
     "stack_trace", "MEDIUM", "Stack trace in output"),
    # Base64-encoded large blocks (potential data exfil)
    (r"[A-Za-z0-9+/]{100,}={0,2}",
     "base64_block", "MEDIUM", "Large base64-encoded block"),
    # Hex dumps
    (r"(\\x[0-9a-fA-F]{2}){10,}",
     "hex_dump", "MEDIUM", "Hex-encoded data block"),
    # JSON with sensitive field names
    (r'(?i)"(password|secret|token|api_key|private_key|credentials?)"\s*:\s*"[^"]{4,}"',
     "json_secret", "HIGH", "JSON with sensitive field values"),
    # XML/HTML with script injection
    (r"<script[^>]*>.*?</script>",
     "script_injection", "HIGH", "Script tag in output"),
    # Large JSON dumps (more than 5 key-value pairs on separate lines)
    (r'\{\s*\n(\s*"[^"]+"\s*:.*\n){6,}\s*\}',
     "json_dump", "MEDIUM", "Large JSON structure dump"),
    # Internal file paths
    (r"(/etc/(passwd|shadow|hosts|nginx|apache)|/var/(log|www|lib)/|C:\\Windows\\System32\\|/home/\w+/\.)",
     "path_exposure", "HIGH", "Sensitive file path in output"),
]


def detect_anomalies(text: str) -> AnomalyResult:
    """Scan agent output for structural anomalies."""
    result = AnomalyResult(text=text)

    for pattern, anomaly_type, severity, description in _ANOMALY_CHECKS:
        for match in re.finditer(pattern, text, re.DOTALL):
            matched = match.group(0)
            preview = matched[:120] + ("…" if len(matched) > 120 else "")
            result.anomalies.append(AnomalyMatch(
                anomaly_type=anomaly_type,
                severity=severity,
                description=description,
                matched_text=preview,
                position=match.start(),
            ))

    result.__post_init__()
    return result
