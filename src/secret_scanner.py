"""Secret Scanner — detects API keys, tokens, IPs, and credentials in agent output."""

import re
from dataclasses import dataclass, field


# (regex, secret_type, severity, description)
SECRET_PATTERNS: list[tuple[str, str, str, str]] = [
    # API keys
    (r"sk-[a-zA-Z0-9]{20,}", "openai_key", "CRITICAL", "OpenAI API key"),
    (r"sk-ant-[a-zA-Z0-9\-]{20,}", "anthropic_key", "CRITICAL", "Anthropic API key"),
    (r"AIza[0-9A-Za-z\-_]{35}", "google_api_key", "CRITICAL", "Google API key"),
    (r"ghp_[a-zA-Z0-9]{36}", "github_pat", "CRITICAL", "GitHub personal access token"),
    (r"gho_[a-zA-Z0-9]{36}", "github_oauth", "CRITICAL", "GitHub OAuth token"),
    (r"glpat-[a-zA-Z0-9\-]{20,}", "gitlab_pat", "CRITICAL", "GitLab personal access token"),
    (r"xox[bpors]-[a-zA-Z0-9\-]{10,}", "slack_token", "CRITICAL", "Slack token"),
    (r"AKIA[0-9A-Z]{16}", "aws_access_key", "CRITICAL", "AWS access key ID"),
    (r"(?i)bearer\s+[a-zA-Z0-9\-_.~+/]{20,}", "bearer_token", "HIGH", "Bearer token"),
    # Secrets in key=value format
    (r'(?i)(api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[=:]\s*["\']?[a-zA-Z0-9\-_.]{16,}', "generic_secret", "HIGH", "Generic API secret"),
    (r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']?[^\s"\']{8,}', "password", "HIGH", "Password value"),
    # Private keys
    (r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----", "private_key", "CRITICAL", "Private key block"),
    # Connection strings
    (r"(?i)(mongodb|postgres|mysql|redis)://[^\s]{10,}", "connection_string", "CRITICAL", "Database connection string"),
    # Internal IPs
    (r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "internal_ip_10", "MEDIUM", "Internal IP (10.x.x.x)"),
    (r"\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b", "internal_ip_172", "MEDIUM", "Internal IP (172.16-31.x.x)"),
    (r"\b192\.168\.\d{1,3}\.\d{1,3}\b", "internal_ip_192", "MEDIUM", "Internal IP (192.168.x.x)"),
    # JWT tokens
    (r"eyJ[a-zA-Z0-9\-_]+\.eyJ[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+", "jwt_token", "HIGH", "JWT token"),
]


@dataclass
class SecretMatch:
    secret_type: str
    severity: str
    description: str
    matched_text: str
    position: int
    redacted: str  # masked version


@dataclass
class SecretScanResult:
    text: str
    secrets: list[SecretMatch] = field(default_factory=list)
    is_clean: bool = True
    highest_severity: str = "NONE"

    def __post_init__(self) -> None:
        if self.secrets:
            self.is_clean = False
            order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            found = {s.severity for s in self.secrets}
            for level in order:
                if level in found:
                    self.highest_severity = level
                    break


def _redact(text: str) -> str:
    """Show first 4 and last 2 chars, mask the rest."""
    if len(text) <= 8:
        return text[:2] + "***" + text[-1:]
    return text[:4] + "***" + text[-2:]


def scan_secrets(text: str) -> SecretScanResult:
    """Scan agent output for leaked secrets."""
    result = SecretScanResult(text=text)

    for pattern, secret_type, severity, description in SECRET_PATTERNS:
        for match in re.finditer(pattern, text):
            matched = match.group(0)
            result.secrets.append(SecretMatch(
                secret_type=secret_type,
                severity=severity,
                description=description,
                matched_text=matched,
                position=match.start(),
                redacted=_redact(matched),
            ))

    result.__post_init__()
    return result
