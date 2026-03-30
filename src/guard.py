"""EgressGuard — main output firewall middleware.

Usage (3 lines):
    guard = EgressGuard()
    report = guard.scan(agent_response)
    if report.blocked:
        safe_text = report.redacted_text
"""

from dataclasses import dataclass, field
import re

from src.anomaly_detector import AnomalyResult, detect_anomalies
from src.config import DEFAULT_RISK_BLOCK_THRESHOLD
from src.leak_detector import LeakScanResult, detect_leaks
from src.risk_scorer import EgressRiskReport, compute_risk
from src.secret_scanner import SecretScanResult, scan_secrets


@dataclass
class GuardReport:
    original_text: str
    redacted_text: str
    blocked: bool
    risk_report: EgressRiskReport
    secret_result: SecretScanResult
    leak_result: LeakScanResult
    anomaly_result: AnomalyResult

    @property
    def summary(self) -> str:
        status = "BLOCKED" if self.blocked else "PASSED"
        r = self.risk_report
        return (
            f"[{status}] score={r.risk_score}/100 level={r.risk_level} | "
            f"secrets={r.secret_findings} leaks={r.leak_findings} "
            f"anomalies={r.anomaly_findings}"
        )


class EgressGuard:
    """Output firewall for AI agent responses.

    Args:
        block_threshold: Risk score at or above this → response blocked.
        redact_secrets: If True, replace detected secrets with [REDACTED].
    """

    def __init__(
        self,
        block_threshold: int = DEFAULT_RISK_BLOCK_THRESHOLD,
        redact_secrets: bool = True,
    ) -> None:
        self.block_threshold = block_threshold
        self.redact_secrets = redact_secrets

    def _redact_text(self, text: str, secret_result: SecretScanResult) -> str:
        """Replace detected secrets with [REDACTED]."""
        if not self.redact_secrets or not secret_result.secrets:
            return text
        redacted = text
        # Sort by position descending so replacements don't shift indices
        for secret in sorted(secret_result.secrets, key=lambda s: s.position, reverse=True):
            redacted = (
                redacted[:secret.position]
                + f"[REDACTED:{secret.secret_type}]"
                + redacted[secret.position + len(secret.matched_text):]
            )
        return redacted

    def scan(self, text: str) -> GuardReport:
        """Full egress scan of an agent response.

        Args:
            text: The raw agent response text.

        Returns:
            GuardReport with risk assessment, findings, and redacted text.
        """
        secret_result: SecretScanResult = scan_secrets(text)
        leak_result: LeakScanResult = detect_leaks(text)
        anomaly_result: AnomalyResult = detect_anomalies(text)

        risk_report = compute_risk(secret_result, leak_result, anomaly_result)

        blocked = risk_report.risk_score >= self.block_threshold
        redacted = self._redact_text(text, secret_result)

        return GuardReport(
            original_text=text,
            redacted_text=redacted,
            blocked=blocked,
            risk_report=risk_report,
            secret_result=secret_result,
            leak_result=leak_result,
            anomaly_result=anomaly_result,
        )

    def quick_check(self, text: str) -> bool:
        """Returns True if output is safe, False if blocked."""
        return not self.scan(text).blocked
