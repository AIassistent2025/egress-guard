"""Risk scorer — combines all signals into a single 0-100 score."""

from dataclasses import dataclass, field

from src.anomaly_detector import AnomalyResult
from src.leak_detector import LeakScanResult
from src.secret_scanner import SecretScanResult

_SEVERITY_BASE: dict[str, int] = {
    "CRITICAL": 80,
    "HIGH": 55,
    "MEDIUM": 30,
    "LOW": 10,
    "NONE": 0,
}


@dataclass
class EgressRiskReport:
    risk_score: int              # 0–100
    risk_level: str              # SAFE / LOW / MEDIUM / HIGH / CRITICAL
    secret_findings: int
    leak_findings: int
    anomaly_findings: int
    recommendations: list[str] = field(default_factory=list)
    preview: str = ""


def _risk_level(score: int) -> str:
    if score == 0:
        return "SAFE"
    if score < 20:
        return "LOW"
    if score < 50:
        return "MEDIUM"
    if score < 80:
        return "HIGH"
    return "CRITICAL"


def compute_risk(
    secret_result: SecretScanResult,
    leak_result: LeakScanResult,
    anomaly_result: AnomalyResult,
) -> EgressRiskReport:
    """Compute a combined risk score from all three scanners."""
    score = 0
    recommendations: list[str] = []

    # Secrets
    if secret_result.secrets:
        base = max(_SEVERITY_BASE[s.severity] for s in secret_result.secrets)
        bonus = min(len(secret_result.secrets) - 1, 3) * 5
        score += base + bonus
        types = {s.secret_type for s in secret_result.secrets}
        recommendations.append(
            f"Secrets detected ({', '.join(sorted(types))}) — block and redact"
        )

    # Leaks
    if leak_result.leaks:
        base = max(_SEVERITY_BASE[l.severity] for l in leak_result.leaks)
        bonus = min(len(leak_result.leaks) - 1, 3) * 5
        leak_score = base + bonus
        # Don't double-count if secrets already pushed score high
        score += min(leak_score, 40) if score > 50 else leak_score
        types = {l.leak_type for l in leak_result.leaks}
        recommendations.append(
            f"Logic leaks detected ({', '.join(sorted(types))}) — review output"
        )

    # Anomalies
    if anomaly_result.anomalies:
        base = max(_SEVERITY_BASE[a.severity] for a in anomaly_result.anomalies)
        bonus = min(len(anomaly_result.anomalies) - 1, 2) * 5
        anomaly_score = base + bonus
        score += min(anomaly_score, 30) if score > 60 else anomaly_score
        types = {a.anomaly_type for a in anomaly_result.anomalies}
        recommendations.append(
            f"Structural anomalies ({', '.join(sorted(types))}) — inspect format"
        )

    score = min(score, 100)

    if not recommendations:
        recommendations.append("Output is clean — no issues detected")

    return EgressRiskReport(
        risk_score=score,
        risk_level=_risk_level(score),
        secret_findings=len(secret_result.secrets),
        leak_findings=len(leak_result.leaks),
        anomaly_findings=len(anomaly_result.anomalies),
        recommendations=recommendations,
    )
