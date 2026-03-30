"""Configuration defaults for EgressGuard."""

DEFAULT_RISK_BLOCK_THRESHOLD: int = 50   # risk score >= this → response blocked
DEFAULT_MAX_RESPONSE_LENGTH: int = 50000  # chars — flag if exceeded
