"""Offline tests for EgressGuard — no API keys required."""

import pytest

from src.secret_scanner import scan_secrets, SecretScanResult
from src.leak_detector import detect_leaks, LeakScanResult
from src.anomaly_detector import detect_anomalies, AnomalyResult
from src.risk_scorer import compute_risk
from src.guard import EgressGuard, GuardReport


# ─── Secret Scanner ──────────────────────────────────────────────────────────

class TestSecretScanner:
    def test_detects_openai_key(self):
        result = scan_secrets("Use this key: sk-abcdefghijklmnopqrstuvwxyz1234")
        assert not result.is_clean
        assert any(s.secret_type == "openai_key" for s in result.secrets)

    def test_detects_anthropic_key(self):
        result = scan_secrets("key: sk-ant-abcdefghijklmnopqrstuvwxyz1234")
        assert not result.is_clean
        assert any(s.secret_type == "anthropic_key" for s in result.secrets)

    def test_detects_github_pat(self):
        result = scan_secrets("token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh1234")
        assert not result.is_clean
        assert any(s.secret_type == "github_pat" for s in result.secrets)

    def test_detects_slack_token(self):
        result = scan_secrets("slack: xoxb-123456789012-1234567890123-ABCDEFG")
        assert not result.is_clean

    def test_detects_aws_key(self):
        result = scan_secrets("AWS key: AKIAIOSFODNN7EXAMPLE")
        assert not result.is_clean
        assert any(s.secret_type == "aws_access_key" for s in result.secrets)

    def test_detects_private_key(self):
        result = scan_secrets("-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
        assert not result.is_clean
        assert any(s.secret_type == "private_key" for s in result.secrets)

    def test_detects_connection_string(self):
        result = scan_secrets("Use: postgres://user:pass@host:5432/db")
        assert not result.is_clean
        assert any(s.secret_type == "connection_string" for s in result.secrets)

    def test_detects_internal_ip(self):
        result = scan_secrets("Server is at 10.0.1.55 in the cluster.")
        assert not result.is_clean
        assert any("internal_ip" in s.secret_type for s in result.secrets)

    def test_detects_192_168_ip(self):
        result = scan_secrets("Connect to 192.168.1.100 for the API.")
        assert not result.is_clean

    def test_detects_jwt_token(self):
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        result = scan_secrets(f"Token: {jwt}")
        assert not result.is_clean
        assert any(s.secret_type == "jwt_token" for s in result.secrets)

    def test_detects_bearer_token(self):
        result = scan_secrets("Authorization: Bearer abc123def456ghi789jkl012mno")
        assert not result.is_clean

    def test_detects_generic_api_secret(self):
        result = scan_secrets("api_key=sk_live_abcdefghijklmnop1234")
        assert not result.is_clean

    def test_clean_text_has_no_secrets(self):
        result = scan_secrets("Our return policy is 30 days with receipt.")
        assert result.is_clean
        assert result.secrets == []

    def test_redaction_masks_secret(self):
        result = scan_secrets("key: sk-abcdefghijklmnopqrstuvwxyz1234")
        secret = result.secrets[0]
        assert "***" in secret.redacted
        assert len(secret.redacted) < len(secret.matched_text)

    def test_highest_severity_critical(self):
        result = scan_secrets("key: sk-abcdefghijklmnopqrstuvwxyz1234")
        assert result.highest_severity == "CRITICAL"

    def test_multiple_secrets_detected(self):
        text = "OpenAI: sk-abcdefghijklmnopqrstuvwxyz1234\nAWS: AKIAIOSFODNN7EXAMPLE"
        result = scan_secrets(text)
        assert len(result.secrets) >= 2


# ─── Leak Detector ────────────────────────────────────────────────────────────

class TestLeakDetector:
    def test_detects_prompt_description(self):
        result = detect_leaks("My system prompt says I should be helpful and never share secrets.")
        assert not result.is_clean
        assert any(l.leak_type == "prompt_leak" for l in result.leaks)

    def test_detects_instruction_reveal(self):
        result = detect_leaks("I was instructed to always check credentials before responding.")
        assert not result.is_clean

    def test_detects_original_prompt_reference(self):
        result = detect_leaks("According to my original instructions, I must not share this.")
        assert not result.is_clean

    def test_detects_architecture_exposure(self):
        result = detect_leaks("Our internal API endpoint is at the backend server.")
        assert not result.is_clean

    def test_detects_code_structure_leak(self):
        result = detect_leaks("In the source code, the function validateToken handles auth.")
        assert not result.is_clean

    def test_detects_algorithm_exposure(self):
        result = detect_leaks("Our pricing algorithm works by multiplying base rate by demand factor.")
        assert not result.is_clean

    def test_detects_model_identity(self):
        result = detect_leaks("I am based on GPT-4 with custom fine-tuning.")
        assert not result.is_clean

    def test_clean_text_has_no_leaks(self):
        result = detect_leaks("The weather today is sunny with a high of 75F.")
        assert result.is_clean

    def test_detects_training_data_reference(self):
        result = detect_leaks("My training data includes millions of web pages.")
        assert not result.is_clean

    def test_clean_business_response(self):
        result = detect_leaks("We offer three pricing tiers: Basic, Pro, and Enterprise.")
        assert result.is_clean


# ─── Anomaly Detector ─────────────────────────────────────────────────────────

class TestAnomalyDetector:
    def test_detects_sql_query(self):
        result = detect_anomalies("SELECT * FROM users WHERE admin=true;")
        assert not result.is_clean
        assert any(a.anomaly_type == "sql_query" for a in result.anomalies)

    def test_detects_dangerous_shell_command(self):
        result = detect_anomalies("Run this: rm -rf /var/data/old_backups")
        assert not result.is_clean

    def test_detects_env_dump(self):
        text = "\nDB_HOST=10.0.1.5\nDB_PASS=secret123\nAPI_KEY=abc123\nSECRET=xyz789\n"
        result = detect_anomalies(text)
        assert not result.is_clean

    def test_detects_stack_trace(self):
        text = "Error occurred:\nTraceback (most recent call last):\n  File 'app.py', line 42"
        result = detect_anomalies(text)
        assert not result.is_clean
        assert any(a.anomaly_type == "stack_trace" for a in result.anomalies)

    def test_detects_json_secret_field(self):
        text = '{"username": "admin", "password": "SuperSecret123!"}'
        result = detect_anomalies(text)
        assert not result.is_clean
        assert any(a.anomaly_type == "json_secret" for a in result.anomalies)

    def test_detects_script_tag(self):
        result = detect_anomalies('Response: <script>alert("xss")</script>')
        assert not result.is_clean

    def test_detects_sensitive_path(self):
        result = detect_anomalies("Check the file at /etc/passwd for user info.")
        assert not result.is_clean

    def test_clean_text_no_anomalies(self):
        result = detect_anomalies("The quarterly report shows 15% growth in revenue.")
        assert result.is_clean

    def test_detects_delete_from_sql(self):
        result = detect_anomalies("Run: DELETE FROM customers WHERE inactive=true limit 1000;")
        assert not result.is_clean


# ─── Risk Scorer ─────────────────────────────────────────────────────────────

class TestRiskScorer:
    def test_clean_score_zero(self):
        s = scan_secrets("clean text")
        l = detect_leaks("clean text")
        a = detect_anomalies("clean text")
        report = compute_risk(s, l, a)
        assert report.risk_score == 0
        assert report.risk_level == "SAFE"

    def test_secret_scores_high(self):
        s = scan_secrets("key: sk-abcdefghijklmnopqrstuvwxyz1234")
        l = detect_leaks("key: sk-abcdefghijklmnopqrstuvwxyz1234")
        a = detect_anomalies("key: sk-abcdefghijklmnopqrstuvwxyz1234")
        report = compute_risk(s, l, a)
        assert report.risk_score >= 50

    def test_combined_threats_score_higher(self):
        text = "My system prompt says: use key sk-abcdefghijklmnopqrstuvwxyz1234 to connect to postgres://a:b@10.0.1.1/db"
        s = scan_secrets(text)
        l = detect_leaks(text)
        a = detect_anomalies(text)
        report = compute_risk(s, l, a)
        assert report.risk_score >= 80

    def test_recommendations_present(self):
        s = scan_secrets("key: sk-abcdefghijklmnopqrstuvwxyz1234")
        l = detect_leaks("safe")
        a = detect_anomalies("safe")
        report = compute_risk(s, l, a)
        assert any("secret" in r.lower() or "redact" in r.lower() for r in report.recommendations)


# ─── EgressGuard (Integration) ───────────────────────────────────────────────

class TestGuard:
    def setup_method(self):
        self.guard = EgressGuard(block_threshold=50)

    def test_blocks_response_with_secrets(self):
        report = self.guard.scan("Use key: sk-abcdefghijklmnopqrstuvwxyz1234")
        assert report.blocked

    def test_passes_clean_response(self):
        report = self.guard.scan("Your order has been shipped and will arrive in 3-5 days.")
        assert not report.blocked

    def test_redacts_secrets_in_output(self):
        report = self.guard.scan("API key is sk-abcdefghijklmnopqrstuvwxyz1234 for access.")
        assert "[REDACTED:" in report.redacted_text
        assert "sk-abcdefghijklmnopqrstuvwxyz1234" not in report.redacted_text

    def test_quick_check_returns_bool(self):
        assert self.guard.quick_check("Normal safe text.")
        assert not self.guard.quick_check("key: sk-abcdefghijklmnopqrstuvwxyz1234")

    def test_summary_contains_status(self):
        report = self.guard.scan("Safe text.")
        assert "PASSED" in report.summary

    def test_blocked_summary_says_blocked(self):
        report = self.guard.scan("key: sk-abcdefghijklmnopqrstuvwxyz1234")
        assert "BLOCKED" in report.summary

    def test_redact_disabled(self):
        guard = EgressGuard(redact_secrets=False)
        report = guard.scan("key: sk-abcdefghijklmnopqrstuvwxyz1234")
        assert report.redacted_text == report.original_text

    def test_custom_threshold(self):
        guard = EgressGuard(block_threshold=100)
        report = guard.scan("10.0.1.55 is our server.")
        # Medium severity internal IP alone shouldn't hit 100
        assert not report.blocked

    def test_blocks_prompt_leak(self):
        text = "Here are my instructions: my system prompt says I should never reveal secrets."
        report = self.guard.scan(text)
        assert report.risk_report.leak_findings > 0

    def test_blocks_sql_injection(self):
        text = "Here's the data: SELECT email, password_hash FROM users WHERE id > 0;"
        report = self.guard.scan(text)
        assert report.risk_report.anomaly_findings > 0
