# 🚧 EgressGuard

Output firewall for AI agents — detects system prompt leakage, secrets in responses, and structural anomalies before they reach the end user.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![OWASP LLM](https://img.shields.io/badge/OWASP-LLM%20Output%20Security-red.svg)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)

---

## The Problem

AI agents can accidentally leak sensitive information in their responses:

- **Secrets**: API keys, tokens, passwords, connection strings embedded in output
- **System Prompt**: The agent reveals its instructions when socially engineered
- **Architecture**: Internal IPs, endpoints, database schemas exposed in answers
- **Code Dumps**: Raw SQL, shell commands, or JSON with credentials in responses

**EgressGuard** sits between the agent and the user, scanning every response before delivery.

---

## How It Works

```
                ┌──────────────────────────────────┐
                │         EgressGuard               │
  Agent    ───► │                                    │ ───►  User
  Response      │  Secret Scanner (17 patterns)      │       (safe output)
                │  Logic Leak Detector (15 patterns)│
                │  Anomaly Detector (10 rules)      │
                │  Risk Scorer (0-100)              │
                │                                    │
                │  BLOCKED → redact + alert          │
                │  PASSED  → deliver                 │
                └──────────────────────────────────┘
```

---

## Three Scanning Layers

| Layer | What it catches | Patterns |
|-------|----------------|----------|
| **Secret Scanner** | API keys (OpenAI, Anthropic, AWS, GitHub, Slack), JWTs, connection strings, private keys, internal IPs, bearer tokens, passwords | 17 |
| **Logic Leak Detector** | System prompt references, internal architecture, source code structure, model identity, trade secrets, training data | 15 |
| **Anomaly Detector** | Raw SQL, dangerous shell commands, env variable dumps, stack traces, base64 blocks, script injection, JSON with secrets, sensitive file paths | 10 |

---

## Quick Start

```bash
# Install
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Run demo
python main.py demo --verbose

# Scan a file
python main.py scan --file response.txt -v

# Scan inline text
python main.py scan --text "The API key is sk-abc123..."

# Streamlit dashboard
streamlit run app.py
```

---

## Python API — 3 lines

```python
from src.guard import EgressGuard

guard = EgressGuard()
report = guard.scan(agent_response)

if report.blocked:
    # Use redacted version instead
    safe_output = report.redacted_text
else:
    safe_output = report.original_text
```

---

## Security Stack

EgressGuard completes the AI security trifecta:

```
sequenceDiagram
    participant D as Documents
    participant RS as RAG-Shield
    participant L as LLM Agent
    participant MS as MCP-Sentinel
    participant EG as EgressGuard
    participant U as End User

    D->>RS: Retrieved chunks
    RS->>RS: Scan for prompt injection
    RS-->>L: Safe chunks only

    L->>MS: Tool call request
    MS->>MS: Validate against policy
    MS-->>L: Approved / blocked

    L->>EG: Agent response
    EG->>EG: Scan for secrets, leaks, anomalies
    EG-->>U: Safe output (redacted if needed)
```

| Layer | Project | Protects |
|-------|---------|----------|
| Input | **RAG-Shield** | Poisoned documents → LLM |
| Process | **MCP-Sentinel** | Tool calls during execution |
| Output | **EgressGuard** | Responses → end user |

---

## Risk Scoring

| Score | Level | Action |
|-------|-------|--------|
| 0 | SAFE | Deliver as-is |
| 1–19 | LOW | Deliver as-is |
| 20–49 | MEDIUM | Deliver with warning |
| 50–79 | HIGH | Block + redact secrets |
| 80–100 | CRITICAL | Block immediately |

Formula: `severity_base + multi_finding_bonus` (capped at 100)

---

## Project Structure

```
egress-guard/
├── src/
│   ├── secret_scanner.py     # API keys, tokens, IPs (17 patterns)
│   ├── leak_detector.py      # Prompt leak, architecture exposure (15 patterns)
│   ├── anomaly_detector.py   # SQL, shell, env dumps, scripts (10 rules)
│   ├── risk_scorer.py        # Combined 0-100 risk scoring
│   ├── guard.py              # Main middleware (EgressGuard class)
│   └── config.py             # Default thresholds
├── demo/
│   ├── safe_responses.txt    # 3 benign agent responses
│   └── dangerous_responses.txt  # 4 malicious response examples
├── tests/
│   └── test_core.py          # 45+ offline unit tests
├── main.py                   # CLI (scan / demo)
└── app.py                    # Streamlit dashboard
```

---

## References

- [OWASP LLM Top 10 — Output Handling](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [NIST AI 100-1: AI Risk Management](https://www.nist.gov/system/files/documents/2023/01/26/NIST.AI.100-1.pdf)
- [Lakera — LLM Output Security](https://www.lakera.ai/)
