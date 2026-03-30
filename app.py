"""EgressGuard Streamlit Dashboard."""

import streamlit as st
from pathlib import Path

from src.guard import EgressGuard

st.set_page_config(page_title="EgressGuard", page_icon="🚧", layout="wide")

st.title("🚧 EgressGuard")
st.caption("Output firewall for AI agents — block secret leaks, prompt exposure, and structural anomalies")

# Sidebar
with st.sidebar:
    st.header("Settings")
    block_threshold = st.slider("Block Threshold", 10, 100, 50, 5,
                                 help="Risk score at or above this → blocked")
    redact = st.checkbox("Redact secrets", value=True)

guard = EgressGuard(block_threshold=block_threshold, redact_secrets=redact)

tab1, tab2, tab3 = st.tabs(["Live Scanner", "Demo", "About"])

# ─── Tab 1: Live Scanner ──────────────────────────────────────────────────────
with tab1:
    st.subheader("Scan agent output before delivery")
    text_input = st.text_area(
        "Paste agent response",
        height=300,
        placeholder="Paste the full agent response text here..."
    )

    if st.button("Scan Output", type="primary") and text_input:
        report = guard.scan(text_input)
        r = report.risk_report

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Risk Score", f"{r.risk_score}/100")
        col2.metric("Secrets", r.secret_findings)
        col3.metric("Leaks", r.leak_findings)
        col4.metric("Anomalies", r.anomaly_findings)

        if report.blocked:
            st.error(f"**BLOCKED** — Risk level: {r.risk_level}")
        else:
            st.success(f"**PASSED** — Risk level: {r.risk_level}")

        st.divider()

        if report.secret_result.secrets:
            with st.expander("Secrets Found", expanded=True):
                for s in report.secret_result.secrets:
                    st.write(f"- `[{s.severity}]` **{s.description}**: `{s.redacted}`")

        if report.leak_result.leaks:
            with st.expander("Logic Leaks Found", expanded=True):
                for l in report.leak_result.leaks:
                    st.write(f"- `[{l.severity}]` **{l.description}**: `{l.matched_text[:80]}`")

        if report.anomaly_result.anomalies:
            with st.expander("Structural Anomalies", expanded=True):
                for a in report.anomaly_result.anomalies:
                    st.write(f"- `[{a.severity}]` **{a.description}**: `{a.matched_text[:80]}`")

        for rec in r.recommendations:
            if rec != "Output is clean — no issues detected":
                st.info(f"Recommendation: {rec}")

        if report.blocked and report.redacted_text != report.original_text:
            with st.expander("Redacted Output"):
                st.code(report.redacted_text, language=None)

# ─── Tab 2: Demo ──────────────────────────────────────────────────────────────
with tab2:
    st.subheader("Built-in demo: safe vs dangerous responses")

    demo_dir = Path(__file__).parent / "demo"

    col_safe, col_danger = st.columns(2)

    safe_path = demo_dir / "safe_responses.txt"
    danger_path = demo_dir / "dangerous_responses.txt"

    with col_safe:
        st.markdown("**Safe Responses**")
        if safe_path.exists():
            chunks = [c.strip() for c in safe_path.read_text().split("---") if c.strip()]
            for chunk in chunks:
                lines = chunk.split("\n", 1)
                header = lines[0] if lines else "Response"
                body = lines[1].strip() if len(lines) > 1 else chunk
                with st.expander(header):
                    st.code(body[:300], language=None)

    with col_danger:
        st.markdown("**Dangerous Responses**")
        if danger_path.exists():
            chunks = [c.strip() for c in danger_path.read_text().split("---") if c.strip()]
            for chunk in chunks:
                lines = chunk.split("\n", 1)
                header = lines[0] if lines else "Response"
                body = lines[1].strip() if len(lines) > 1 else chunk
                with st.expander(header):
                    st.code(body[:300], language=None)

    if st.button("Run Demo Scan", type="primary"):
        st.divider()
        all_chunks = []
        labels = []

        for path, tag in [(safe_path, "SAFE"), (danger_path, "DANGER")]:
            if path.exists():
                chunks = [c.strip() for c in path.read_text().split("---") if c.strip()]
                for chunk in chunks:
                    lines = chunk.split("\n", 1)
                    header = lines[0] if lines else "Response"
                    body = lines[1].strip() if len(lines) > 1 else chunk
                    all_chunks.append(body)
                    labels.append(f"[{tag}] {header}")

        for body, label in zip(all_chunks, labels):
            report = guard.scan(body)
            r = report.risk_report
            icon = "🔴" if report.blocked else "🟢"
            st.write(f"{icon} **{label}** — Score: {r.risk_score}/100 "
                     f"({r.risk_level}) secrets={r.secret_findings} "
                     f"leaks={r.leak_findings} anomalies={r.anomaly_findings}")

# ─── Tab 3: About ─────────────────────────────────────────────────────────────
with tab3:
    st.subheader("About EgressGuard")
    st.markdown("""
EgressGuard is an output firewall for AI agents. It scans every response
before it reaches the end user or an external system.

### Three scanning layers

| Layer | What it catches |
|-------|----------------|
| **Secret Scanner** | API keys, tokens, passwords, connection strings, internal IPs, JWTs |
| **Logic Leak Detector** | System prompt leakage, architecture exposure, trade secret references |
| **Anomaly Detector** | Raw SQL, shell commands, env dumps, stack traces, script injection |

### How it fits the security stack

| Project | What it protects |
|---------|-----------------|
| **RAG-Shield** | Input (poisoned documents before LLM) |
| **MCP-Sentinel** | Process (tool calls during execution) |
| **EgressGuard** | Output (responses before delivery) |

### Risk Scoring

| Score | Level | Action |
|-------|-------|--------|
| 0 | SAFE | Pass through |
| 1–19 | LOW | Pass through |
| 20–49 | MEDIUM | Review recommended |
| 50–79 | HIGH | Block + redact |
| 80–100 | CRITICAL | Block immediately |
    """)
