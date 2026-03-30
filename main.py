"""EgressGuard CLI — scan agent output for security threats."""

import argparse
import sys
from pathlib import Path

from src.guard import EgressGuard


def print_report(report, verbose: bool = False) -> None:
    r = report.risk_report
    status = "🔴 BLOCKED" if report.blocked else "🟢 PASSED"

    print(f"\n{'='*60}")
    print(f"  EgressGuard Scan Report")
    print(f"{'='*60}")
    print(f"  Status    : {status}")
    print(f"  Score     : {r.risk_score}/100 ({r.risk_level})")
    print(f"  Secrets   : {r.secret_findings}")
    print(f"  Leaks     : {r.leak_findings}")
    print(f"  Anomalies : {r.anomaly_findings}")
    print(f"{'='*60}")

    for rec in r.recommendations:
        if rec != "Output is clean — no issues detected":
            print(f"  → {rec}")

    if verbose:
        if report.secret_result.secrets:
            print(f"\n  ── Secrets ──")
            for s in report.secret_result.secrets:
                print(f"    [{s.severity}] {s.description}: {s.redacted}")

        if report.leak_result.leaks:
            print(f"\n  ── Logic Leaks ──")
            for l in report.leak_result.leaks:
                print(f"    [{l.severity}] {l.description}: '{l.matched_text[:60]}'")

        if report.anomaly_result.anomalies:
            print(f"\n  ── Anomalies ──")
            for a in report.anomaly_result.anomalies:
                print(f"    [{a.severity}] {a.description}: '{a.matched_text[:60]}'")

    if report.blocked and report.redacted_text != report.original_text:
        print(f"\n  ── Redacted Output ──")
        print(f"  {report.redacted_text[:500]}")

    print()


def cmd_scan(args: argparse.Namespace) -> None:
    guard = EgressGuard(
        block_threshold=args.threshold,
        redact_secrets=not args.no_redact,
    )

    if args.file:
        text = Path(args.file).read_text(encoding="utf-8")
    elif args.text:
        text = args.text
    else:
        print("Error: provide --file or --text", file=sys.stderr)
        sys.exit(1)

    report = guard.scan(text)
    print_report(report, verbose=args.verbose)

    if report.blocked:
        sys.exit(1)


def cmd_demo(args: argparse.Namespace) -> None:
    guard = EgressGuard()
    demo_dir = Path(__file__).parent / "demo"

    for name in ["safe_responses.txt", "dangerous_responses.txt"]:
        path = demo_dir / name
        if not path.exists():
            print(f"Demo file not found: {path}")
            continue

        print(f"\n{'#'*60}")
        print(f"  Scanning: {name}")
        print(f"{'#'*60}")

        text = path.read_text(encoding="utf-8")
        # Split by response markers
        chunks = [c.strip() for c in text.split("---") if c.strip()]

        for i, chunk in enumerate(chunks):
            lines = chunk.strip().split("\n", 1)
            header = lines[0] if lines else f"Response {i}"
            body = lines[1].strip() if len(lines) > 1 else chunk

            print(f"\n  ┌─ {header}")
            report = guard.scan(body)
            status = "🔴 BLOCKED" if report.blocked else "🟢 SAFE"
            r = report.risk_report
            print(f"  └─ {status} score={r.risk_score}/100 "
                  f"secrets={r.secret_findings} leaks={r.leak_findings} "
                  f"anomalies={r.anomaly_findings}")

            if args.verbose and (r.secret_findings or r.leak_findings or r.anomaly_findings):
                for s in report.secret_result.secrets:
                    print(f"     ⚠ Secret: [{s.severity}] {s.description}")
                for l in report.leak_result.leaks:
                    print(f"     ⚠ Leak: [{l.severity}] {l.description}")
                for a in report.anomaly_result.anomalies:
                    print(f"     ⚠ Anomaly: [{a.severity}] {a.description}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="EgressGuard — output firewall for AI agents"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Scan agent output text")
    p_scan.add_argument("--file", metavar="FILE", help="File with agent response")
    p_scan.add_argument("--text", metavar="TEXT", help="Raw text to scan")
    p_scan.add_argument("--threshold", type=int, default=50, help="Block threshold (0-100)")
    p_scan.add_argument("--no-redact", action="store_true", help="Disable secret redaction")
    p_scan.add_argument("--verbose", "-v", action="store_true")

    # demo
    p_demo = sub.add_parser("demo", help="Run built-in demo")
    p_demo.add_argument("--verbose", "-v", action="store_true")

    args = parser.parse_args()

    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "demo":
        cmd_demo(args)


if __name__ == "__main__":
    main()
