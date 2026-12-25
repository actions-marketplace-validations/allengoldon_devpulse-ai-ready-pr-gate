#!/usr/bin/env python3
"""DevPulse AI-Ready PR Gate CLI (zero-dependency Python 3.9+ stdlib)."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from __init__ import __version__
from ai_readiness_check import run_ai_readiness_check
from dockerfile_check import run_dockerfile_check
from ecosystem import ECOSYSTEM_ATTRIBUTION
from headers_check import run_headers_check
from openapi_check import run_openapi_check
from reporter import render_markdown_summary, write_outputs
from secret_ssrf_check import scan_repository_security

VALID_FAIL_CATEGORIES = {"breaking", "headers", "secrets", "ssrf", "ai_readiness", "dockerfile"}


def _parse_bool(value: str) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def parse_fail_on(raw: str) -> Set[str]:
    """Parse --fail-on specification into canonical gate categories."""
    cleaned = raw.strip().lower()
    if not cleaned or cleaned in ("none", "off", "advisory"):
        return set()
    if cleaned == "strict":
        return set(VALID_FAIL_CATEGORIES)
    if cleaned == "default":
        return {"breaking", "headers", "secrets"}

    tokens: Set[str] = set()
    for part in cleaned.split(","):
        p = part.strip().replace("-", "_")
        if p in VALID_FAIL_CATEGORIES:
            tokens.add(p)
        elif p == "openapi":
            tokens.add("breaking")
        elif p == "security":
            tokens.update({"secrets", "ssrf"})
        elif p == "ai":
            tokens.add("ai_readiness")
        elif p in ("docker", "container"):
            tokens.add("dockerfile")
        elif p:
            raise ValueError(
                f"Unknown --fail-on token '{p}'. Allowed: none, default, strict, or comma-separated {sorted(VALID_FAIL_CATEGORIES)}."
            )
    return tokens


def evaluate_gate(
    fail_on: Set[str],
    openapi_res: Dict[str, Any],
    headers_res: Dict[str, Any],
    ai_res: Dict[str, Any],
    sec_res: Dict[str, Any],
    docker_res: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Return list of triggered gate failure reasons."""
    triggers: List[str] = []

    if "breaking" in fail_on and openapi_res.get("status") == "FAIL":
        triggers.append(f"OpenAPI breaking-change check failed ({openapi_res.get('breaking_count', 0)} breaking).")

    if "headers" in fail_on and headers_res.get("status") == "FAIL":
        triggers.append(
            f"Security headers grade {headers_res.get('grade')} below minimum {headers_res.get('min_grade')}."
        )

    if "ai_readiness" in fail_on and (ai_res.get("status") == "FAIL" or ai_res.get("status") == "WARN"):
        triggers.append(f"AI Readiness check {ai_res.get('status')} (score {ai_res.get('score')}/100).")

    sec_findings = sec_res.get("findings") or []
    if "secrets" in fail_on:
        secret_hits = [f for f in sec_findings if f.get("category") == "secret" and f.get("severity") in ("CRITICAL", "HIGH")]
        if secret_hits:
            triggers.append(f"Detected {len(secret_hits)} CRITICAL/HIGH hardcoded secret finding(s).")

    if "ssrf" in fail_on:
        ssrf_hits = [f for f in sec_findings if f.get("category") == "ssrf" and f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")]
        if ssrf_hits:
            triggers.append(f"Detected {len(ssrf_hits)} SSRF/TLS security risk finding(s).")

    if "dockerfile" in fail_on and docker_res:
        docker_hits = [f for f in (docker_res.get("findings") or []) if f.get("severity") in ("CRITICAL", "HIGH")]
        if docker_hits:
            triggers.append(f"Detected {len(docker_hits)} CRITICAL/HIGH Dockerfile supply-chain finding(s).")

    return triggers


def run_gate(args: argparse.Namespace) -> int:
    """Execute all 3 offline PR gate checks and write reports."""
    target_dir = Path(args.target_dir).resolve()
    fail_on = parse_fail_on(args.fail_on)

    baseline_path = Path(args.openapi_baseline).resolve() if args.openapi_baseline else None
    current_path = Path(args.openapi_current).resolve() if args.openapi_current else None
    headers_path = Path(args.headers_file).resolve() if args.headers_file else None
    llms_path = Path(args.llms_txt).resolve() if args.llms_txt else None
    robots_path = Path(args.robots_txt).resolve() if args.robots_txt else None

    openapi_res = run_openapi_check(target_dir, baseline_path, current_path)
    headers_res = run_headers_check(
        target_dir,
        headers_path=headers_path,
        min_grade=args.min_headers_grade,
        require_headers=_parse_bool(args.require_headers),
    )
    ai_res = run_ai_readiness_check(
        target_dir,
        llms_path=llms_path,
        robots_path=robots_path,
        require_ai_readiness=_parse_bool(args.require_ai_readiness),
    )
    sec_res = scan_repository_security(target_dir, enabled=_parse_bool(args.scan_secrets))
    docker_res = run_dockerfile_check(target_dir, enabled=_parse_bool(args.scan_dockerfile))

    triggers = evaluate_gate(fail_on, openapi_res, headers_res, ai_res, sec_res, docker_res)
    passed = len(triggers) == 0
    exit_code = 0 if passed else int(args.exit_code)

    statuses = {openapi_res["status"], headers_res["status"], ai_res["status"], sec_res["status"], docker_res["status"]}
    if not passed or "FAIL" in statuses:
        overall_status = "FAIL" if not passed else "WARN"
    elif "WARN" in statuses:
        overall_status = "WARN"
    else:
        overall_status = "PASS"

    report: Dict[str, Any] = {
        "schema": "DEVPULSE_AI_READY_PR_GATE_V1",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "gate": {
            "target_dir": str(target_dir),
            "fail_on": sorted(fail_on),
            "configured_exit_code": int(args.exit_code),
            "exit_code": exit_code,
            "passed": passed,
            "overall_status": overall_status,
            "triggers": triggers,
        },
        "checks": {
            "openapi": openapi_res,
            "headers": headers_res,
            "ai_readiness": ai_res,
            "security": sec_res,
            "dockerfile": docker_res,
        },
        "ecosystem_links": ECOSYSTEM_ATTRIBUTION,
    }

    markdown_text = render_markdown_summary(report)

    out_json = Path(args.out_json) if args.out_json else None
    out_md = Path(args.out_md) if args.out_md else None
    out_sarif = Path(args.out_sarif) if args.out_sarif else None

    step_summary_env = os.environ.get("GITHUB_STEP_SUMMARY")
    step_summary_path = (
        Path(step_summary_env)
        if (_parse_bool(args.write_step_summary) and step_summary_env)
        else None
    )
    github_output_env = os.environ.get("GITHUB_OUTPUT")
    github_output_path = Path(github_output_env) if github_output_env else None

    write_outputs(
        report=report,
        markdown_text=markdown_text,
        out_json=out_json,
        out_md=out_md,
        step_summary_path=step_summary_path,
        github_output_path=github_output_path,
        out_sarif=out_sarif,
    )

    print(
        f"[devpulse-ai-ready-pr-gate v{__version__}] status={overall_status} "
        f"openapi={openapi_res['status']}({openapi_res.get('breaking_count', 0)}) "
        f"headers={headers_res['status']}({headers_res.get('grade', 'N/A')}) "
        f"ai_readiness={ai_res['status']}({ai_res.get('score', 0)}/100) "
        f"security={sec_res['status']}({sec_res.get('findings_count', 0)}) "
        f"dockerfile={docker_res['status']}({docker_res.get('findings_count', 0)})"
    )
    if triggers:
        for reason in triggers:
            print(f"  GATE BLOCKED: {reason}", file=sys.stderr)

    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devpulse-ai-ready-pr-gate",
        description="Zero-dependency CI PR gate: OpenAPI breaking-change diff, CSP/Security Headers A+-F grader, AI Readiness (llms.txt/robots.txt) & secret/SSRF scan.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--target-dir", default=".", help="Repository or artifact directory to audit (default: .)")
    parser.add_argument("--openapi-baseline", default="", help="Path to baseline OpenAPI 3.x / Swagger 2.0 JSON file")
    parser.add_argument("--openapi-current", default="", help="Path to current OpenAPI 3.x / Swagger 2.0 JSON file")
    parser.add_argument("--headers-file", default="", help="Explicit path to _headers, vercel.json, or headers.txt")
    parser.add_argument("--min-headers-grade", default="B", help="Minimum passing header grade: A+, A, B, C, D, F (default: B)")
    parser.add_argument("--require-headers", default="false", help="Fail if no security headers config file is found (true/false)")
    parser.add_argument("--llms-txt", default="", help="Explicit path to llms.txt")
    parser.add_argument("--robots-txt", default="", help="Explicit path to robots.txt")
    parser.add_argument("--require-ai-readiness", default="false", help="Fail if llms.txt is missing or AI search bots are blocked (true/false)")
    parser.add_argument("--scan-secrets", default="true", help="Enable hardcoded secret & SSRF risk scan (true/false)")
    parser.add_argument("--scan-dockerfile", default="true", help="Enable offline Dockerfile & container supply-chain hygiene scan (true/false)")
    parser.add_argument(
        "--fail-on",
        default="breaking,headers,secrets",
        help="Comma-separated failure triggers (breaking,headers,secrets,ssrf,ai_readiness,dockerfile), or 'default', 'strict', 'none'",
    )
    parser.add_argument("--exit-code", type=int, default=1, help="Non-zero exit code when gate fails (default: 1)")
    parser.add_argument("--out-json", default="", help="Optional path to write structured JSON report")
    parser.add_argument("--out-md", default="", help="Optional path to write Markdown Step Summary report")
    parser.add_argument("--out-sarif", default="", help="Optional path to write OASIS SARIF 2.1.0 report for GitHub Code Scanning")
    parser.add_argument("--write-step-summary", default="true", help="Append Markdown summary to GITHUB_STEP_SUMMARY when set")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run_gate(args)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
