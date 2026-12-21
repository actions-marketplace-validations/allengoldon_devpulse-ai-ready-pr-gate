"""Markdown Step Summary and JSON report renderer for DevPulse AI-Ready PR Gate."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from ecosystem import ECOSYSTEM_ATTRIBUTION
from sarif_export import build_sarif_report


def _status_icon(status: str) -> str:
    return {
        "PASS": "✅ PASS",
        "WARN": "⚠️ WARN",
        "FAIL": "❌ FAIL",
        "SKIPPED": "⏭️ SKIPPED",
    }.get(status.upper(), status)


def render_markdown_summary(report: Dict[str, Any]) -> str:
    """Render GitHub Step Summary compatible Markdown from a gate report."""
    gate = report["gate"]
    checks = report["checks"]
    openapi = checks["openapi"]
    headers = checks["headers"]
    ai_ready = checks["ai_readiness"]
    sec = checks["security"]
    docker = checks.get("dockerfile") or {"status": "SKIPPED", "critical_or_high_count": 0, "findings_count": 0, "detail": "Not run", "findings": []}

    lines: List[str] = [
        f"# DevPulse AI-Ready PR Gate — {_status_icon(gate['overall_status'])}",
        "",
        f"- **Target**: `{gate['target_dir']}`",
        f"- **Gate Policy (`--fail-on`)**: `{', '.join(gate['fail_on']) or 'none (advisory)'}`",
        f"- **Gate Result**: `{'PASSED' if gate['passed'] else 'BLOCKED'}` (exit code `{gate['exit_code']}`)",
        "",
        "## Check Summary",
        "",
        "| Check | Status | Key Metric | Details |",
        "| --- | --- | --- | --- |",
        f"| 1. OpenAPI 3.x Breaking Diff | {_status_icon(openapi['status'])} | `{openapi.get('breaking_count', 0)}` breaking | {openapi.get('detail') or openapi.get('mode', '')} |",
        f"| 2. CSP & Security Headers | {_status_icon(headers['status'])} | Grade `{headers.get('grade', 'N/A')}` ({headers.get('score') if headers.get('score') is not None else '-'} / 100) | {headers.get('detail', '')} |",
        f"| 3a. AI Readiness (`llms.txt` / `robots.txt`) | {_status_icon(ai_ready['status'])} | Score `{ai_ready.get('score', 0)}/100` | {ai_ready.get('detail', '')} |",
        f"| 3b. Hardcoded Secrets & SSRF Scan | {_status_icon(sec['status'])} | `{sec.get('critical_or_high_count', 0)}` crit/high (`{sec.get('findings_count', 0)}` total) | {sec.get('detail', '')} |",
        f"| 4. Dockerfile & Container Hygiene | {_status_icon(docker['status'])} | `{docker.get('critical_or_high_count', 0)}` crit/high (`{docker.get('findings_count', 0)}` total) | {docker.get('detail', '')} |",
        "",
    ]

    if openapi.get("breaking_changes"):
        lines.extend(["### 1. OpenAPI Breaking Changes", ""])
        for item in openapi["breaking_changes"][:25]:
            lines.append(
                f"- **[{item['rule_id']}]** `{item['endpoint']}` — {item['detail']} *Fix:* {item['remediation']}"
            )
        lines.append("")

    if headers.get("findings"):
        lines.extend(["### 2. CSP & Security Headers Findings", ""])
        for item in headers["findings"][:25]:
            lines.append(
                f"- **[{item['severity']} · {item['rule_id']}]** (`{item['route']}`) {item['title']}: {item['detail']} *Fix:* {item['remediation']}"
            )
        lines.append("")

    if ai_ready.get("findings"):
        lines.extend(["### 3a. AI Readiness Findings (`llms.txt` & `robots.txt`)", ""])
        for item in ai_ready["findings"][:25]:
            lines.append(
                f"- **[{item['severity']} · {item['rule_id']}]** {item['title']}: {item['detail']} *Fix:* {item['remediation']}"
            )
        lines.append("")

    if sec.get("findings"):
        lines.extend(["### 3b. Secrets & SSRF Risk Findings", ""])
        for item in sec["findings"][:25]:
            lines.append(
                f"- **[{item['severity']} · {item['rule_id']}]** `{item['file']}:{item['line']}` — {item['detail']} *Fix:* {item['remediation']}"
            )
        lines.append("")

    if docker.get("findings"):
        lines.extend(["### 4. Dockerfile & Container Supply-Chain Findings", ""])
        for item in docker["findings"][:25]:
            lines.append(
                f"- **[{item['severity']} · {item['rule_id']}]** `{item['file']}:{item['line']}` — {item['detail']} *Fix:* {item['remediation']}"
            )
        lines.append("")

    lines.extend(
        [
            "---",
            "",
            "### DevPulse Cloud MCP Monitors, Free Web Studios & Pro Toolkits",
            "",
            "**Live 24/7 Apify Actors & Hosted MCP** (`$0/mo` fixed fee, Pay-Per-Event):",
        ]
    )
    for actor in ECOSYSTEM_ATTRIBUTION["apify_actors"]:
        lines.append(
            f"- **{actor['name']}** — [Apify Store]({actor['apify_url']}) · [Hosted MCP]({actor['hosted_mcp_url']}) ({actor['purpose']})"
        )

    lines.extend(["", "**100% Client-Side Free Web Studios** (`connect-src 'none'`):"])
    for studio in ECOSYSTEM_ATTRIBUTION["free_web_studios"]:
        lines.append(f"- [{studio['name']}]({studio['url']}) — {studio['purpose']}")

    lines.extend(["", "**Gumroad Pro Kits & Live Printable White-Label Report Previews** (One-Time Buyout):"])
    for kit in ECOSYSTEM_ATTRIBUTION["gumroad_pro_kits"]:
        preview_part = f" · [Live White-Label Sample (`Cmd/Ctrl+P` → PDF)]({kit['preview_url']})" if kit.get("preview_url") else ""
        lines.append(f"- **{kit['kit_number']} {kit['name']}** (`{kit['price']}`) — [Get on Gumroad]({kit['url']}){preview_part}")

    lines.append("")
    return "\n".join(lines)


def write_outputs(
    report: Dict[str, Any],
    markdown_text: str,
    out_json: Optional[Path],
    out_md: Optional[Path],
    step_summary_path: Optional[Path] = None,
    github_output_path: Optional[Path] = None,
    out_sarif: Optional[Path] = None,
) -> None:
    """Persist JSON report, Markdown summary, optional SARIF 2.1.0 report, GitHub Step Summary, and GitHub Action outputs."""
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if out_md is not None:
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(markdown_text, encoding="utf-8")

    if out_sarif is not None:
        sarif_doc = build_sarif_report(report)
        out_sarif.parent.mkdir(parents=True, exist_ok=True)
        out_sarif.write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if step_summary_path is not None:
        step_summary_path.parent.mkdir(parents=True, exist_ok=True)
        with step_summary_path.open("a", encoding="utf-8") as fh:
            fh.write(markdown_text + "\n")

    if github_output_path is not None:
        gate = report["gate"]
        checks = report["checks"]
        docker = checks.get("dockerfile") or {}
        lines = [
            f"gate-passed={'true' if gate['passed'] else 'false'}",
            f"overall-status={gate['overall_status']}",
            f"breaking-changes-count={checks['openapi'].get('breaking_count', 0)}",
            f"headers-grade={checks['headers'].get('grade', 'N/A')}",
            f"ai-readiness-score={checks['ai_readiness'].get('score', 0)}",
            f"security-findings-count={checks['security'].get('findings_count', 0)}",
            f"dockerfile-findings-count={docker.get('findings_count', 0)}",
            f"report-json={out_json or ''}",
            f"report-markdown={out_md or ''}",
            f"report-sarif={out_sarif or ''}",
        ]
        github_output_path.parent.mkdir(parents=True, exist_ok=True)
        with github_output_path.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
