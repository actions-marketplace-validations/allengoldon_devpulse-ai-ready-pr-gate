"""Offline hardcoded secret & SSRF risk scanner (stdlib only)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
}

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".sh",
    ".bash",
    ".zsh",
    ".rb",
    ".go",
    ".rs",
    ".java",
    ".php",
    ".html",
    ".xml",
    ".txt",
    ".md",
}

MAX_FILE_BYTES = 2 * 1024 * 1024

# Patterns are constructed cleanly without embedding literal fake credentials directly as raw tokens
SECRET_RULES: List[Tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "SEC-PRIVATE-KEY",
        "CRITICAL",
        "Embedded private key block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE " + r"KEY-----"),
        "Remove private key material from repository and load via CI secret manager.",
    ),
    (
        "SEC-AWS-KEY",
        "CRITICAL",
        "Hardcoded AWS Access Key ID",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Revoke key immediately and inject AWS credentials via OIDC / GitHub Secrets.",
    ),
    (
        "SEC-GITHUB-TOKEN",
        "CRITICAL",
        "Hardcoded GitHub Personal Access Token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
        "Revoke token and use ${{ secrets.GITHUB_TOKEN }} instead.",
    ),
    (
        "SEC-OPENAI-KEY",
        "CRITICAL",
        "Hardcoded OpenAI / API secret token",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{24,}\b"),
        "Move API token to environment variables or GitHub Actions Secrets.",
    ),
    (
        "SEC-GOOGLE-KEY",
        "HIGH",
        "Hardcoded Google API Key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
        "Move API key to secrets storage and restrict HTTP/IP referrers.",
    ),
    (
        "SEC-STRIPE-KEY",
        "CRITICAL",
        "Hardcoded Stripe live key",
        re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b"),
        "Rotate Stripe live key and read from secret environment variables.",
    ),
    (
        "SEC-APIFY-TOKEN",
        "CRITICAL",
        "Hardcoded Apify API token",
        re.compile(r"\bapify_api_[A-Za-z0-9]{24,}\b"),
        "Use ${APIFY_TOKEN} placeholder or GitHub Secrets instead of literal token.",
    ),
    (
        "SEC-SLACK-TOKEN",
        "HIGH",
        "Hardcoded Slack token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b"),
        "Revoke Slack token and load from secrets.",
    ),
    (
        "SEC-GENERIC-ASSIGNMENT",
        "HIGH",
        "Suspicious hardcoded credential assignment",
        re.compile(
            r"""(?i)\b(?:api_key|apikey|secret_key|client_secret|auth_token|access_token|private_key|db_password|password)\b\s*[:=]\s*["']([A-Za-z0-9_/+=-]{14,})["']"""
        ),
        "Replace literal secret assignment with an environment variable lookup.",
    ),
]

PLACEHOLDER_HINTS = (
    "your_",
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "dummy",
    "test_only",
    "sample",
    "<your",
    "${",
    "{{",
    "xxxx",
)

SSRF_RULES: List[Tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "SSRF-IMDS-URL",
        "CRITICAL",
        "Cloud Instance Metadata (IMDS) endpoint reference",
        re.compile(r"""(?:https?://)?(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)"""),
        "Block link-local/IMDS IP ranges in outbound HTTP clients via DNS-pinned IP validation.",
    ),
    (
        "SSRF-PRIVATE-URL-LITERAL",
        "MEDIUM",
        "Hardcoded loopback or RFC1918 private HTTP target",
        re.compile(r"""https?://(?:127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?"""),
        "Ensure internal URLs are not reachable from user-controlled fetch parameters.",
    ),
    (
        "SSRF-TLS-VERIFY-DISABLED",
        "HIGH",
        "TLS certificate verification disabled",
        re.compile(r"""(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|ssl\._create_unverified_context)"""),
        "Enable strict TLS certificate verification on all outbound HTTP/TLS connections.",
    ),
    (
        "SSRF-UNVALIDATED-FETCH",
        "MEDIUM",
        "Dynamic outbound HTTP call on unvalidated variable",
        re.compile(
            r"""(?:\brequests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|httpx\.(?:get|post)|fetch|axios\.(?:get|post))\s*\(\s*(?:url|target_url|endpoint|webhook_url|user_url|req\.(?:query|body|params)\.[a-zA-Z0-9_]+)\b"""
        ),
        "Validate URL scheme (HTTPS only), resolve DNS to public IPs, and reject RFC1918/loopback/IMDS ranges.",
    ),
]


def _is_test_path(rel_path: str) -> bool:
    lower = rel_path.lower()
    parts = Path(lower).parts
    return (
        "tests" in parts
        or "test" in parts
        or "__tests__" in parts
        or Path(lower).name.startswith("test_")
        or lower.endswith(("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts"))
    )


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:4096]


def _is_placeholder(matched_val: str) -> bool:
    low = matched_val.lower()
    return any(hint in low for hint in PLACEHOLDER_HINTS) or len(set(low)) <= 3


def scan_repository_security(target_dir: Path, enabled: bool = True) -> Dict[str, Any]:
    """Scan repository files offline for hardcoded secrets and SSRF/TLS anti-patterns."""
    if not enabled:
        return {
            "check": "secret_ssrf_scan",
            "status": "SKIPPED",
            "files_scanned": 0,
            "findings_count": 0,
            "critical_or_high_count": 0,
            "findings": [],
            "detail": "Secret & SSRF scan disabled via configuration.",
        }

    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    root = target_dir.resolve()

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.suffix.lower() not in TEXT_EXTENSIONS and path.name not in (".env", "Dockerfile"):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            raw_bytes = path.read_bytes()
        except OSError:
            continue
        if _is_binary(raw_bytes):
            continue

        files_scanned += 1
        rel_str = rel.as_posix()
        is_test = _is_test_path(rel_str)
        text = raw_bytes.decode("utf-8", errors="replace")

        for lineno, line in enumerate(text.splitlines(), start=1):
            if "devpulse-ignore" in line:
                continue
            # Ignore regex definition lines in scanner code itself
            if "re.compile(" in line:
                continue

            for rule_id, severity, title, pattern, remediation in SECRET_RULES:
                m = pattern.search(line)
                if not m:
                    continue
                captured = m.group(1) if m.lastindex else m.group(0)
                if _is_placeholder(captured):
                    continue
                eff_severity = "LOW" if is_test else severity
                findings.append(
                    {
                        "rule_id": rule_id,
                        "category": "secret",
                        "severity": eff_severity,
                        "file": rel_str,
                        "line": lineno,
                        "title": title,
                        "detail": f"Potential hardcoded secret matched in {rel_str}:{lineno} (redacted).",
                        "remediation": remediation,
                    }
                )

            for rule_id, severity, title, pattern, remediation in SSRF_RULES:
                m = pattern.search(line)
                if not m:
                    continue
                # Skip test files for SSRF heuristics to prevent noisy fixture alerts
                if is_test:
                    continue
                findings.append(
                    {
                        "rule_id": rule_id,
                        "category": "ssrf",
                        "severity": severity,
                        "file": rel_str,
                        "line": lineno,
                        "title": title,
                        "detail": f"{title} detected at {rel_str}:{lineno}.",
                        "remediation": remediation,
                    }
                )

    crit_high = sum(1 for f in findings if f["severity"] in ("CRITICAL", "HIGH"))
    status = "FAIL" if crit_high > 0 else ("WARN" if findings else "PASS")
    return {
        "check": "secret_ssrf_scan",
        "status": status,
        "files_scanned": files_scanned,
        "findings_count": len(findings),
        "critical_or_high_count": crit_high,
        "findings": findings,
        "detail": f"Scanned {files_scanned} file(s): {len(findings)} finding(s) ({crit_high} CRITICAL/HIGH).",
    }
