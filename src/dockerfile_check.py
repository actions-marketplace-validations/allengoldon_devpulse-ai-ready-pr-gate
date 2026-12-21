"""Offline Dockerfile & container supply-chain hygiene scanner (zero external deps)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".tox",
}

SENSITIVE_KEY_RE = re.compile(
    r"(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|JWT_SECRET|CLIENT_SECRET)",
    re.IGNORECASE,
)
PLACEHOLDER_RE = re.compile(
    r"(?:^\s*$|\$\{|\$[A-Z_]|YOUR_|EXAMPLE|PLACEHOLDER|CHANGEME|DUMMY|TEST_|REPLACE_ME|<[^>]+>)",
    re.IGNORECASE,
)
PIPE_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash)\b", re.IGNORECASE)
CHMOD_777_RE = re.compile(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b")


def _is_dockerfile(path: Path) -> bool:
    name = path.name
    lower = name.lower()
    if lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        return True
    return False


def _discover_dockerfiles(target_dir: Path, max_files: int = 50) -> List[Path]:
    found: List[Path] = []
    if not target_dir.is_dir():
        return found
    for p in sorted(target_dir.rglob("*")):
        if len(found) >= max_files:
            break
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file() and _is_dockerfile(p):
            found.append(p)
    return found


def _is_ignored(line: str, rule_id: str) -> bool:
    if "devpulse-ignore" not in line:
        return False
    m = re.search(r"devpulse-ignore\s*:\s*([A-Za-z0-9_,\-\s]+)", line)
    if not m:
        return True
    allowed = {tok.strip().upper() for tok in m.group(1).split(",") if tok.strip()}
    return rule_id.upper() in allowed


def audit_dockerfile_text(content: str, rel_file: str) -> List[Dict[str, Any]]:
    """Inspect a single Dockerfile's text and return structured findings."""
    findings: List[Dict[str, Any]] = []
    lines = content.splitlines()
    has_from = False
    final_user: str | None = None
    last_from_line = 1

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()

        if upper.startswith("FROM "):
            has_from = True
            last_from_line = idx
            parts = stripped.split()
            # Skip optional --platform=... flag
            img_token = ""
            for tok in parts[1:]:
                if tok.startswith("--"):
                    continue
                img_token = tok
                break
            if img_token and img_token.lower() != "scratch" and not img_token.startswith("$"):
                has_digest = "@sha256:" in img_token.lower()
                # Check tag part after last '/'
                tail = img_token.rsplit("/", 1)[-1]
                has_colon = ":" in tail
                tag = tail.split(":", 1)[1].lower() if has_colon else ""
                if not has_digest and (not has_colon or tag == "latest"):
                    rule_id = "DOCKER-UNPINNED-IMAGE"
                    if not _is_ignored(raw_line, rule_id):
                        findings.append(
                            {
                                "rule_id": rule_id,
                                "severity": "HIGH",
                                "category": "dockerfile",
                                "file": rel_file,
                                "line": idx,
                                "detail": f"Base image `{img_token}` is unpinned or uses mutable `:latest` tag.",
                                "remediation": "Pin an immutable version tag and/or `@sha256:<digest>` for reproducible builds.",
                            }
                        )

        elif upper.startswith("USER "):
            parts = stripped.split()
            if len(parts) >= 2:
                final_user = parts[1].split(":", 1)[0].strip().lower()

        elif upper.startswith("ADD "):
            parts = stripped.split()
            if any(p.lower().startswith(("http://", "https://")) for p in parts[1:]):
                rule_id = "DOCKER-ADD-REMOTE-URL"
                if not _is_ignored(raw_line, rule_id):
                    findings.append(
                        {
                            "rule_id": rule_id,
                            "severity": "MEDIUM",
                            "category": "dockerfile",
                            "file": rel_file,
                            "line": idx,
                            "detail": "Dockerfile uses `ADD` with a remote HTTP(S) URL without integrity verification.",
                            "remediation": "Use `curl -fsSL` with SHA-256 checksum verification in a `RUN` layer instead of `ADD <url>`.",
                        }
                    )

        elif upper.startswith(("ENV ", "ARG ")):
            rest = stripped[4:].strip()
            pairs = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s+)\s*([^\s]+)", rest)
            for k, v in pairs:
                cleaned_val = v.strip().strip("'\"")
                if SENSITIVE_KEY_RE.search(k) and not PLACEHOLDER_RE.search(cleaned_val) and len(cleaned_val) >= 6:
                    rule_id = "DOCKER-HARDCODED-SECRET"
                    if not _is_ignored(raw_line, rule_id):
                        findings.append(
                            {
                                "rule_id": rule_id,
                                "severity": "CRITICAL",
                                "category": "dockerfile",
                                "file": rel_file,
                                "line": idx,
                                "detail": f"Sensitive `{upper[:3]}` variable `{k}` embeds a hardcoded literal value in image layers.",
                                "remediation": "Inject secrets at runtime via environment/secret mounts (`--mount=type=secret`) rather than Dockerfile layers.",
                            }
                        )

        elif upper.startswith("RUN "):
            if PIPE_SHELL_RE.search(stripped):
                rule_id = "DOCKER-PIPE-TO-SHELL"
                if not _is_ignored(raw_line, rule_id):
                    findings.append(
                        {
                            "rule_id": rule_id,
                            "severity": "HIGH",
                            "category": "dockerfile",
                            "file": rel_file,
                            "line": idx,
                            "detail": "Unverified remote script piped directly into a shell (`curl|sh` or `wget|bash`).",
                            "remediation": "Download the artifact, verify its SHA-256 checksum, and then execute it explicitly.",
                        }
                    )
            if CHMOD_777_RE.search(stripped):
                rule_id = "DOCKER-CHMOD-777"
                if not _is_ignored(raw_line, rule_id):
                    findings.append(
                        {
                            "rule_id": rule_id,
                            "severity": "MEDIUM",
                            "category": "dockerfile",
                            "file": rel_file,
                            "line": idx,
                            "detail": "World-writable `chmod 777` permission inside container layer.",
                            "remediation": "Grant least-privilege permissions (e.g., `chmod 755` or `644`) owned by a non-root user.",
                        }
                    )

    if has_from and (final_user is None or final_user in ("root", "0")):
        rule_id = "DOCKER-ROOT-USER"
        if not any(_is_ignored(line, rule_id) for line in lines):
            findings.append(
                {
                    "rule_id": rule_id,
                    "severity": "MEDIUM",
                    "category": "dockerfile",
                    "file": rel_file,
                    "line": last_from_line,
                    "detail": "Container runs as `root` (missing non-root `USER` instruction in final build stage).",
                    "remediation": "Add a dedicated unprivileged user (`USER appuser` or numeric UID >= 1000) before `ENTRYPOINT`/`CMD`.",
                }
            )

    return findings


def run_dockerfile_check(target_dir: Path, enabled: bool = True) -> Dict[str, Any]:
    """Scan repository Dockerfiles for supply-chain and least-privilege container risks."""
    if not enabled:
        return {
            "status": "SKIPPED",
            "files_scanned": 0,
            "findings_count": 0,
            "critical_or_high_count": 0,
            "findings": [],
            "detail": "Dockerfile hygiene scan disabled.",
        }

    dockerfiles = _discover_dockerfiles(target_dir)
    if not dockerfiles:
        return {
            "status": "SKIPPED",
            "files_scanned": 0,
            "findings_count": 0,
            "critical_or_high_count": 0,
            "findings": [],
            "detail": "No Dockerfile found in target directory.",
        }

    all_findings: List[Dict[str, Any]] = []
    for df in dockerfiles:
        try:
            rel = str(df.relative_to(target_dir))
        except ValueError:
            rel = df.name
        content = df.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(audit_dockerfile_text(content, rel))

    crit_high = sum(1 for f in all_findings if f.get("severity") in ("CRITICAL", "HIGH"))
    if crit_high > 0:
        status = "FAIL"
    elif all_findings:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "status": status,
        "files_scanned": len(dockerfiles),
        "findings_count": len(all_findings),
        "critical_or_high_count": crit_high,
        "findings": all_findings,
        "detail": f"Scanned {len(dockerfiles)} Dockerfile(s): {crit_high} crit/high, {len(all_findings)} total finding(s).",
    }
