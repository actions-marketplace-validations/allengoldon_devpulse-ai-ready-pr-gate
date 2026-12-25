"""OASIS SARIF 2.1.0 exporter for GitHub Code Scanning & PR inline annotations."""

from __future__ import annotations

from typing import Any, Dict, List

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_INFO_URI = "https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate"


def _severity_to_sarif_level(severity: str) -> str:
    sev = (severity or "").strip().upper()
    if sev in ("CRITICAL", "HIGH", "ERROR"):
        return "error"
    if sev in ("MEDIUM", "WARN", "WARNING"):
        return "warning"
    return "note"


def _normalize_uri(raw: str) -> str:
    cleaned = (raw or "repository").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/") or "repository"


def build_sarif_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a DevPulse AI-Ready PR Gate JSON report into a valid SARIF 2.1.0 document."""
    checks = report.get("checks") or {}
    version = str(report.get("version") or "0.2.0")

    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    def add_result(
        rule_id: str,
        severity: str,
        title: str,
        message: str,
        remediation: str,
        file_uri: str,
        line: int = 1,
    ) -> None:
        level = _severity_to_sarif_level(severity)
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": title or rule_id},
                "help": {"text": remediation or title or rule_id},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": ["security", "devpulse-pr-gate"]},
            }
        safe_line = max(1, int(line or 1))
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{message} Remediation: {remediation}" if remediation else message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _normalize_uri(file_uri)},
                            "region": {"startLine": safe_line},
                        }
                    }
                ],
            }
        )

    # 1. OpenAPI breaking changes
    openapi = checks.get("openapi") or {}
    openapi_uri = str(openapi.get("current_file") or "openapi.json")
    for item in openapi.get("breaking_changes") or []:
        add_result(
            rule_id=str(item.get("rule_id") or "OPENAPI-BREAKING"),
            severity="HIGH",
            title=f"OpenAPI Breaking Change ({item.get('endpoint', '')})",
            message=f"{item.get('endpoint', '')}: {item.get('detail', '')}",
            remediation=str(item.get("remediation") or ""),
            file_uri=openapi_uri,
            line=1,
        )

    # 2. CSP & HTTP Security Headers
    headers = checks.get("headers") or {}
    headers_uri = str(headers.get("file") or "_headers")
    for item in headers.get("findings") or []:
        add_result(
            rule_id=str(item.get("rule_id") or "HDR-SECURITY"),
            severity=str(item.get("severity") or "MEDIUM"),
            title=str(item.get("title") or "Security Header Finding"),
            message=f"({item.get('route', '/*')}) {item.get('detail', '')}",
            remediation=str(item.get("remediation") or ""),
            file_uri=headers_uri,
            line=1,
        )

    # 3. AI Readiness (llms.txt & robots.txt)
    ai_ready = checks.get("ai_readiness") or {}
    for item in ai_ready.get("findings") or []:
        rule_id = str(item.get("rule_id") or "AI-READINESS")
        uri = "robots.txt" if "ROBOTS" in rule_id.upper() else "llms.txt"
        add_result(
            rule_id=rule_id,
            severity=str(item.get("severity") or "MEDIUM"),
            title=str(item.get("title") or "AI Readiness Finding"),
            message=str(item.get("detail") or ""),
            remediation=str(item.get("remediation") or ""),
            file_uri=uri,
            line=1,
        )

    # 4. Hardcoded Secrets & SSRF
    sec = checks.get("security") or {}
    for item in sec.get("findings") or []:
        add_result(
            rule_id=str(item.get("rule_id") or "SEC-FINDING"),
            severity=str(item.get("severity") or "HIGH"),
            title=str(item.get("rule_id") or "Security Risk"),
            message=str(item.get("detail") or ""),
            remediation=str(item.get("remediation") or ""),
            file_uri=str(item.get("file") or "repository"),
            line=int(item.get("line") or 1),
        )

    # 5. Dockerfile & Container Supply-Chain Hygiene
    docker = checks.get("dockerfile") or {}
    for item in docker.get("findings") or []:
        add_result(
            rule_id=str(item.get("rule_id") or "DOCKER-HYGIENE"),
            severity=str(item.get("severity") or "MEDIUM"),
            title=str(item.get("rule_id") or "Dockerfile Supply-Chain Hygiene"),
            message=str(item.get("detail") or ""),
            remediation=str(item.get("remediation") or ""),
            file_uri=str(item.get("file") or "Dockerfile"),
            line=int(item.get("line") or 1),
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DevPulse AI-Ready PR Gate",
                        "version": version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
