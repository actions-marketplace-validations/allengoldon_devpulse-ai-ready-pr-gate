"""Offline CSP & HTTP Security Headers (_headers / vercel.json / headers.txt) A+-F grader."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

GRADE_ORDER = ("A+", "A", "B", "C", "D", "F")
GRADE_RANK = {grade: idx for idx, grade in enumerate(GRADE_ORDER)}


def grade_meets_minimum(grade: str, minimum: str) -> bool:
    """Return True if grade is equal to or better than minimum (e.g. A+ >= B)."""
    g = grade.strip().upper()
    m = minimum.strip().upper()
    if g not in GRADE_RANK or m not in GRADE_RANK:
        return False
    return GRADE_RANK[g] <= GRADE_RANK[m]


def _score_to_grade(score: int, critical_csp_flaw: bool) -> str:
    if critical_csp_flaw and score >= 85:
        return "B"
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def parse_headers_file(path: Path) -> Tuple[List[Dict[str, Any]], str, Optional[str]]:
    """Parse _headers, vercel.json, or headers.txt into route -> header dict blocks."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [], "unknown", f"Failed to read {path}: {exc}"

    name = path.name.lower()
    if name == "vercel.json" or path.suffix.lower() == ".json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            return [], "vercel.json", f"Invalid JSON in {path}: {exc}"
        if not isinstance(data, dict):
            return [], "vercel.json", f"Expected JSON object in {path}."
        raw_rules = data.get("headers") or []
        if not isinstance(raw_rules, list):
            return [], "vercel.json", f"Expected 'headers' array in {path}."
        blocks: List[Dict[str, Any]] = []
        for idx, rule in enumerate(raw_rules):
            if not isinstance(rule, dict):
                continue
            source = str(rule.get("source") or f"rule[{idx}]")
            hdr_map: Dict[str, str] = {}
            for item in rule.get("headers") or []:
                if isinstance(item, dict) and item.get("key") is not None:
                    hdr_map[str(item["key"]).strip().lower()] = str(item.get("value") or "").strip()
            if hdr_map:
                blocks.append({"route": source, "headers": hdr_map})
        if not blocks:
            return [], "vercel.json", f"No header rules found in {path}."
        return blocks, "vercel.json", None

    # _headers or headers.txt line-based parsing
    fmt = "_headers" if name == "_headers" else "headers.txt"
    blocks = []
    current_route = "/*"
    current_headers: Dict[str, str] = {}

    for raw_line in raw.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.upper().startswith("HTTP/"):
            continue
        is_indented = raw_line[:1].isspace()
        if not is_indented and ":" not in stripped and (
            stripped.startswith("/") or stripped.startswith("http://") or stripped.startswith("https://")
        ):
            if current_headers:
                blocks.append({"route": current_route, "headers": current_headers})
                current_headers = {}
            current_route = stripped
            continue

        if ":" in stripped:
            key, val = stripped.split(":", 1)
            k = key.strip().lower()
            v = val.strip()
            if k in current_headers:
                # Merge duplicate CSP or comma-join other multi-headers
                if k == "content-security-policy":
                    current_headers[k] = f"{current_headers[k]}; {v}"
                else:
                    current_headers[k] = f"{current_headers[k]}, {v}"
            else:
                current_headers[k] = v

    if current_headers:
        blocks.append({"route": current_route, "headers": current_headers})

    if not blocks:
        return [], fmt, f"No HTTP headers found in {path}."
    return blocks, fmt, None


def _parse_csp_directives(csp: str) -> Dict[str, List[str]]:
    directives: Dict[str, List[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = [t.lower() for t in tokens[1:]]
    return directives


def grade_header_block(route: str, headers: Dict[str, str]) -> Dict[str, Any]:
    """Grade a single route's HTTP security headers from A+ to F (0-100 scale)."""
    score = 0
    findings: List[Dict[str, Any]] = []
    critical_csp_flaw = False

    def add_finding(rule_id: str, severity: str, title: str, detail: str, remediation: str) -> None:
        findings.append(
            {
                "rule_id": rule_id,
                "severity": severity,
                "route": route,
                "title": title,
                "detail": detail,
                "remediation": remediation,
            }
        )

    # 1. Content-Security-Policy (35 pts max)
    csp = headers.get("content-security-policy", "")
    if not csp:
        critical_csp_flaw = True
        add_finding(
            "HDR-CSP-MISSING",
            "HIGH",
            "Missing Content-Security-Policy",
            f"Route '{route}' has no Content-Security-Policy header.",
            "Add a strict CSP such as: default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'.",
        )
    else:
        directives = _parse_csp_directives(csp)
        csp_pts = 15
        default_src = directives.get("default-src", [])
        script_src = directives.get("script-src", default_src)
        object_src = directives.get("object-src", default_src)
        base_uri = directives.get("base-uri", [])
        frame_ancestors = directives.get("frame-ancestors", [])

        if "'none'" in default_src or "'self'" in default_src:
            csp_pts += 5
        elif "*" in default_src or "http:" in default_src:
            critical_csp_flaw = True
            add_finding(
                "HDR-CSP-WILDCARD-DEFAULT",
                "HIGH",
                "Overly broad CSP default-src",
                f"default-src in '{route}' allows wildcard or insecure http:.",
                "Restrict default-src to 'none' or 'self'.",
            )

        if "'unsafe-inline'" in script_src or "'unsafe-eval'" in script_src:
            critical_csp_flaw = True
            csp_pts -= 12
            add_finding(
                "HDR-CSP-UNSAFE-SCRIPT",
                "HIGH",
                "Unsafe directive in script-src",
                f"script-src in '{route}' includes 'unsafe-inline' or 'unsafe-eval', weakening XSS protection.",
                "Remove 'unsafe-inline' and 'unsafe-eval'; use external scripts with nonces/hashes.",
            )
        elif "*" in script_src or "http:" in script_src:
            critical_csp_flaw = True
            csp_pts -= 10
            add_finding(
                "HDR-CSP-WILDCARD-SCRIPT",
                "HIGH",
                "Wildcard or HTTP in script-src",
                f"script-src in '{route}' allows wildcard '*' or unencrypted 'http:'.",
                "Pin script-src to 'self' and explicit HTTPS origins.",
            )
        else:
            csp_pts += 5

        if "'none'" in object_src:
            csp_pts += 4
        else:
            add_finding(
                "HDR-CSP-OBJECT-SRC",
                "LOW",
                "Missing object-src 'none'",
                f"Route '{route}' does not explicitly block plugins with object-src 'none'.",
                "Add object-src 'none' (or default-src 'none').",
            )

        if "'self'" in base_uri or "'none'" in base_uri:
            csp_pts += 3
        else:
            add_finding(
                "HDR-CSP-BASE-URI",
                "LOW",
                "Missing base-uri restriction",
                f"Route '{route}' lacks base-uri 'self' or 'none'.",
                "Add base-uri 'self' to prevent base-tag hijacking.",
            )

        if "'none'" in frame_ancestors or "'self'" in frame_ancestors:
            csp_pts += 3
        score += max(0, min(35, csp_pts))

    # 2. Strict-Transport-Security (15 pts)
    hsts = headers.get("strict-transport-security", "")
    if not hsts:
        add_finding(
            "HDR-HSTS-MISSING",
            "MEDIUM",
            "Missing Strict-Transport-Security",
            f"Route '{route}' omits HSTS.",
            "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        )
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        max_age = int(m.group(1)) if m else 0
        if max_age >= 31536000:
            score += 12
            if "includesubdomains" in hsts.lower():
                score += 3
        elif max_age > 0:
            score += 6
            add_finding(
                "HDR-HSTS-SHORT",
                "LOW",
                "Short HSTS max-age",
                f"HSTS max-age={max_age} is below 31536000 (1 year).",
                "Increase max-age to at least 31536000; includeSubDomains.",
            )
        else:
            add_finding(
                "HDR-HSTS-ZERO",
                "MEDIUM",
                "HSTS max-age is 0 or invalid",
                f"HSTS header '{hsts}' disables HTTPS pinning.",
                "Set max-age=31536000; includeSubDomains.",
            )

    # 3. X-Content-Type-Options (10 pts)
    xcto = headers.get("x-content-type-options", "").lower()
    if xcto == "nosniff":
        score += 10
    else:
        add_finding(
            "HDR-XCTO-MISSING",
            "MEDIUM",
            "Missing X-Content-Type-Options: nosniff",
            f"Route '{route}' does not set X-Content-Type-Options: nosniff.",
            "Add: X-Content-Type-Options: nosniff",
        )

    # 4. Clickjacking protection: X-Frame-Options or CSP frame-ancestors (12 pts)
    xfo = headers.get("x-frame-options", "").upper()
    has_frame_ancestors = bool(csp and "frame-ancestors" in _parse_csp_directives(csp))
    if xfo in ("DENY", "SAMEORIGIN") or has_frame_ancestors:
        score += 12 if (xfo in ("DENY", "SAMEORIGIN") and has_frame_ancestors) else 10
    else:
        add_finding(
            "HDR-XFO-MISSING",
            "MEDIUM",
            "Missing Clickjacking Protection",
            f"Route '{route}' lacks X-Frame-Options (DENY/SAMEORIGIN) and CSP frame-ancestors.",
            "Add X-Frame-Options: DENY and CSP frame-ancestors 'none'.",
        )

    # 5. Referrer-Policy (10 pts)
    rp = headers.get("referrer-policy", "").lower()
    strong_rp = {"no-referrer", "strict-origin-when-cross-origin", "same-origin", "strict-origin", "no-referrer-when-downgrade"}
    if any(tok.strip() in strong_rp for tok in rp.split(",")):
        score += 10
    else:
        add_finding(
            "HDR-RP-MISSING",
            "LOW",
            "Missing or weak Referrer-Policy",
            f"Route '{route}' omits a strong Referrer-Policy.",
            "Add: Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).",
        )

    # 6. Permissions-Policy (10 pts)
    pp = headers.get("permissions-policy", "")
    if pp:
        score += 10
    else:
        add_finding(
            "HDR-PP-MISSING",
            "LOW",
            "Missing Permissions-Policy",
            f"Route '{route}' omits Permissions-Policy.",
            "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
        )

    # 7. Cross-Origin-Opener-Policy / Cross-Origin-Resource-Policy (8 pts)
    coop = headers.get("cross-origin-opener-policy", "").lower()
    corp = headers.get("cross-origin-resource-policy", "").lower()
    if coop in ("same-origin", "same-origin-allow-popups"):
        score += 4
    if corp in ("same-origin", "same-site", "cross-origin"):
        score += 4

    # Penalties for leaky or risky headers
    if "x-powered-by" in headers:
        score = max(0, score - 5)
        add_finding(
            "HDR-LEAK-POWERED-BY",
            "LOW",
            "Server stack leaked via X-Powered-By",
            f"Route '{route}' exposes X-Powered-By: {headers['x-powered-by']}.",
            "Remove X-Powered-By header in framework/proxy configuration.",
        )
    if headers.get("access-control-allow-origin", "") == "*" and headers.get("access-control-allow-credentials", "").lower() == "true":
        score = max(0, score - 15)
        add_finding(
            "HDR-CORS-WILDCARD-CREDS",
            "HIGH",
            "Dangerous CORS configuration",
            f"Route '{route}' pairs Access-Control-Allow-Origin: * with Allow-Credentials: true.",
            "Restrict Access-Control-Allow-Origin to trusted explicit origins.",
        )

    score = max(0, min(100, score))
    grade = _score_to_grade(score, critical_csp_flaw)
    return {
        "route": route,
        "score": score,
        "grade": grade,
        "critical_csp_flaw": critical_csp_flaw,
        "headers_present": sorted(headers.keys()),
        "findings": findings,
    }


def run_headers_check(
    target_dir: Path,
    headers_path: Optional[Path] = None,
    min_grade: str = "B",
    require_headers: bool = False,
) -> Dict[str, Any]:
    """Discover and grade _headers / vercel.json / headers.txt in target_dir."""
    chosen = headers_path
    if chosen is None:
        for rel in (
            "_headers",
            "vercel.json",
            "headers.txt",
            "public/_headers",
            "site/_headers",
            "dist/_headers",
            "examples/_headers",
        ):
            candidate = target_dir / rel
            if candidate.is_file():
                chosen = candidate
                break

    if chosen is None:
        status = "FAIL" if require_headers else "SKIPPED"
        return {
            "check": "security_headers_grader",
            "status": status,
            "file": None,
            "format": None,
            "grade": "N/A",
            "score": None,
            "min_grade": min_grade,
            "routes": [],
            "findings": (
                [
                    {
                        "rule_id": "HDR-CONFIG-NOT-FOUND",
                        "severity": "HIGH",
                        "route": "*",
                        "title": "No security headers configuration found",
                        "detail": "Expected _headers, vercel.json, or headers.txt in repository.",
                        "remediation": "Add a _headers or vercel.json file using DevPulse CSP & Security Headers Studio.",
                    }
                ]
                if require_headers
                else []
            ),
            "detail": "No _headers, vercel.json, or headers.txt discovered.",
        }

    blocks, fmt, err = parse_headers_file(chosen)
    if err:
        return {
            "check": "security_headers_grader",
            "status": "FAIL",
            "file": str(chosen),
            "format": fmt,
            "grade": "F",
            "score": 0,
            "min_grade": min_grade,
            "routes": [],
            "findings": [
                {
                    "rule_id": "HDR-PARSE-ERROR",
                    "severity": "HIGH",
                    "route": "*",
                    "title": "Malformed security headers file",
                    "detail": err,
                    "remediation": "Fix syntax in security headers configuration.",
                }
            ],
            "detail": err,
        }

    route_results = [grade_header_block(b["route"], b["headers"]) for b in blocks]
    # Overall grade is the worst grade across routes (deterministic weakest-link)
    worst = max(route_results, key=lambda r: GRADE_RANK.get(r["grade"], 99))
    all_findings: List[Dict[str, Any]] = []
    for rr in route_results:
        all_findings.extend(rr["findings"])

    passed = grade_meets_minimum(worst["grade"], min_grade)
    return {
        "check": "security_headers_grader",
        "status": "PASS" if passed else "FAIL",
        "file": str(chosen),
        "format": fmt,
        "grade": worst["grade"],
        "score": worst["score"],
        "min_grade": min_grade,
        "routes": route_results,
        "findings": all_findings,
        "detail": f"Graded {len(route_results)} route block(s) in {chosen.name}: overall {worst['grade']} ({worst['score']}/100).",
    }
