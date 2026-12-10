"""Offline AI Readiness (llms.txt & robots.txt AI crawler rules) auditor (stdlib only)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

AI_SEARCH_BOTS = (
    "OAI-SearchBot",
    "ChatGPT-User",
    "PerplexityBot",
    "Perplexity-User",
    "Claude-SearchBot",
    "Claude-User",
)

AI_TRAINING_BOTS = (
    "GPTBot",
    "ClaudeBot",
    "Google-Extended",
    "Applebot-Extended",
    "CCBot",
    "Bytespider",
    "Amazonbot",
    "Meta-ExternalAgent",
)

ALL_TRACKED_AI_BOTS = AI_SEARCH_BOTS + AI_TRAINING_BOTS

MD_LINK_RE = re.compile(r"\[[^\]]+\]\((?:https?://|\./|/)[^)]+\)")


def audit_llms_txt(path: Optional[Path]) -> Dict[str, Any]:
    """Validate llms.txt structure against llmstxt.org conventions."""
    if path is None or not path.is_file():
        return {
            "present": False,
            "file": None,
            "score": 0,
            "has_h1": False,
            "has_blockquote_summary": False,
            "h2_sections": 0,
            "markdown_links": 0,
            "has_llms_full": False,
            "findings": [
                {
                    "rule_id": "AI-LLMS-MISSING",
                    "severity": "MEDIUM",
                    "title": "Missing llms.txt",
                    "detail": "No llms.txt found at repository root, public/, site/, or docs/.",
                    "remediation": "Generate an llms.txt manifest using DevPulse GEO Tools (https://allengoldon.github.io/llms-txt-geo-tools/).",
                }
            ],
        }

    text = path.read_text(encoding="utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines()]
    non_empty = [line for line in lines if line]

    has_h1 = any(line.startswith("# ") and len(line) > 2 for line in non_empty[:5])
    has_summary = any(line.startswith("> ") and len(line) > 3 for line in non_empty)
    h2_sections = sum(1 for line in non_empty if line.startswith("## ") and len(line) > 3)
    md_links = len(MD_LINK_RE.findall(text))
    has_llms_full = (path.parent / "llms-full.txt").is_file()

    score = 20  # File present
    findings: List[Dict[str, Any]] = []

    if has_h1:
        score += 15
    else:
        findings.append(
            {
                "rule_id": "AI-LLMS-NO-H1",
                "severity": "LOW",
                "title": "llms.txt missing top-level H1 heading",
                "detail": f"{path.name} should start with '# Project Name'.",
                "remediation": "Add a descriptive '# Title' on the first line of llms.txt.",
            }
        )

    if has_summary:
        score += 10
    else:
        findings.append(
            {
                "rule_id": "AI-LLMS-NO-SUMMARY",
                "severity": "LOW",
                "title": "llms.txt missing blockquote summary",
                "detail": f"{path.name} lacks a '> concise summary' line below the title.",
                "remediation": "Add a '> ...' one-paragraph description for LLM agents.",
            }
        )

    if h2_sections >= 1:
        score += 10
    else:
        findings.append(
            {
                "rule_id": "AI-LLMS-NO-SECTIONS",
                "severity": "LOW",
                "title": "llms.txt missing H2 sections",
                "detail": "No '## Section' headings found in llms.txt.",
                "remediation": "Organize docs and API links under '## Docs', '## API', or '## Tools' H2 sections.",
            }
        )

    if md_links >= 2:
        score += 10
    elif md_links == 1:
        score += 5
    else:
        findings.append(
            {
                "rule_id": "AI-LLMS-NO-LINKS",
                "severity": "LOW",
                "title": "llms.txt has no Markdown links",
                "detail": "Expected '[Title](https://...)' links pointing to canonical documentation.",
                "remediation": "Add Markdown links to your key docs, OpenAPI spec, and pricing/product pages.",
            }
        )

    if has_llms_full:
        score += 5

    return {
        "present": True,
        "file": str(path),
        "score": min(70, score),  # Up to 70 pts from llms.txt (30 pts from robots.txt)
        "has_h1": has_h1,
        "has_blockquote_summary": has_summary,
        "h2_sections": h2_sections,
        "markdown_links": md_links,
        "has_llms_full": has_llms_full,
        "findings": findings,
    }


def _parse_robots_txt(text: str) -> Tuple[Dict[str, List[Tuple[str, str]]], List[str]]:
    groups: Dict[str, List[Tuple[str, str]]] = {}
    sitemaps: List[str] = []
    current_agents: List[str] = []
    seen_rule_in_block = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if k == "sitemap":
            if v:
                sitemaps.append(v)
            continue
        if k == "user-agent":
            if seen_rule_in_block:
                current_agents = []
                seen_rule_in_block = False
            agent = v.lower()
            current_agents.append(agent)
            groups.setdefault(agent, [])
        elif k in ("allow", "disallow"):
            seen_rule_in_block = True
            for agent in current_agents:
                groups.setdefault(agent, []).append((k, v))

    return groups, sitemaps


def _effective_bot_policy(bot: str, groups: Dict[str, List[Tuple[str, str]]]) -> str:
    """Return ALLOW, BLOCKED, PARTIAL, or DEFAULT_WILDCARD."""
    rules = groups.get(bot.lower())
    source = "explicit"
    if rules is None:
        rules = groups.get("*")
        source = "wildcard"
    if not rules:
        return "ALLOW_IMPLICIT"

    disallows = [val for kind, val in rules if kind == "disallow" and val != ""]
    allows = [val for kind, val in rules if kind == "allow" and val != ""]
    if "/" in disallows and "/" not in allows:
        return "BLOCKED" if source == "explicit" else "BLOCKED_BY_WILDCARD"
    if disallows:
        return "PARTIAL"
    return "ALLOW"


def audit_robots_txt(path: Optional[Path]) -> Dict[str, Any]:
    """Audit robots.txt for AI search crawler rules, wildcard traps, and Sitemap."""
    if path is None or not path.is_file():
        return {
            "present": False,
            "file": None,
            "score": 0,
            "sitemaps": [],
            "bot_policies": {},
            "findings": [
                {
                    "rule_id": "AI-ROBOTS-MISSING",
                    "severity": "LOW",
                    "title": "Missing robots.txt",
                    "detail": "No robots.txt found to declare AI search crawler and sitemap policy.",
                    "remediation": "Add robots.txt explicitly allowing OAI-SearchBot, ChatGPT-User, PerplexityBot, and Claude-SearchBot.",
                }
            ],
        }

    text = path.read_text(encoding="utf-8", errors="replace")
    groups, sitemaps = _parse_robots_txt(text)
    bot_policies = {bot: _effective_bot_policy(bot, groups) for bot in ALL_TRACKED_AI_BOTS}
    wildcard_policy = _effective_bot_policy("*", groups)

    findings: List[Dict[str, Any]] = []
    score = 10  # File exists

    blocked_search_bots = [
        bot for bot in AI_SEARCH_BOTS if bot_policies[bot] in ("BLOCKED", "BLOCKED_BY_WILDCARD")
    ]
    explicit_search_bots = [bot for bot in AI_SEARCH_BOTS if bot.lower() in groups]

    if wildcard_policy == "BLOCKED":
        findings.append(
            {
                "rule_id": "AI-ROBOTS-WILDCARD-BLOCK",
                "severity": "MEDIUM",
                "title": "robots.txt blocks all crawlers (User-agent: * Disallow: /)",
                "detail": "Wildcard Disallow: / blocks search engines and AI search assistants unless overridden.",
                "remediation": "Allow '/' or explicitly allow AI search bots (OAI-SearchBot, PerplexityBot, Claude-SearchBot).",
            }
        )
    else:
        score += 8

    if blocked_search_bots:
        findings.append(
            {
                "rule_id": "AI-ROBOTS-SEARCH-BOTS-BLOCKED",
                "severity": "MEDIUM",
                "title": "AI Search crawlers blocked in robots.txt",
                "detail": f"Blocked AI retrieval bots: {', '.join(blocked_search_bots)}.",
                "remediation": "Allow AI search/citation bots while optionally disallowing training-only bots (GPTBot, CCBot).",
            }
        )
    else:
        score += 6

    if len(explicit_search_bots) >= 2:
        score += 3
    else:
        findings.append(
            {
                "rule_id": "AI-ROBOTS-NO-EXPLICIT-AI-RULES",
                "severity": "INFO",
                "title": "No explicit AI crawler directives in robots.txt",
                "detail": "robots.txt does not explicitly declare rules for OAI-SearchBot, PerplexityBot, or Claude-SearchBot.",
                "remediation": "Declare explicit User-agent rules for AI search bots vs training bots.",
            }
        )

    if sitemaps:
        score += 3
    else:
        findings.append(
            {
                "rule_id": "AI-ROBOTS-NO-SITEMAP",
                "severity": "INFO",
                "title": "Missing Sitemap directive in robots.txt",
                "detail": "No 'Sitemap: https://...' line found in robots.txt.",
                "remediation": "Add a Sitemap directive pointing to sitemap.xml.",
            }
        )

    return {
        "present": True,
        "file": str(path),
        "score": min(30, score),
        "sitemaps": sitemaps,
        "wildcard_policy": wildcard_policy,
        "bot_policies": bot_policies,
        "blocked_search_bots": blocked_search_bots,
        "findings": findings,
    }


def run_ai_readiness_check(
    target_dir: Path,
    llms_path: Optional[Path] = None,
    robots_path: Optional[Path] = None,
    require_ai_readiness: bool = False,
) -> Dict[str, Any]:
    """Discover and audit llms.txt and robots.txt AI crawler policies."""
    chosen_llms = llms_path
    if chosen_llms is None:
        for rel in ("llms.txt", "public/llms.txt", "site/llms.txt", "docs/llms.txt", "examples/llms.txt"):
            candidate = target_dir / rel
            if candidate.is_file():
                chosen_llms = candidate
                break

    chosen_robots = robots_path
    if chosen_robots is None:
        for rel in ("robots.txt", "public/robots.txt", "site/robots.txt", "examples/robots.txt"):
            candidate = target_dir / rel
            if candidate.is_file():
                chosen_robots = candidate
                break

    llms_res = audit_llms_txt(chosen_llms)
    robots_res = audit_robots_txt(chosen_robots)

    total_score = llms_res["score"] + robots_res["score"]
    findings = llms_res["findings"] + robots_res["findings"]

    has_blocking_issue = (
        not llms_res["present"]
        or bool(robots_res.get("blocked_search_bots"))
        or robots_res.get("wildcard_policy") == "BLOCKED"
    )
    if require_ai_readiness and has_blocking_issue:
        status = "FAIL"
    elif has_blocking_issue or total_score < 70:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "check": "ai_readiness",
        "status": status,
        "score": total_score,
        "llms_txt": llms_res,
        "robots_txt": robots_res,
        "findings": findings,
        "detail": f"AI Readiness score {total_score}/100 (llms.txt={'yes' if llms_res['present'] else 'no'}, robots.txt={'yes' if robots_res['present'] else 'no'}).",
    }
