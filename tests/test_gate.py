"""Comprehensive offline unit tests for devpulse-ai-ready-pr-gate."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import gate_cli  # noqa: E402
from ai_readiness_check import run_ai_readiness_check  # noqa: E402
from headers_check import grade_meets_minimum, parse_headers_file, run_headers_check  # noqa: E402
from openapi_check import diff_openapi_specs, run_openapi_check  # noqa: E402
from secret_ssrf_check import scan_repository_security  # noqa: E402


class TestOpenApiBreakingDiff(unittest.TestCase):
    def setUp(self) -> None:
        self.base_spec = json.loads((REPO_ROOT / "examples" / "openapi_v1.json").read_text(encoding="utf-8"))
        self.good_v2 = json.loads((REPO_ROOT / "examples" / "openapi_v2.json").read_text(encoding="utf-8"))

    def test_non_breaking_upgrade_passes(self) -> None:
        res = diff_openapi_specs(self.base_spec, self.good_v2)
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["breaking_count"], 0)
        self.assertGreaterEqual(res["non_breaking_count"], 2)

    def test_detects_removed_endpoint_added_required_and_narrowed_enum(self) -> None:
        broken = copy.deepcopy(self.base_spec)
        # 1. Remove POST /v1/orders
        del broken["paths"]["/v1/orders"]["post"]
        # 2. Make query param 'status' required and narrow its enum
        param = broken["paths"]["/v1/orders"]["get"]["parameters"][0]
        param["required"] = True
        param["schema"]["enum"] = ["pending", "paid"]
        # 3. Remove response field 'sku' on OrderItem
        del broken["components"]["schemas"]["OrderItem"]["properties"]["sku"]

        res = diff_openapi_specs(self.base_spec, broken)
        self.assertEqual(res["status"], "FAIL")
        rules = {c["rule_id"] for c in res["breaking_changes"]}
        self.assertIn("OPENAPI-ENDPOINT-REMOVED", rules)
        self.assertIn("OPENAPI-PARAM-BECAME-REQUIRED", rules)
        self.assertIn("OPENAPI-ENUM-NARROWED", rules)
        self.assertIn("OPENAPI-RESPONSE-FIELD-REMOVED", rules)

    def test_detects_new_required_request_field_with_allof(self) -> None:
        v1 = {
            "openapi": "3.0.3",
            "paths": {
                "/items": {
                    "post": {
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/ItemInput"}
                                }
                            },
                        },
                        "responses": {"201": {"description": "Created"}},
                    }
                }
            },
            "components": {
                "schemas": {
                    "BaseInput": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}},
                    "ItemInput": {
                        "allOf": [
                            {"$ref": "#/components/schemas/BaseInput"},
                            {"type": "object", "properties": {"tier": {"type": "string", "enum": ["free", "pro", "ent"]}}},
                        ]
                    },
                }
            },
        }
        v2 = copy.deepcopy(v1)
        v2["components"]["schemas"]["ItemInput"]["allOf"][1]["required"] = ["region", "tier"]
        v2["components"]["schemas"]["ItemInput"]["allOf"][1]["properties"]["region"] = {"type": "string"}
        v2["components"]["schemas"]["ItemInput"]["allOf"][1]["properties"]["tier"]["enum"] = ["free", "pro"]

        res = diff_openapi_specs(v1, v2)
        self.assertEqual(res["status"], "FAIL")
        rules = {c["rule_id"] for c in res["breaking_changes"]}
        self.assertIn("OPENAPI-REQUIRED-FIELD-ADDED", rules)
        self.assertIn("OPENAPI-FIELD-BECAME-REQUIRED", rules)
        self.assertIn("OPENAPI-ENUM-NARROWED", rules)


class TestSecurityHeadersGrader(unittest.TestCase):
    def test_strict_headers_file_grades_a_plus(self) -> None:
        res = run_headers_check(REPO_ROOT, headers_path=REPO_ROOT / "examples" / "_headers", min_grade="A+")
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["grade"], "A+")
        self.assertGreaterEqual(res["score"], 95)

    def test_vercel_json_with_unsafe_csp_downgrades(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            vercel_cfg = {
                "headers": [
                    {
                        "source": "/(.*)",
                        "headers": [
                            {"key": "Content-Security-Policy", "value": "default-src *; script-src 'self' 'unsafe-inline'"},
                            {"key": "X-Powered-By", "value": "Express"},
                        ],
                    }
                ]
            }
            (tmp_dir / "vercel.json").write_text(json.dumps(vercel_cfg), encoding="utf-8")
            res = run_headers_check(tmp_dir, min_grade="B")
            self.assertEqual(res["status"], "FAIL")
            self.assertIn(res["grade"], ("C", "D", "F"))
            rules = {f["rule_id"] for f in res["findings"]}
            self.assertIn("HDR-CSP-UNSAFE-SCRIPT", rules)
            self.assertIn("HDR-LEAK-POWERED-BY", rules)

    def test_headers_txt_format_parses_correctly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "headers.txt").write_text(
                "\n".join(
                    [
                        "HTTP/2 200",
                        "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
                        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
                        "X-Content-Type-Options: nosniff",
                        "X-Frame-Options: DENY",
                        "Referrer-Policy: no-referrer",
                        "Permissions-Policy: camera=()",
                    ]
                ),
                encoding="utf-8",
            )
            blocks, fmt, err = parse_headers_file(tmp_dir / "headers.txt")
            self.assertIsNone(err)
            self.assertEqual(fmt, "headers.txt")
            self.assertEqual(len(blocks), 1)
            res = run_headers_check(tmp_dir, min_grade="A")
            self.assertEqual(res["status"], "PASS")
            self.assertTrue(grade_meets_minimum(res["grade"], "A"))


class TestAiReadinessAndSecretsSsrf(unittest.TestCase):
    def test_good_llms_and_robots_pass(self) -> None:
        res = run_ai_readiness_check(
            REPO_ROOT,
            llms_path=REPO_ROOT / "llms.txt",
            robots_path=REPO_ROOT / "examples" / "robots.txt",
            require_ai_readiness=True,
        )
        self.assertEqual(res["status"], "PASS")
        self.assertGreaterEqual(res["score"], 90)

    def test_blocked_ai_bots_and_missing_llms_fail_when_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "robots.txt").write_text("User-agent: *\nDisallow: /\n", encoding="utf-8")
            res = run_ai_readiness_check(tmp_dir, require_ai_readiness=True)
            self.assertEqual(res["status"], "FAIL")
            rules = {f["rule_id"] for f in res["findings"]}
            self.assertIn("AI-LLMS-MISSING", rules)
            self.assertIn("AI-ROBOTS-WILDCARD-BLOCK", rules)
            self.assertIn("AI-ROBOTS-SEARCH-BOTS-BLOCKED", rules)

    def test_secret_and_ssrf_scanner_detects_risks_and_ignores_placeholders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # Construct synthetic test values dynamically so static leak guard stays 100% clean
            fake_aws = "AKIA" + "1234567890ABCDEF"
            fake_gh = "ghp_" + ("A1b2C3d4" * 4)
            fake_imds = "http://169.254." + "169.254/latest/meta-data/"
            code = "\n".join(
                [
                    f'AWS_KEY = "{fake_aws}"',
                    f'GH_TOKEN = "{fake_gh}"',
                    'SAFE_PLACEHOLDER = "YOUR_API_KEY_HERE"',
                    'ENV_TOKEN = "${APIFY_TOKEN}"',
                    f'META = "{fake_imds}"',
                    "resp = requests.get(target_url, verify=False)",
                    f'SUPPRESSED = "{fake_aws}"  # devpulse-ignore: SEC-AWS-KEY',
                ]
            )
            (tmp_dir / "app.py").write_text(code, encoding="utf-8")
            res = scan_repository_security(tmp_dir, enabled=True)
            self.assertEqual(res["status"], "FAIL")
            rules = {f["rule_id"] for f in res["findings"]}
            self.assertIn("SEC-AWS-KEY", rules)
            self.assertIn("SEC-GITHUB-TOKEN", rules)
            self.assertIn("SSRF-IMDS-URL", rules)
            self.assertIn("SSRF-TLS-VERIFY-DISABLED", rules)
            self.assertIn("SSRF-UNVALIDATED-FETCH", rules)
            # Line 7 suppressed by devpulse-ignore -> only 1 SEC-AWS-KEY finding (line 1)
            aws_lines = [f["line"] for f in res["findings"] if f["rule_id"] == "SEC-AWS-KEY"]
            self.assertEqual(aws_lines, [1])


class TestCliAndAttribution(unittest.TestCase):
    def test_cli_self_audit_passes_and_writes_outputs_and_attribution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            out_json = tmp_dir / "report.json"
            out_md = tmp_dir / "summary.md"
            gh_summary = tmp_dir / "gh_summary.md"
            gh_output = tmp_dir / "gh_output.txt"

            old_env = dict(os.environ)
            try:
                os.environ["GITHUB_STEP_SUMMARY"] = str(gh_summary)
                os.environ["GITHUB_OUTPUT"] = str(gh_output)
                rc = gate_cli.main(
                    [
                        "--target-dir",
                        str(REPO_ROOT),
                        "--openapi-baseline",
                        str(REPO_ROOT / "examples" / "openapi_v1.json"),
                        "--openapi-current",
                        str(REPO_ROOT / "examples" / "openapi_v2.json"),
                        "--headers-file",
                        str(REPO_ROOT / "examples" / "_headers"),
                        "--llms-txt",
                        str(REPO_ROOT / "llms.txt"),
                        "--robots-txt",
                        str(REPO_ROOT / "examples" / "robots.txt"),
                        "--min-headers-grade",
                        "A+",
                        "--require-headers",
                        "true",
                        "--require-ai-readiness",
                        "true",
                        "--fail-on",
                        "strict",
                        "--out-json",
                        str(out_json),
                        "--out-md",
                        str(out_md),
                    ]
                )
            finally:
                os.environ.clear()
                os.environ.update(old_env)

            self.assertEqual(rc, 0)
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(report["gate"]["passed"])
            self.assertEqual(report["gate"]["overall_status"], "PASS")
            self.assertEqual(report["checks"]["headers"]["grade"], "A+")
            self.assertEqual(report["checks"]["security"]["findings_count"], 0)

            md_text = out_md.read_text(encoding="utf-8")
            self.assertEqual(gh_summary.read_text(encoding="utf-8").strip(), md_text.strip())
            gh_out_text = gh_output.read_text(encoding="utf-8")
            self.assertIn("gate-passed=true", gh_out_text)
            self.assertIn("headers-grade=A+", gh_out_text)

            # Verify attribution links (3 Apify Actors, Free Web Studios, Gumroad #5/#6/#11/#15 + Bundle)
            for required_link in (
                "https://apify.com/devpulse_labs/api-changelog-breaking-monitor",
                "https://apify.com/devpulse_labs/ai-site-seo-llms-audit-mcp",
                "https://apify.com/devpulse_labs/domain-tls-dns-security-mcp",
                "https://allengoldon.github.io/openapi-diff-studio/",
                "https://allengoldon.github.io/csp-security-headers-studio/",
                "https://allengoldon.github.io/llms-txt-geo-tools/",
                "https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit",
                "https://havsoul.gumroad.com/l/devsecops-evidence-pack",
                "https://havsoul.gumroad.com/l/devpulse-mcp-openapi-guardian-pro",
                "https://havsoul.gumroad.com/l/ai-finops-provider-sla-control-pack",
                "https://havsoul.gumroad.com/l/devpulse-all-access-bundle",
            ):
                self.assertIn(required_link, md_text)

    def test_configurable_exit_code_and_advisory_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            v1 = json.loads((REPO_ROOT / "examples" / "openapi_v1.json").read_text(encoding="utf-8"))
            v2_broken = copy.deepcopy(v1)
            del v2_broken["paths"]["/v1/orders"]["delete" if "delete" in v2_broken["paths"]["/v1/orders"] else "post"]
            b_path = tmp_dir / "b.json"
            c_path = tmp_dir / "c.json"
            b_path.write_text(json.dumps(v1), encoding="utf-8")
            c_path.write_text(json.dumps(v2_broken), encoding="utf-8")

            # Custom exit code 3 on breaking change
            rc_block = gate_cli.main(
                [
                    "--target-dir",
                    str(tmp_dir),
                    "--openapi-baseline",
                    str(b_path),
                    "--openapi-current",
                    str(c_path),
                    "--fail-on",
                    "breaking",
                    "--exit-code",
                    "3",
                ]
            )
            self.assertEqual(rc_block, 3)

            # Advisory mode returns 0 even when breaking changes exist
            rc_advisory = gate_cli.main(
                [
                    "--target-dir",
                    str(tmp_dir),
                    "--openapi-baseline",
                    str(b_path),
                    "--openapi-current",
                    str(c_path),
                    "--fail-on",
                    "none",
                    "--exit-code",
                    "3",
                ]
            )
            self.assertEqual(rc_advisory, 0)

    def test_action_yml_manifest_validity_and_marketplace_readiness(self) -> None:
        import re

        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn('using: "composite"', action_text)
        self.assertIn("src/gate_cli.py", action_text)
        self.assertIn("gate-passed:", action_text)
        self.assertIn("headers-grade:", action_text)

        desc_match = re.search(r'^description:\s*"([^"]+)"', action_text, re.MULTILINE)
        self.assertIsNotNone(desc_match)
        self.assertLessEqual(len(desc_match.group(1)), 125)

        color_match = re.search(r'^\s+color:\s*"([^"]+)"', action_text, re.MULTILINE)
        self.assertIsNotNone(color_match)
        self.assertIn(
            color_match.group(1),
            {"white", "black", "yellow", "blue", "green", "orange", "red", "purple", "gray-dark"},
        )
        self.assertIn('icon: "shield"', action_text)
        self.assertTrue((REPO_ROOT / "GITHUB_MARKETPLACE_PUBLISH_CHECKLIST.md").is_file())

    def test_zero_dead_links_in_pr_gate_repo(self) -> None:
        forbidden = (
            "openapi-payload-" + "diff-inspector-pro",
            "competitor-changelog-" + "monitor-kit",
            "gov-grants-" + "toolkit",
            "fda-medtech-" + "regulatory-kit",
            "creem" + ".io",
        )
        for p in sorted(REPO_ROOT.rglob("*")):
            if not p.is_file() or any(part in {".git", "__pycache__"} for part in p.parts):
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore").lower()
            for token in forbidden:
                self.assertNotIn(token, txt, msg=f"{p.relative_to(REPO_ROOT)} contains dead link {token}")

    def test_subprocess_cli_execution(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "src" / "gate_cli.py"),
                "--target-dir",
                str(REPO_ROOT),
                "--openapi-baseline",
                str(REPO_ROOT / "examples" / "openapi_v1.json"),
                "--openapi-current",
                str(REPO_ROOT / "examples" / "openapi_v2.json"),
                "--headers-file",
                str(REPO_ROOT / "examples" / "_headers"),
                "--llms-txt",
                str(REPO_ROOT / "llms.txt"),
                "--robots-txt",
                str(REPO_ROOT / "examples" / "robots.txt"),
                "--min-headers-grade",
                "A+",
                "--fail-on",
                "strict",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("status=PASS", proc.stdout)

    def test_dockerfile_hygiene_and_sarif_v210_export(self) -> None:
        from dockerfile_check import run_dockerfile_check

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bad_df = "\n".join(
                [
                    "FROM python:latest",
                    "ENV DB_PASSWORD=supersecretvalue123",
                    "ADD https://example.com/install.tar.gz /tmp/install.tar.gz",
                    "RUN curl -fsSL https://example.com/setup.sh | bash && chmod 777 /tmp",
                    "CMD [\"python3\", \"app.py\"]",
                ]
            )
            (tmp_dir / "Dockerfile").write_text(bad_df, encoding="utf-8")
            res = run_dockerfile_check(tmp_dir, enabled=True)
            self.assertEqual(res["status"], "FAIL")
            rules = {f["rule_id"] for f in res["findings"]}
            self.assertIn("DOCKER-UNPINNED-IMAGE", rules)
            self.assertIn("DOCKER-HARDCODED-SECRET", rules)
            self.assertIn("DOCKER-ADD-REMOTE-URL", rules)
            self.assertIn("DOCKER-PIPE-TO-SHELL", rules)
            self.assertIn("DOCKER-CHMOD-777", rules)
            self.assertIn("DOCKER-ROOT-USER", rules)

            out_sarif = tmp_dir / "gate.sarif"
            rc = gate_cli.main(
                [
                    "--target-dir",
                    str(tmp_dir),
                    "--fail-on",
                    "dockerfile",
                    "--out-sarif",
                    str(out_sarif),
                ]
            )
            self.assertEqual(rc, 1)
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"]), 1)
            driver = sarif["runs"][0]["tool"]["driver"]
            self.assertEqual(driver["name"], "DevPulse AI-Ready PR Gate")
            self.assertGreaterEqual(len(driver["rules"]), 6)
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 6)

    def test_hardened_dockerfile_passes(self) -> None:
        from dockerfile_check import run_dockerfile_check

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            good_df = "\n".join(
                [
                    "FROM python:3.12-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "RUN useradd -m -u 1001 appuser",
                    "USER appuser",
                    "CMD [\"python3\", \"-m\", \"src.main\"]",
                ]
            )
            (tmp_dir / "Dockerfile").write_text(good_df, encoding="utf-8")
            res = run_dockerfile_check(tmp_dir, enabled=True)
            self.assertEqual(res["status"], "PASS")
            self.assertEqual(res["findings_count"], 0)

    def test_example_workflow_templates_valid_and_match_action_inputs(self) -> None:
        import re

        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        inputs_block = action_text.split("inputs:\n", 1)[1].split("\noutputs:\n", 1)[0]
        valid_inputs = set(re.findall(r"^  ([a-z0-9-]+):$", inputs_block, re.MULTILINE))
        valid_fail_tokens = {"none", "default", "strict", "breaking", "headers", "secrets", "ssrf", "ai_readiness", "dockerfile"}

        expected_workflows = {
            "fastapi-openapi-gate.yml": ("openapi-baseline", "openapi-current", "breaking"),
            "nextjs-csp-llms-gate.yml": ("headers-file", "llms-txt", "robots-txt", "ai_readiness"),
            "docker-secops-sarif-gate.yml": ("scan-dockerfile", "dockerfile", "upload-sarif@v3"),
        }
        for fname, required_tokens in expected_workflows.items():
            wf_path = REPO_ROOT / "examples" / fname
            self.assertTrue(wf_path.is_file(), msg=f"Missing workflow template: {fname}")
            txt = wf_path.read_text(encoding="utf-8")
            self.assertIn("allengoldon/devpulse-ai-ready-pr-gate@v1", txt)
            self.assertIn("security-events: write", txt)
            self.assertIn("github/codeql-action/upload-sarif@v3", txt)
            for tok in required_tokens:
                self.assertIn(tok, txt, msg=f"{fname} missing expected token {tok}")

            # Validate every key inside the action's `with:` block exists in action.yml inputs
            in_gate_with = False
            for line in txt.splitlines():
                if "uses: allengoldon/devpulse-ai-ready-pr-gate@v1" in line:
                    in_gate_with = True
                    continue
                if in_gate_with and re.match(r"^\s{6}-\s+name:", line):
                    in_gate_with = False
                    continue
                if in_gate_with:
                    m = re.match(r"^\s{10}([a-z0-9-]+):\s*(.*)$", line)
                    if m:
                        key, raw_val = m.group(1), m.group(2).strip().strip('"').strip("'")
                        self.assertIn(key, valid_inputs, msg=f"{fname} uses unknown action.yml input: {key}")
                        if key == "fail-on":
                            for part in raw_val.split(","):
                                self.assertIn(part.strip(), valid_fail_tokens, msg=f"{fname} invalid fail-on token: {part}")

        # Verify Marketplace 30s guide & README links exist
        guide = REPO_ROOT / "docs" / "GITHUB_MARKETPLACE_PUBLISH_30S.md"
        self.assertTrue(guide.is_file())
        guide_txt = guide.read_text(encoding="utf-8")
        self.assertIn("Publish this Action to the GitHub Marketplace", guide_txt)
        self.assertIn("https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate", guide_txt)


if __name__ == "__main__":
    unittest.main()
