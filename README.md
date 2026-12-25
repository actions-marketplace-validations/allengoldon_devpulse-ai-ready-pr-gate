# DevPulse AI-Ready PR Gate (`allengoldon/devpulse-ai-ready-pr-gate@v1`)

**Zero-dependency Python 3.9+ reusable GitHub Composite Action** that runs **four deterministic offline CI checks** on every pull request — zero network calls, zero third-party packages, zero telemetry, native **OASIS SARIF 2.1.0** output for GitHub Code Scanning, and configurable exit-code gating.

> **Need Client-Ready White-Label HTML/PDF Compliance, FinOps & GEO Deliverables?**  
> Preview all **5 live printable outputs** (`Cmd/Ctrl+P` → PDF) before upgrading: [**DevSecOps & SOC 2 Dossier**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) ([`$29/$59`](https://havsoul.gumroad.com/l/devsecops-evidence-pack)) · [**AI Search GEO Agency Report**](https://allengoldon.github.io/previews/ai-geo-agency-audit-report.html) ([`$29/$59`](https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit)) · [**AI FinOps CFO Dossier**](https://allengoldon.github.io/previews/ai-finops-cfo-sla-dossier.html) ([`$39/$79`](https://havsoul.gumroad.com/l/ai-finops-provider-sla-control-pack)) · [**EU XRechnung & JP E-Invoice Audit**](https://allengoldon.github.io/previews/eu-xrechnung-jp-einvoice-audit.html) ([`$39/$79`](https://havsoul.gumroad.com/l/eu-xrechnung-japan-einvoice-compliance-pack)) · [**US SEC/FR Regulatory Dossier**](https://allengoldon.github.io/previews/us-regulatory-sec-federal-register-dossier.html) ([`$49/$99`](https://havsoul.gumroad.com/l/us-regulatory-sec-federal-register-pack)) · [**All-Access Bundle (`$99/$149`)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle)  
> **Technical Playbooks:** [**GitHub Actions SARIF, OpenAPI & Dockerfile PR Gate Guide**](https://allengoldon.github.io/guides/github-actions-sarif-openapi-dockerfile-pr-gate-guide.html) · [**CISA KEV, SBOM & SOC 2 Playbook**](https://allengoldon.github.io/guides/cisa-kev-sbom-soc2-compliance-playbook.html) · [**llms.txt & AI Crawler GEO Guide**](https://allengoldon.github.io/guides/llms-txt-geo-ai-search-agency-audit-guide.html) · [**LLM FinOps CFO Guide**](https://allengoldon.github.io/guides/llm-api-pricing-finops-prompt-caching-cfo-guide.html) · [**EU XRechnung & JP E-Invoice Guide**](https://allengoldon.github.io/guides/germany-xrechnung-en16931-japan-qualified-invoice-guide.html)

---

## What It Checks in Your PRs

1. **OpenAPI 3.x & Swagger 2.0 Breaking-Change Detector**
   - Resolves local `$ref` pointers and `allOf` compositions to catch real breaking API changes:
     - Removed endpoints or HTTP methods
     - Newly added required parameters or request body fields (including existing optional fields/bodies upgraded to `required: true`)
     - Narrowed `enum` value lists on parameters, request bodies, or 2xx responses (or newly constrained free-form fields)
     - Parameter or request field type changes, plus removed 2xx success responses/fields
2. **CSP & HTTP Security Headers Grader (`A+` to `F`)**
   - Parses Cloudflare Pages / Netlify `_headers`, Vercel `vercel.json`, and raw `headers.txt`.
   - Scores `Content-Security-Policy` (`default-src`, `script-src`, `'unsafe-inline'`/`'unsafe-eval'`/wildcard penalties, `object-src`, `base-uri`, `frame-ancestors`), `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`/`CORP`, and information-leak headers.
3. **AI Readiness (`llms.txt` & `robots.txt`) + Hardcoded Secret & SSRF Risk Scan**
   - **AI Readiness (`0–100` score):** Validates `llms.txt` (`# H1`, `> summary`, `## sections`, Markdown links, optional `llms-full.txt`) and audits `robots.txt` for 14 AI search & training crawlers (`OAI-SearchBot`, `ChatGPT-User`, `PerplexityBot`, `Claude-SearchBot`, `GPTBot`, `ClaudeBot`, `Google-Extended`, etc.) plus `Sitemap` directives.
   - **Secret & SSRF Scan:** Offline regex scan for embedded private keys, AWS/GitHub/OpenAI/Google/Stripe/Apify/Slack tokens, cloud IMDS metadata URLs, private-IP fetch literals, TLS verification bypasses (`verify=False`), and unvalidated outbound HTTP calls (supports `# devpulse-ignore` suppression).
4. **NEW in `v0.2.0` — Dockerfile & Container Supply-Chain Hygiene + Native SARIF 2.1.0 Export**
   - Audits `Dockerfile` / `*.Dockerfile` offline for unpinned / `:latest` base images (`DOCKER-UNPINNED-IMAGE`), containers running as `root` (`DOCKER-ROOT-USER`), `curl | sh` remote script pipes (`DOCKER-PIPE-TO-SHELL`), hardcoded `ENV`/`ARG` secrets (`DOCKER-HARDCODED-SECRET`), remote `ADD` URLs, and `chmod 777`.
   - Exports a native **OASIS SARIF 2.1.0** file (`output-sarif: devpulse-pr-gate.sarif`) ready for `github/codeql-action/upload-sarif@v3` to populate **GitHub Security → Code Scanning Alerts** and inline PR annotations.

Emits a formatted **GitHub Step Summary (`$GITHUB_STEP_SUMMARY`)**, a structured **JSON report**, an **OASIS SARIF 2.1.0** report, **GitHub Action outputs**, and a **configurable exit-code gate**.

---

## Quick Start (GitHub Actions)

Drop into `.github/workflows/pr-gate.yml`:

```yaml
name: AI-Ready PR Gate

on:
  pull_request:
    branches: ["main"]

jobs:
  pr-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run DevPulse AI-Ready PR Gate
        uses: allengoldon/devpulse-ai-ready-pr-gate@v1
        with:
          target-dir: "."
          openapi-baseline: "docs/openapi_v1.json"
          openapi-current: "docs/openapi_v2.json"
          headers-file: "_headers"
          min-headers-grade: "B"
          fail-on: "breaking,headers,secrets"
          exit-code: "1"
```

### Upload Native SARIF 2.1.0 to GitHub Code Scanning

```yaml
      - name: Run DevPulse AI-Ready PR Gate
        id: pr_gate
        uses: allengoldon/devpulse-ai-ready-pr-gate@v1
        with:
          fail-on: "breaking,headers,secrets,dockerfile"
          output-sarif: "devpulse-pr-gate.sarif"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.pr_gate.outputs.report-sarif }}
```

### Advisory Mode (Comment / Summary Only, Always Exit 0)

```yaml
      - name: Run DevPulse AI-Ready PR Gate (Advisory)
        uses: allengoldon/devpulse-ai-ready-pr-gate@v1
        with:
          fail-on: "none"
```

---

## Action Inputs & Outputs

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `target-dir` | `.` | Repository or artifact directory to inspect |
| `openapi-baseline` | `""` | Path to baseline OpenAPI 3.x / Swagger 2.0 JSON spec |
| `openapi-current` | `""` | Path to current OpenAPI 3.x / Swagger 2.0 JSON spec |
| `headers-file` | `""` | Explicit path to `_headers`, `vercel.json`, or `headers.txt` (auto-discovered if omitted) |
| `min-headers-grade` | `B` | Minimum passing grade (`A+`, `A`, `B`, `C`, `D`, `F`) |
| `require-headers` | `false` | Fail if no headers config file is found (`true`/`false`) |
| `llms-txt` | `""` | Explicit path to `llms.txt` (auto-discovered if omitted) |
| `robots-txt` | `""` | Explicit path to `robots.txt` (auto-discovered if omitted) |
| `require-ai-readiness` | `false` | Fail if `llms.txt` is missing or AI search bots are blocked (`true`/`false`) |
| `scan-secrets` | `true` | Enable offline hardcoded secret & SSRF risk scan (`true`/`false`) |
| `scan-dockerfile` | `true` | Enable offline Dockerfile & container supply-chain hygiene scan (`true`/`false`) |
| `fail-on` | `breaking,headers,secrets` | `none`, `default`, `strict`, or comma-separated `breaking,headers,secrets,ssrf,ai_readiness,dockerfile` |
| `exit-code` | `1` | Non-zero exit code returned when the gate blocks a PR |
| `output-json` | `devpulse-pr-gate-report.json` | Output path for structured JSON report |
| `output-markdown` | `devpulse-pr-gate-summary.md` | Output path for Markdown summary |
| `output-sarif` | `devpulse-pr-gate.sarif` | Output path for OASIS SARIF 2.1.0 Code Scanning report |
| `write-step-summary` | `true` | Append Markdown summary to `$GITHUB_STEP_SUMMARY` |

### Outputs

- `gate-passed` (`true` / `false`)
- `overall-status` (`PASS` / `WARN` / `FAIL`)
- `breaking-changes-count`
- `headers-grade` (`A+`–`F` or `N/A`)
- `ai-readiness-score` (`0`–`100`)
- `security-findings-count`
- `dockerfile-findings-count`
- `report-json`
- `report-markdown`
- `report-sarif`

---

## Local CLI Usage (Python 3.9+ Standard Library Only)

```bash
python3 -B src/gate_cli.py \
  --target-dir . \
  --openapi-baseline examples/openapi_v1.json \
  --openapi-current examples/openapi_v2.json \
  --headers-file examples/_headers \
  --llms-txt llms.txt \
  --robots-txt examples/robots.txt \
  --min-headers-grade A+ \
  --fail-on strict \
  --out-json /tmp/gate-report.json \
  --out-md /tmp/gate-summary.md
```

Run offline unit tests:

```bash
python3 -B -m unittest discover -s tests -v
```

---

## DevPulse Ecosystem: Live Cloud Monitors, Free Studios & Pro Kits

Need continuous post-merge production monitoring, browser-local debugging, or printable client/SOC 2 deliverables?

### Live 24/7 Apify Actors & Hosted MCP (`devpulse_labs` — 23 Live Cloud MCPs)

- [**API Changelog & Breaking Monitor**](https://apify.com/devpulse_labs/api-changelog-breaking-monitor) ([Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/api-changelog-breaking-monitor)) — Stateful monitoring for OpenAPI specs, GitHub Releases, RSS/Atom & HTML changelogs.
- [**AI Site Readiness (`llms.txt`), Technical SEO & TLS Auditor**](https://apify.com/devpulse_labs/ai-site-seo-llms-audit-mcp) ([Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/ai-site-seo-llms-audit-mcp)) — Live production crawl for `/llms.txt`, `/robots.txt` AI bots, XML sitemaps, JSON-LD & TLS.
- [**Domain TLS/SSL, DoH DNS & Security Headers Radar**](https://apify.com/devpulse_labs/domain-tls-dns-security-mcp) ([Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp)) — Live HTTPS security headers `A+`–`F` grading, TLS cert chains & `SPF`/`DMARC`/`CAA` DoH audits.
- [**CISA KEV & NIST NVD CVE Security Intelligence Radar**](https://apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp) ([Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp)) — Live CISA KEV + NVD CVE 2.0 prioritization with ransomware & BOD remediation SLAs.
- [**Docker Hub v2 + Google OSV & CISA KEV Container Radar**](https://apify.com/devpulse_labs/container-image-osv-dockerhub-radar-mcp) ([Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp)) — Live multi-arch digest drift & CycloneDX/Dockerfile OSV+KEV vulnerability scoring.
- 👉 [**Browse All 23 Live Apify Cloud MCPs (`apify.com/devpulse_labs`)**](https://apify.com/devpulse_labs)

### 100% Client-Side Free Web Studios (`connect-src 'none'`)

- [**DevPulse OpenAPI Diff Studio**](https://allengoldon.github.io/openapi-diff-studio/) — Zero-upload OpenAPI 3.x / Swagger 2.0 & webhook payload diffing.
- [**DevPulse CSP & Security Headers Studio**](https://allengoldon.github.io/csp-security-headers-studio/) — Interactive CSP builder, `A+`–`F` grader & Nginx/Cloudflare/Vercel remediation.
- [**DevPulse GEO Tools (`llms.txt` & AI `robots.txt`)**](https://allengoldon.github.io/llms-txt-geo-tools/) — Zero-upload `llms.txt` generator, 14-bot AI `robots.txt` builder & Schema.org validator.
- [**DevPulse Tools Hub**](https://allengoldon.github.io/devpulse-tools/) — Full privacy-first browser utility suite.

### Gumroad Pro Kits & Flagship Bundle (5 Live White-Label Previews · One-Time Buyout, `$0/mo` SaaS)

- **#5 [AI Search GEO/SEO Agency Delivery Kit](https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit)** (`$29` Solo / `$59` Agency) · [**Live White-Label Report Preview**](https://allengoldon.github.io/previews/ai-geo-agency-audit-report.html) — White-label HTML/PDF client deliverables, `llms.txt` & 14-bot `robots.txt` patchers, batch CSV benchmark.
- **#6 [DevSecOps & Vendor KYB Evidence Pack (v1.1)](https://havsoul.gumroad.com/l/devsecops-evidence-pack)** (`$29` Solo / `$59` Team) · [**Live White-Label Dossier Preview**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) — Supply-chain + Container/Docker SBOM + CISA KEV SLA matrix + domain/TLS/SPF/DMARC dossiers & 40-Q SOC 2 answer bank.
- **#11 [DevPulse MCP, OpenAPI Diff & AI-Ready Workspace Guardian Pro](https://havsoul.gumroad.com/l/devpulse-mcp-openapi-guardian-pro)** (`$29` Solo / `$59` Team) — VS Code / Cursor / Windsurf VSIX (`v0.2.0`) + 23 live Apify / 11 `uvx` MCP config generator, OpenAPI breaking-change & Dockerfile diagnostics + SARIF 2.1.0 export.
- **#14 [US Regulatory Intelligence Kit (SEC EDGAR + Federal Register + OFAC KYB)](https://havsoul.gumroad.com/l/us-regulatory-sec-federal-register-pack)** (`$49` Solo / `$99` Team) · [**Live Regulatory Dossier Preview**](https://allengoldon.github.io/previews/us-regulatory-sec-federal-register-dossier.html) — DNS-pinned SEC/FR/OFAC compliance dossiers & CI deadline gate.
- **#15 [AI Engineering FinOps & Provider SLA Control Pack](https://havsoul.gumroad.com/l/ai-finops-provider-sla-control-pack)** (`$39` Solo / `$79` Team) · [**Live CFO Dossier Preview**](https://allengoldon.github.io/previews/ai-finops-cfo-sla-dossier.html) — LLM token-cost governance, prompt-caching ROI, Statuspage v2 SLA scoring & CI budget gate.
- **#16 [EU XRechnung EN 16931 & Japan Qualified Invoice Automation Kit](https://havsoul.gumroad.com/l/eu-xrechnung-japan-einvoice-compliance-pack)** (`$39` Solo / `$79` Team) · [**Live EN/DE/JA Audit Preview**](https://allengoldon.github.io/previews/eu-xrechnung-jp-einvoice-audit.html) — Air-gapped UBL/CII/JP `T+13` batch CLI, EN/DE/JA PDF dossiers & CI gate.
- **Flagship Bundle: [DevPulse All-Access Bundle](https://havsoul.gumroad.com/l/devpulse-all-access-bundle)** (`$99` Solo / `$149` Agency Unlimited) — 4 full B2B engineering suites + Unified Runner + Enterprise Apify MCP Bridge (part of our 23 live Cloud MCP ecosystem).
