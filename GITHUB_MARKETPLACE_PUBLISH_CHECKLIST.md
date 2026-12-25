# GitHub Marketplace Publish Checklist — `allengoldon/devpulse-ai-ready-pr-gate`

This checklist verifies all GitHub Marketplace metadata rules and guides one-click publishing from the GitHub Release page.

## 1. Automated Pre-Flight Metadata Checks (Verified Locally)

- [x] **Public Repository:** `https://github.com/allengoldon/devpulse-ai-ready-pr-gate`
- [x] **Root Manifest:** `action.yml` located at repository root using `using: "composite"`
- [x] **Unique Action Name:** `"DevPulse AI-Ready PR Gate"` (<= 64 chars)
- [x] **Description Length Gate (`<= 125` chars):** `"Zero-dep PR gate w/ SARIF 2.1.0: OpenAPI diff, CSP headers A+-F, llms.txt, secrets/SSRF & Dockerfile audit."` (107 chars — compliant with GitHub Marketplace `< 125` char limit)
- [x] **Valid Marketplace Branding:** `icon: "shield"` (valid Feather icon) + `color: "blue"` (valid Marketplace enum)
- [x] **Inputs & Outputs Complete:** 17 documented `inputs` and 10 `outputs` (including `scan-dockerfile`, `output-sarif`, `dockerfile-findings-count`, `report-sarif`) matched 1:1 with `src/gate_cli.py` and `src/reporter.py`
- [x] **Live Ecosystem Funnel Links:** Verified live links to `https://havsoul.gumroad.com/l/devpulse-mcp-openapi-guardian-pro`, `https://havsoul.gumroad.com/l/devsecops-evidence-pack`, `https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit`, `https://havsoul.gumroad.com/l/ai-finops-provider-sla-control-pack`, and `https://havsoul.gumroad.com/l/devpulse-all-access-bundle`
- [x] **CI Self-Audit Green:** `.github/workflows/ci.yml` runs offline `unittest` + dogfoods `./` with `--fail-on strict`

## 2. Maintainer Sync Before Marketplace Checkbox

Ensure `main` is pushed to `origin` and verify Release status without overwriting existing uploaded release assets:

```bash
git push origin main
gh release view v0.1.0 --repo allengoldon/devpulse-ai-ready-pr-gate
```

*(Or run the Track 5 sync helper `scripts/sync_pr_gate_github.py --apply` prior to opening the release editor.)*

## 3. One-Click Publish on GitHub Release Page (1 Minute Manual Step)

1. Open the Release edit page in your browser:
   - `https://github.com/allengoldon/devpulse-ai-ready-pr-gate/releases/edit/v0.1.0`
   - *(Note: GitHub Marketplace reads `action.yml` from the tagged commit; if `v0.1.0` points to the initial commit, publish tag `v0.1.1` from the latest `main` commit and fast-forward floating tag `v1` so Marketplace picks up `branding.color: "blue"` and the `<= 125`-char `description`.)*
2. At the top of the Release editor, check the box:
   - **`[x] Publish this Action to the GitHub Marketplace`**
3. Confirm GitHub's automated `action.yml` validation badges all turn green:
   - Unique name, `description` <= 125 chars, valid `branding.icon` (`shield`) + `branding.color` (`blue`), and `README.md` present.
4. Choose Marketplace Categories:
   - **Primary Category:** `Code quality` (or `Continuous integration`)
   - **Secondary Category:** `Security`
5. Click **`Update release`** (or **`Publish release`**).
6. Confirm live Marketplace listing at:
   - `https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate`
