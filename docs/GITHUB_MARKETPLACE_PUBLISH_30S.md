# 30-Second GitHub Actions Marketplace Publishing Guide (`v0.2.1` / `@v1`)

> All repository metadata, `action.yml` validation rules, offline unit tests, ready-to-use `examples/*.yml` templates, and floating `@v1` tag sync are already verified. Publishing to the GitHub Actions Marketplace requires only a single 30-second checkbox confirmation in the GitHub web UI.

---

## Pre-Flight Verification (Already Green on `v0.2.1` & `@v1`)

| Marketplace Requirement | Verified Value in `action.yml` | Status |
|---|---|---|
| Unique Action Name (`<= 64` chars) | `"DevPulse AI-Ready PR Gate"` (25 chars) | PASS |
| Description (`<= 125` chars) | `"Zero-dep PR gate w/ SARIF 2.1.0: OpenAPI diff, CSP headers A+-F, llms.txt, secrets/SSRF & Dockerfile audit."` (107 chars) | PASS |
| Valid Feather Branding Icon & Color | `icon: "shield"` · `color: "blue"` | PASS |
| Floating Major Tag `@v1` Synced | `v1` fast-forwarded to latest `v0.2.1` commit | PASS |
| Copy-Paste Workflow Examples | `examples/{fastapi-openapi-gate,nextjs-csp-llms-gate,docker-secops-sarif-gate}.yml` | PASS |
| Offline Tests & CI Self-Audit | `python3 -B -m unittest discover -s tests -v` (100% PASS) | PASS |

---

## 30-Second Manual Publish Steps (GitHub Web UI)

1. **Open the Release edit page for `v0.2.1`:**
   - 👉 [https://github.com/allengoldon/devpulse-ai-ready-pr-gate/releases/edit/v0.2.1](https://github.com/allengoldon/devpulse-ai-ready-pr-gate/releases/edit/v0.2.1)
2. **Check the Marketplace box at the top of the Release editor:**
   - `[x] Publish this Action to the GitHub Marketplace`
   - Confirm all automated `action.yml` validation badges show green checkmarks.
3. **Select Marketplace Categories:**
   - **Primary Category:** `Code quality` *(or `Continuous integration`)*
   - **Secondary Category:** `Security`
4. **Click `Update release`** (or `Publish release`).
5. **Confirm your live Marketplace listing:**
   - 👉 [https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate)

---

## Post-Publish Sanity Check (Optional)

- Verify `@v1` resolves to `v0.2.1` in any consumer workflow using `uses: allengoldon/devpulse-ai-ready-pr-gate@v1`.
- Confirm the Marketplace README renders the `$GITHUB_STEP_SUMMARY` preview table, 3 copy-paste `examples/*.yml` links, and ecosystem upgrade links cleanly.
