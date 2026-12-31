# Ouroboros Sentinel — MCP & AI-Agent Security Verification Oracle

[![Ouroboros Sentinel](https://ouroboros-sentinel.dev/badge/nedjmekqr/ouroboros-sentinel.svg)](https://ouroboros-sentinel.dev/trust/nedjmekqr/ouroboros-sentinel)
[![PyPI](https://img.shields.io/pypi/v/ouroboros-sentinel?color=111110&label=PyPI)](https://pypi.org/project/ouroboros-sentinel/)
[![License: MIT](https://img.shields.io/badge/License-MIT-0E8A5F)](./LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/nedjmekqr/ouroboros-sentinel/badge)](https://scorecard.dev/viewer/?uri=github.com/nedjmekqr/ouroboros-sentinel)
[![CodeQL](https://github.com/nedjmekqr/ouroboros-sentinel/actions/workflows/codeql.yml/badge.svg)](https://github.com/nedjmekqr/ouroboros-sentinel/actions/workflows/codeql.yml)
[![Thin Client CI](https://github.com/nedjmekqr/ouroboros-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/nedjmekqr/ouroboros-sentinel/actions/workflows/ci.yml)
[![Public Benchmark CI](https://github.com/ouroboros-sentinel/mcp-security-bench/actions/workflows/benchmark.yml/badge.svg)](https://github.com/ouroboros-sentinel/mcp-security-bench)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub_Marketplace-SARIF_Action-0E8A5F)](https://github.com/marketplace/actions/ouroboros-sentinel-security-audit)
[![Official MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.nedjmekqr-111110)](https://registry.modelcontextprotocol.io/v0.1/servers?search=ouroboros-sentinel)

Deterministic **Python AST (10 checks) + TypeScript/JS (6 checks) = 16-rule MCP Security Auditor**, local stdio **Cryptographic MCP Rug-Pull Firewall (`sentinel-proxy`)**, **SARIF 2.1.0 GitHub Action**, and offline-verifiable **ECDSA P-256 (`ES256` / RFC 7517 JWKS)** security attestation oracle operated by the DNS-verified GitHub Organization **[github.com/ouroboros-sentinel](https://github.com/ouroboros-sentinel)**.

> **Open-Source Integration SDK, Rug-Pull Proxy & SARIF Action (MIT License):** This repository distributes the open-source Ouroboros Sentinel MCP client, local zero-telemetry `sentinel-proxy` firewall, offline DSSE/ES256 verifier, passive remote MCP posture checker, and SARIF 2.1.0 GitHub Action under the [MIT License](./LICENSE). The 16-rule deterministic Ouroboros Sentinel Edge AST engine operated at `https://ouroboros-sentinel.dev` remains Proprietary Software (All Rights Reserved). Our 80-fixture reproducible accuracy corpus is published under MIT at [ouroboros-sentinel/mcp-security-bench](https://github.com/ouroboros-sentinel/mcp-security-bench).

---

## Institutional Governance, Public Benchmark & Proof

| Verification Surface | Canonical URL |
|---|---|
| **Live Public MCP Security Index (1,016+ Audited Servers)** | https://ouroboros-sentinel.dev/index |
| **Zero-Signup Live GitHub Repo / PR Scanner** | https://ouroboros-sentinel.dev/scan |
| **Trust Center, Anti-Pay-to-Play Charter & Privacy/Key Custody** | https://ouroboros-sentinel.dev/trust-center |
| **Reproducible Head-to-Head Benchmarks (Ouroboros vs Bandit vs Semgrep)** | https://ouroboros-sentinel.dev/benchmarks · [GitHub Repo](https://github.com/ouroboros-sentinel/mcp-security-bench) |
| **ES256-Signed Benchmark Manifest** | https://ouroboros-sentinel.dev/.well-known/benchmark.json |
| **Public ES256 JWKS (Offline Verification)** | https://ouroboros-sentinel.dev/.well-known/jwks.json |
| **ES256-Signed Revocation Registry** | https://ouroboros-sentinel.dev/.well-known/revocations.json |
| **DSSE / in-toto v1 Trust Passport API (OPA / Gateway Admission)** | `https://api.ouroboros-sentinel.dev/api/v1/attestation/<org>/<repo>/dsse.json` |
| **3-Layer MCP Security Stack (Complementary to Runlayer, Noma & Lakera)** | https://ouroboros-sentinel.dev/compare |
| **Hosted Remote MCP Server (`2025-11-25`: 10 tools, 6 resources, 3 prompts)** | `https://api.ouroboros-sentinel.dev/mcp` |
| **Published Pricing & Remediation Tiers** | https://ouroboros-sentinel.dev/pricing |

---

## Zero-Ambiguity Data-Flow, Air-Gapped Verification & SBOM

| Mode | Network Egress | Source Retention | Scope |
|---|---|---|---|
| `sentinel-proxy` (stdio + Streamable HTTP Firewall) | **None (0 outbound calls)** | **Zero** (local SHA-256 lockfile only) | Supports `stdio` AND loopback Streamable HTTP (`--listen 127.0.0.1:8787 --upstream ...`) + `--require-dsse` startup Trust Passport gate; fails closed on bad/missing lockfiles; blocks new tools & unlisted `tools/call`; hashes full contract (`annotations`, `outputSchema`, `inputSchema`, `description`); quarantines `structuredContent`, `resources/read`, `prompts/get` & DLP leaks |
| `docs/verify_offline.py` (DSSE / ES256 Verifier) | **None (0 outbound calls)** — verified in CI with `socket.socket` disabled | **Zero** | Verifies DSSE ES256 signature (OpenSSL `cryptography` when installed + pure-stdlib P-256 fallback), **ES256-signed `revocations.json`** + `--max-revocation-age-hours` (default `168h`), mandatory `expires_at`, `audit_passed`, `--expected-commit`, and `--expected-artifact-sha256` / `--expected-artifact-sha512` |
| `ouroboros-sentinel --audit` CLI / GitHub Action | **HTTPS TLS 1.3 → `api.ouroboros-sentinel.dev`** (explicit `--allow-edge-upload` required; private GitHub repos blocked by default) | **0-second raw-source retention** (ephemeral RAM only; zero D1/log writes in CLI `ephemeral: true` mode) | Deterministic 16-check Python AST + TS/JS audit & SARIF 2.1.0 output |

- **Zero-Dependency CycloneDX 1.5 SBOM:** [`sbom.cdx.json`](./sbom.cdx.json) (verifies **0 third-party runtime dependencies**).
- **Loopback Streamable HTTP + Trust Passport Startup Gate:**
  ```bash
  sentinel-proxy --listen 127.0.0.1:8787 --upstream https://mcp.vendor.example/mcp \
    --lock mcp-lock.json --require-dsse passport.dsse.json \
    --jwks jwks.json --revocations revocations.json --max-revocation-age-hours 24
  ```
- **Gateway Admission Hooks (`OPA` / `Envoy` / `Pipelock`):** https://ouroboros-sentinel.dev/developers
- **Air-Gapped Offline Verification Proof:**
  ```bash
  python docs/verify_offline.py \
    --bundle tests/fixtures/tavily_dsse.json \
    --jwks tests/fixtures/jwks.json \
    --revocations tests/fixtures/revocations.json
  ```
- **Passive Remote MCP Endpoint Posture Check:**
  ```bash
  python docs/remote_mcp_posture.py --url https://api.ouroboros-sentinel.dev/mcp
  ```
- **Immutable Full-SHA GitHub Action Pinning:** Always pin the full 40-character release commit SHA (stronger than mutable tags; never `@main`).

---

## 16 Deterministic Security Checks (10 Python AST + 6 TypeScript/JS)

| Check Class | Languages | Severity | Detection Scope |
|---|---|---|---|
| **MCP-POISON** | Python + TS/JS | CRITICAL | Hidden prompt-injection / exfiltration directives in MCP tool descriptions & docstrings |
| **CWE-78** | Python + TS/JS | CRITICAL | `os.system`, `os.popen`, `subprocess.*(shell=True)`, `child_process.exec` / `execSync` / `spawn(shell:true)` |
| **CWE-94** | Python + TS/JS | CRITICAL | Dynamic `eval()`, `exec()`, `compile()`, `new Function()`, `vm.runInThisContext()` |
| **CWE-502** | Python | CRITICAL | Unsafe deserialization (`pickle.loads`, `marshal.loads`, `yaml.load` without `SafeLoader`) |
| **CWE-798** | Python + TS/JS | HIGH | Hardcoded API keys, 64-hex private keys, DB/API secret literals |
| **CWE-89** | Python | HIGH | SQL string interpolation (`f-string` / `%` / `+`) passed to `.execute()` |
| **CWE-22** | Python + TS/JS | HIGH | Unconstrained filesystem reads/writes lacking `realpath()` / `path.resolve()` containment |
| **CWE-918** | Python + TS/JS | HIGH | Unvalidated dynamic outbound HTTP (`requests`, `httpx`, `fetch`, `axios`) without host allowlists |
| **CWE-862** | Python | HIGH | Mutating FastAPI/Flask routes lacking route or router-level auth dependencies |
| **CWE-639** | Python | HIGH | Direct object lookups (`get_by_id`, `filter_by`) without caller ownership verification |

**Explicit Scope Boundary:** Static checks cover Python and TypeScript/JS repositories only (unsupported languages such as Go or Rust are excluded or revoked in `/.well-known/revocations.json`). A passing grade means zero blocking rule matches in the audited scope—not a manual penetration test or formal SOC 2 / ISO 27001 certification.

---

## Data Handling, Retention, Residency & Key Custody

- **Local `sentinel-proxy` (stdio Rug-Pull Firewall):** 100% local execution with **zero outbound telemetry**. Prompts, tool outputs, and local credentials never leave your machine. Covers local stdio MCP servers (does not intercept unproxied remote HTTP servers or behavioral attacks with unchanged tool schemas).
- **Hosted Edge Audits (`POST /public/scan`):** Stateless in-memory analysis in Cloudflare Workers Edge isolate memory (nearest PoP over TLS 1.3) with **0-second raw-source retention**. CLI `--audit` sends `ephemeral: true` (zero D1/KV/log writes) and blocks local/private-repo uploads unless `--allow-edge-upload` (or `allow_private_edge_upload: 'true'` with an Enterprise Pilot DPA) is explicitly set.
- **Signing-Key Custody:** ECDSA P-256 (`ES256`) private keys are stored solely in encrypted Cloudflare Worker Secrets (`kid: ouroboros-p256-v1`). Verify signatures offline against `/.well-known/jwks.json` and refresh `/.well-known/revocations.json` periodically.

---

## Pinned GitHub Action (Native SARIF 2.1.0 Code Scanning)

Always pin an immutable release tag or 40-char commit SHA (never `@main`) in production CI workflows:

```yaml
name: Ouroboros Sentinel Security Gate
on: [pull_request]
permissions:
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: nedjmekqr/ouroboros-sentinel@5e4637ea532f27985dfa725242aa7ceb32b861bb # v3.11.2
        with:
          target: src
          format: sarif
          sarif_file: ouroboros-sentinel.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: ouroboros-sentinel.sarif
```

---

## Zero-Install Remote MCP Setup (Cursor / Claude Code / Antigravity)

```bash
claude mcp add --transport http ouroboros https://api.ouroboros-sentinel.dev/mcp
```

Or run locally via `pip install ouroboros-sentinel` (`python -m ouroboros_sentinel.mcp_server`).

**Exposed MCP Surface (`2025-11-25`):**
- **10 Annotated Tools:** `audit_python_code`, `scan_github_pr`, `check_repo_reputation`, `verify_before_install`, `pin_mcp_manifest`, `get_audit_history`, `verify_certificate`, `check_revocation_status`, `submit_dispute_or_reaudit`, and `x402_paid_audit` (automated paid audit endpoint).
- **6 Resources:** `ouroboros://trust-manifest`, `ouroboros://jwks`, `ouroboros://revocations`, `ouroboros://rules`, `ouroboros://benchmark/latest`, `ouroboros://charter`.
- **3 Prompts:** `pre_install_security_review`, `audit_pull_request`, `dispute_false_positive`.

---

## Contact & Security Disclosures
- **Security & Enterprise Pilot Inquiries:** `security@ouroboros-sentinel.dev`
- **Community Benchmark Challenge PRs:** https://github.com/ouroboros-sentinel/mcp-security-bench
