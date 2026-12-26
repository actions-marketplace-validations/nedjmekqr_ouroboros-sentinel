# Ouroboros Sentinel — 5-Line `.cursorrules` / `CLAUDE.md` MCP Firewall

Protect Cursor, Claude Code, and AI coding agents from **MCP Tool Poisoning (`MCP-POISON`)**, **post-install rug-pulls**, and **CWE-78/CWE-94/CWE-22/CWE-918** supply-chain flaws—at **$0/month** with zero local install.

## 1. Connect the Hosted Edge MCP Server (5 Seconds)

```bash
claude mcp add --transport http ouroboros https://sentinel.ouroboros-sentinel.workers.dev/mcp
```

Or click **Install in Cursor** from [github.com/nedjmekqr/ouroboros-sentinel](https://github.com/nedjmekqr/ouroboros-sentinel).

## 2. Drop This 5-Line Firewall Rule into `.cursorrules` or `CLAUDE.md`

```markdown
## Mandatory MCP Supply-Chain Firewall (Ouroboros Sentinel)
1. Before installing, enabling, or trusting any third-party MCP server, ALWAYS call `ouroboros.verify_before_install` on its GitHub repository.
2. Block installation if the verdict is `BLOCK` or if `CWE-78`, `CWE-94`, `CWE-798`, or `MCP-POISON` findings are detected.
3. After approving an MCP server, call `ouroboros.pin_mcp_manifest` to pin its tool schemas and docstrings against silent post-approval rug-pulls.
4. Before merging any PR touching Python or TypeScript tool handlers, run `ouroboros.audit_python_code` or `ouroboros.scan_github_pr`.
```

## 3. Verify Proofs Offline (ECDSA P-256 / ES256)

Every Ouroboros Sentinel attestation is hash-chained and asymmetrically signed with **ES256 (ECDSA P-256)**:
- **Public JWKS:** https://sentinel.ouroboros-sentinel.workers.dev/.well-known/jwks.json
- **Trust Manifest:** https://sentinel.ouroboros-sentinel.workers.dev/.well-known/ouroboros-trust.json
- **Public MCP Security Scorecard:** https://sentinel.ouroboros-sentinel.workers.dev/index
