"""Thin Edge CLI for Ouroboros Sentinel (Python/TS/JS audit + SARIF 2.1.0).

Calls the hosted Cloudflare Edge Oracle (`https://api.ouroboros-sentinel.dev`)
with zero external dependencies and ephemeral (0-second raw-source retention) mode.
Private repositories and local files require explicit `--allow-edge-upload` consent.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request

DEFAULT_EDGE_URL = "https://api.ouroboros-sentinel.dev"
CLIENT_VERSION = "3.11.2"


def _sarif_level(severity: str) -> str:
    sev = str(severity).upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def build_sarif_report(file_results: List[tuple[str, Dict[str, Any]]]) -> Dict[str, Any]:
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for uri, audit in file_results:
        for f in audit.get("findings", []) or []:
            rule_id = str(f.get("cwe_id", "SECURITY"))
            sev = str(f.get("severity", "HIGH"))
            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": f"Ouroboros Sentinel {rule_id}"},
                    "defaultConfiguration": {"level": _sarif_level(sev)},
                }
            results.append(
                {
                    "ruleId": rule_id,
                    "level": _sarif_level(sev),
                    "message": {"text": str(f.get("message", rule_id))},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": max(1, int(f.get("lineno") or 1))},
                            }
                        }
                    ],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Ouroboros Sentinel",
                        "version": CLIENT_VERSION,
                        "informationUri": "https://ouroboros-sentinel.dev",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _check_edge_upload_consent(allow_flag: bool) -> Optional[str]:
    """Fail closed unless operator explicitly consents to TLS 1.3 Edge transmission."""
    env_allow = os.environ.get("OUROBOROS_ALLOW_EDGE_UPLOAD", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    consented = allow_flag or env_allow

    if os.environ.get("GITHUB_ACTIONS") == "true":
        vis = os.environ.get("GITHUB_REPOSITORY_VISIBILITY", "").strip().lower()
        is_private: Optional[bool] = True if vis in ("private", "internal") else (False if vis == "public" else None)
        ev_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
        if ev_path and Path(ev_path).is_file():
            try:
                ev = json.loads(Path(ev_path).read_text(encoding="utf-8"))
                priv_val = (ev.get("repository") or {}).get("private")
                if isinstance(priv_val, bool):
                    is_private = priv_val
            except Exception:
                pass
        if is_private is not False and not env_allow:
            return (
                "Refused: this GitHub Actions repository appears private/internal (or visibility is unknown). "
                "`--audit` transmits target .py/.ts/.js files over TLS 1.3 to api.ouroboros-sentinel.dev "
                "for ephemeral in-memory evaluation (0s retention). Pass `allow_private_edge_upload: 'true'` "
                "(or OUROBOROS_ALLOW_EDGE_UPLOAD=true) only if covered by an Enterprise Pilot DPA."
            )
        if not consented:
            return (
                "Refused: pass `--allow-edge-upload` (or set OUROBOROS_ALLOW_EDGE_UPLOAD=true) "
                "to confirm TLS 1.3 transmission to api.ouroboros-sentinel.dev."
            )
        return None

    if not consented:
        return (
            "Refused: `--audit` transmits target .py/.ts/.js files over TLS 1.3 to "
            "api.ouroboros-sentinel.dev for ephemeral in-memory AST analysis (0s raw-source retention, "
            "zero ledger writes). Re-run with `--allow-edge-upload` (or OUROBOROS_ALLOW_EDGE_UPLOAD=true) "
            "for non-sensitive code, or contact security@ouroboros-sentinel.dev for an Enterprise Pilot DPA."
        )
    return None


def _scan_edge(edge_url: str, code: str) -> Dict[str, Any]:
    req = urllib.request.Request(
        f"{edge_url.rstrip('/')}/public/scan",
        data=json.dumps({"code": code, "ephemeral": True}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"Ouroboros-Sentinel-CLI/{CLIENT_VERSION}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("audit"), dict):
        raise ValueError("Malformed Edge response: missing 'audit' object")
    return data


def run_audit(
    target_path: str,
    output_format: str = "json",
    output_file: Optional[str] = None,
    allow_edge_upload: bool = False,
) -> int:
    consent_err = _check_edge_upload_consent(allow_edge_upload)
    if consent_err:
        print(consent_err, file=sys.stderr)
        return 2

    edge_url = os.environ.get("OUROBOROS_EDGE_URL", DEFAULT_EDGE_URL).strip() or DEFAULT_EDGE_URL
    target = Path(target_path)
    exts = {".py", ".ts", ".tsx", ".js", ".mjs"}
    if target.is_dir():
        paths = sorted(
            p for p in target.rglob("*")
            if p.is_file()
            and p.suffix.lower() in exts
            and ".venv" not in p.parts
            and "node_modules" not in p.parts
            and "__pycache__" not in p.parts
        )
    else:
        paths = [target]

    file_results: List[tuple[str, Dict[str, Any]]] = []
    all_passed = True
    for p in paths:
        src = p.read_text(encoding="utf-8", errors="replace")
        try:
            res = _scan_edge(edge_url, src)
        except Exception as exc:
            print(f"[OUROBOROS CLI ERROR] Edge scan failed for {p}: {exc}", file=sys.stderr)
            return 2
        audit = res["audit"]
        if not audit.get("passed", False):
            all_passed = False
        file_results.append((p.as_posix(), audit))

    if output_format == "sarif":
        payload: Any = build_sarif_report(file_results)
    elif len(file_results) == 1:
        payload = file_results[0][1]
    else:
        payload = {
            "passed": all_passed,
            "files_scanned": len(file_results),
            "reports": {uri: rep for uri, rep in file_results},
        }

    rendered = json.dumps(payload, indent=2)
    if output_file:
        Path(output_file).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0 if all_passed else 1


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "audit-mcp-config":
        from .config_auditor import run_audit_mcp_config

        p = argparse.ArgumentParser(
            prog="ouroboros-sentinel audit-mcp-config",
            description="Audit local Cursor / Claude Desktop MCP configs against the Ouroboros Security Index",
        )
        p.add_argument("--config", default=None)
        p.add_argument("--offline", action="store_true")
        pargs = p.parse_args(raw_argv[1:])
        return run_audit_mcp_config(config_path=pargs.config, offline=pargs.offline)

    if raw_argv and raw_argv[0] == "proxy":
        from .proxy import main as proxy_main

        return proxy_main(raw_argv[1:])

    parser = argparse.ArgumentParser(
        prog="ouroboros-sentinel",
        description="Ouroboros Sentinel Thin Edge Security CLI & MCP Client",
    )
    parser.add_argument(
        "--audit", metavar="PATH", help="Audit a Python/TS/JS file or directory via the Edge Oracle"
    )
    parser.add_argument(
        "--allow-edge-upload",
        action="store_true",
        help="Confirm TLS 1.3 upload of target source files to api.ouroboros-sentinel.dev (0s retention)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "sarif"),
        default="json",
        help="Output format for --audit (default: json; use sarif for GitHub Code Scanning)",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Optional output file path for --audit results",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Start the stdio MCP server (equivalent to python -m ouroboros_sentinel.mcp_server)",
    )
    args = parser.parse_args(argv)

    if args.mcp:
        from .mcp_server import main as mcp_main
        return mcp_main()

    if args.audit:
        return run_audit(
            args.audit,
            output_format=args.format,
            output_file=args.output,
            allow_edge_upload=args.allow_edge_upload,
        )

    parser.print_help()
    return 0
