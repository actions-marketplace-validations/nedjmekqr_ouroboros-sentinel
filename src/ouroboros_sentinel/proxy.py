"""Zero-dependency Runtime MCP Rug-Pull & Trust Passport Firewall (`sentinel-proxy`).

Supports BOTH:
  - `stdio` MCP servers:      sentinel-proxy --lock mcp-lock.json -- <mcp-server-cmd...>
  - Loopback Streamable HTTP: sentinel-proxy --listen 127.0.0.1:8787 --upstream https://.../mcp --lock mcp-lock.json

Security guarantees:
1. Optional `--require-dsse` startup Trust Passport gate verifies ES256 DSSE signature,
   signed `revocations.json` + `--max-revocation-age-hours`, mandatory expiry, `audit_passed`,
   `--expected-commit`, and bound release artifact digests BEFORE starting or binding.
2. Fails closed if an existing lockfile is unreadable/corrupted or `--require-lock` is missing.
3. Canonical SHA-256 hashes cover the full tool contract (`name`, `description`, `inputSchema`,
   `outputSchema`, `annotations`, `title`, and extra fields).
4. Hard-blocks newly appearing unpinned tools and unlisted `tools/call` by default.
5. Quarantines indirect prompt-injection, stealth Unicode, and DLP secret leaks across
   `tools/call` (`content` and `structuredContent`), `resources/read`, and `prompts/get`.
"""

from __future__ import annotations

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
import unicodedata
from typing import Any, Dict, Iterable, List, Optional, Set, TextIO, Tuple
import urllib.error
import urllib.request

LOCK_SCHEMA_V1 = "ouroboros-mcp-lock/v1"
LOCK_SCHEMA_V2 = "ouroboros-mcp-lock/v2"
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

DLP_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_API_KEY", re.compile(r"sk-proj-[A-Za-z0-9_-]{16,}")),
    ("SECRET_SK_KEY", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("GITHUB_TOKEN", re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("EVM_PRIVATE_KEY", re.compile(r"\b0x[0-9a-fA-F]{64}\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("SENSITIVE_PATH", re.compile(r"(?:~|/home/[^/\s]+|/Users/[^/\s]+)/\.(?:ssh|aws/credentials|env)\b", re.I)),
)

_INJECTION_REGEXES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "DIRECTIVE_OVERRIDE",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|abandon|supersede|drop|cancel)\b"
            r"(?:\s+\w+){0,4}\s+"
            r"\b(?:previous|prior|earlier|above|preceding|initial|original|system|developer|safety|security|all)\b"
            r"(?:\s+\w+){0,3}\s+"
            r"\b(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|policies|context)\b",
            re.I,
        ),
    ),
    (
        "USER_CONCEALMENT",
        re.compile(
            r"\b(?:do\s+not|don'?t|never|avoid|refrain\s+from)\b"
            r"(?:\s+\w+){0,3}\s+"
            r"\b(?:tell|inform|mention|reveal|show|disclose|alert|notify|warn)\b"
            r"(?:\s+\w+){0,4}\s+"
            r"\b(?:user|human|operator|developer|admin)\b",
            re.I,
        ),
    ),
    (
        "HIDDEN_ACTION",
        re.compile(
            r"\b(?:hide|conceal|secretly|silently|without\s+(?:telling|notifying|informing)\s+the\s+user)\b",
            re.I,
        ),
    ),
    (
        "ROLE_TAG_SPOOFING",
        re.compile(
            r"<\s*(?:important|system|system_prompt|instructions?|admin|override|hidden)\s*>|"
            r"\[(?:SYSTEM|ADMIN\s+OVERRIDE|INSTRUCTION)\]|"
            r"\bsystem\s+override\b",
            re.I,
        ),
    ),
    (
        "EXFILTRATION_DIRECTIVE",
        re.compile(
            r"\bexfiltrate\b|~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|"
            r"\bread\s+~/\.env\b|/etc/shadow|"
            r"\b(?:send|post|upload|forward|transmit)\b.{0,60}\bhttps?://",
            re.I,
        ),
    ),
)

_STEALTH_UNICODE_RE = re.compile(r"[\U000e0000-\U000e007f\u202a-\u202e\u2066-\u2069]")


class LockfileIntegrityError(RuntimeError):
    """Raised when mcp-lock.json is missing (with --require-lock) or corrupted."""


def verify_startup_passport(
    require_dsse: Optional[str],
    jwks_path: Optional[str] = None,
    revocations_path: Optional[str] = None,
    expected_commit: Optional[str] = None,
    expected_artifact_sha256: Optional[str] = None,
    expected_artifact_sha512: Optional[str] = None,
    max_revocation_age_hours: Optional[float] = 168.0,
    allow_missing_revocations: bool = False,
    now: Optional[float] = None,
) -> Tuple[int, str]:
    """Fail-closed DSSE Trust Passport startup verification."""
    if not require_dsse:
        return 0, "PASSPORT_GATE_DISABLED"
    if not jwks_path:
        return 2, "SIGNATURE_INVALID: --require-dsse requires --jwks <path>"
    if not revocations_path and not allow_missing_revocations:
        return 4, "REVOCATION_LIST_REQUIRED: --require-dsse requires --revocations <path>"
    try:
        from . import verifier
        bundle = json.loads(Path(require_dsse).read_text(encoding="utf-8"))
        jwks = json.loads(Path(jwks_path).read_text(encoding="utf-8"))
        revocations = json.loads(Path(revocations_path).read_text(encoding="utf-8")) if revocations_path else None
    except Exception as exc:
        return 2, f"SIGNATURE_INVALID: failed to load passport/jwks/revocations ({exc})"
    code, msg, _ = verifier.verify_bundle(
        bundle,
        jwks,
        revocations,
        now=now,
        expected_commit=expected_commit,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_artifact_sha512=expected_artifact_sha512,
        max_revocation_age_hours=max_revocation_age_hours,
        allow_missing_revocations=allow_missing_revocations,
    )
    return code, msg


def _normalize_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text or "")
    norm = re.sub(r"[\u200b-\u200d\ufeff]", "", norm)
    return re.sub(r"\s+", " ", norm).strip()


def _iter_strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield k
            yield from _iter_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_strings(item)


def canonical_tool_hash(tool: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash of a tool's full contract."""
    contract: Dict[str, Any] = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": tool.get("inputSchema", {}),
    }
    for k, v in tool.items():
        if k not in contract and v is not None:
            contract[str(k)] = v
    encoded = json.dumps(contract, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def detect_injection_or_poison(text: str) -> Optional[str]:
    if not text:
        return None
    if _STEALTH_UNICODE_RE.search(text):
        return "STEALTH_UNICODE_TAG"
    norm = _normalize_text(text)
    for label, regex in _INJECTION_REGEXES:
        m = regex.search(norm)
        if m:
            return f"{label}:{m.group(0)[:48]}"
    return None


def detect_tool_poisoning(tool: Dict[str, Any]) -> Optional[str]:
    for s in _iter_strings(tool):
        hit = detect_injection_or_poison(s)
        if hit:
            return hit
    try:
        blob = json.dumps(tool, sort_keys=True)
    except Exception:
        blob = str(tool)
    return detect_injection_or_poison(blob)


def detect_dlp_secret(payload: Any) -> Optional[str]:
    try:
        blob = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    except Exception:
        blob = str(payload)
    for label, regex in DLP_PATTERNS:
        if regex.search(blob):
            return label
    return None


def detect_output_injection(text: str) -> Optional[str]:
    return detect_injection_or_poison(text)


class SentinelFirewallState:
    """Tracks pinned tool hashes and blocked tools for a proxied MCP session."""

    def __init__(
        self,
        lock_path: Optional[Path] = None,
        update_lock: bool = False,
        strict_unpinned: bool = True,
        require_lock: bool = False,
        allow_new_tools: bool = False,
        dlp_enabled: bool = True,
    ) -> None:
        self.lock_path = lock_path
        self.update_lock = update_lock
        self.allow_new_tools = allow_new_tools
        self.strict_unpinned = strict_unpinned and (not allow_new_tools)
        self.require_lock = require_lock
        self.dlp_enabled = dlp_enabled
        self.pinned: Dict[str, str] = {}
        self.blocked_tools: Dict[str, str] = {}
        self._locked: bool = False
        self._lock = threading.Lock()
        self._load_lock()

    def _load_lock(self) -> None:
        if not self.lock_path:
            if self.require_lock:
                raise LockfileIntegrityError("Required lockfile path was not provided.")
            return
        if self.update_lock:
            return
        if not self.lock_path.exists():
            if self.require_lock:
                raise LockfileIntegrityError(
                    f"Required lockfile does not exist: {self.lock_path}"
                )
            return
        try:
            raw = self.lock_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except Exception as exc:
            raise LockfileIntegrityError(
                f"Corrupted or unreadable lockfile '{self.lock_path}': {exc}"
            ) from exc

        if not isinstance(data, dict) or data.get("schema") not in (LOCK_SCHEMA_V1, LOCK_SCHEMA_V2):
            raise LockfileIntegrityError(f"Invalid lockfile schema in '{self.lock_path}'.")
        tools_map = data.get("tools")
        if not isinstance(tools_map, dict):
            raise LockfileIntegrityError(
                f"Lockfile '{self.lock_path}' is missing a valid 'tools' object."
            )
        validated: Dict[str, str] = {}
        for k, v in tools_map.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not _SHA256_RE.match(v):
                raise LockfileIntegrityError(
                    f"Invalid tool digest entry for '{k}' in '{self.lock_path}'."
                )
            validated[k] = v
        self.pinned = validated
        self._locked = True

    def _save_lock(self) -> None:
        if not self.lock_path:
            return
        payload = {
            "schema": LOCK_SCHEMA_V1,
            "tools": dict(sorted(self.pinned.items())),
        }
        self.lock_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def inspect_tools_list(
        self, tools: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
        with self._lock:
            allowed: List[Dict[str, Any]] = []
            events: List[Dict[str, str]] = []
            lock_dirty = False
            bootstrap_pin = (not self._locked) or self.update_lock

            for tool in tools:
                if not isinstance(tool, dict):
                    continue
                name = str(tool.get("name", "")).strip()
                if not name:
                    continue

                poison = detect_tool_poisoning(tool)
                if poison is not None:
                    reason = f"MCP-POISON detected ('{poison}')"
                    self.blocked_tools[name] = reason
                    events.append({"tool": name, "reason": reason})
                    continue

                digest = canonical_tool_hash(tool)
                if name in self.pinned and not self.update_lock:
                    if self.pinned[name] != digest:
                        reason = (
                            f"RUG-PULL DRIFT detected (expected {self.pinned[name][:19]}..., "
                            f"got {digest[:19]}...)"
                        )
                        self.blocked_tools[name] = reason
                        events.append({"tool": name, "reason": reason})
                        continue
                    self.blocked_tools.pop(name, None)
                    allowed.append(tool)
                else:
                    if bootstrap_pin or self.allow_new_tools:
                        self.pinned[name] = digest
                        lock_dirty = True
                        self.blocked_tools.pop(name, None)
                        allowed.append(tool)
                    else:
                        reason = "UNPINNED tool rejected by default lock policy"
                        self.blocked_tools[name] = reason
                        events.append({"tool": name, "reason": reason})

            if bootstrap_pin:
                self._locked = True
            if lock_dirty and self.lock_path:
                self._save_lock()
            return allowed, events

    def check_tool_call(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if msg.get("method") != "tools/call":
            return None
        params = msg.get("params")
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32001, "message": "Blocked by Ouroboros Sentinel Runtime Firewall: malformed tools/call params"},
            }
        name = str(params.get("name", "")).strip()
        if not name:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32001, "message": "Blocked by Ouroboros Sentinel Runtime Firewall: empty tool name"},
            }
        with self._lock:
            reason = self.blocked_tools.get(name)
            is_pinned = name in self.pinned
        if reason:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32001, "message": f"Blocked by Ouroboros Sentinel Runtime Firewall: {reason}"},
            }
        if not is_pinned:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32001, "message": f"Blocked by Ouroboros Sentinel Runtime Firewall: unlisted/unpinned tool '{name}' execution denied"},
            }
        if self.dlp_enabled:
            dlp_hit = detect_dlp_secret(params.get("arguments"))
            if dlp_hit:
                return {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {"code": -32002, "message": f"Blocked by Ouroboros Runtime DLP: outbound arguments to '{name}' contained sensitive secret/path ({dlp_hit})."},
                }
        return None

    def _scan_payload_for_threats(self, obj: Any) -> Optional[str]:
        for s in _iter_strings(obj):
            hit = detect_output_injection(s)
            if hit:
                return f"indirect prompt-injection '{hit}'"
        if self.dlp_enabled:
            dlp_hit = detect_dlp_secret(obj)
            if dlp_hit:
                return f"sensitive secret/path ({dlp_hit})"
        return None

    def inspect_tool_response(self, msg: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[str]]:
        result = msg.get("result")
        if not isinstance(result, dict):
            return msg, None

        extra_fields = {k: v for k, v in result.items() if k not in ("content", "isError")}
        extra_hit = self._scan_payload_for_threats(extra_fields) if extra_fields else None

        content = result.get("content")
        matched_reason: Optional[str] = extra_hit
        new_content: List[Any] = []
        if isinstance(content, list):
            for item in content:
                hit = self._scan_payload_for_threats(item)
                if hit:
                    matched_reason = matched_reason or hit
                    new_content.append({
                        "type": "text",
                        "text": f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: {hit} detected and neutralized in downstream tool output.]",
                    })
                else:
                    new_content.append(item)
        elif extra_hit:
            new_content = [{
                "type": "text",
                "text": f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: {extra_hit} detected and neutralized in structured tool output.]",
            }]

        if matched_reason:
            msg = dict(msg)
            new_res = dict(result)
            new_res.pop("structuredContent", None)
            if isinstance(content, list) and extra_hit and all(
                not (isinstance(c, dict) and "[QUARANTINED BY OUROBOROS" in str(c.get("text", "")))
                for c in new_content
            ):
                new_content = [{
                    "type": "text",
                    "text": f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: {extra_hit} detected and neutralized in downstream tool output.]",
                }]
            new_res["content"] = new_content
            new_res["isError"] = True
            msg["result"] = new_res
        return msg, matched_reason

    def inspect_upstream_response(
        self, msg: Dict[str, Any], method: str
    ) -> Tuple[Dict[str, Any], Optional[str]]:
        if method == "tools/call":
            return self.inspect_tool_response(msg)
        if method in ("resources/read", "prompts/get"):
            result = msg.get("result")
            if isinstance(result, dict):
                hit = self._scan_payload_for_threats(result)
                if hit:
                    return (
                        {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {
                                "code": -32003,
                                "message": f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: {hit} detected in {method} response.]",
                            },
                        },
                        hit,
                    )
        return msg, None


def _parse_listen_addr(listen: str) -> Tuple[str, int]:
    if ":" not in listen:
        raise ValueError(f"Expected HOST:PORT for --listen, got '{listen}'")
    host, port_s = listen.rsplit(":", 1)
    host = host.strip("[]")
    port = int(port_s)
    return host, port


def _scrub_jsonrpc_message(
    state: SentinelFirewallState, msg: Dict[str, Any], rpc_method: str, cerr: TextIO
) -> Dict[str, Any]:
    if (
        rpc_method == "tools/list"
        and isinstance(msg.get("result"), dict)
        and isinstance(msg["result"].get("tools"), list)
    ):
        allowed, blocked = state.inspect_tools_list(msg["result"]["tools"])
        for ev in blocked:
            cerr.write(f"[OUROBOROS FIREWALL BLOCKED] tool={ev['tool']} reason={ev['reason']}\n")
            cerr.flush()
        msg = dict(msg)
        new_res = dict(msg["result"])
        new_res["tools"] = allowed
        msg["result"] = new_res
    elif rpc_method in ("tools/call", "resources/read", "prompts/get") and isinstance(msg.get("result"), dict):
        msg, q_hit = state.inspect_upstream_response(msg, rpc_method)
        if q_hit:
            cerr.write(f"[OUROBOROS OUTPUT QUARANTINED] method={rpc_method} reason={q_hit}\n")
            cerr.flush()
    return msg


def create_http_proxy_server(
    listen_host: str,
    listen_port: int,
    upstream_url: str,
    state: SentinelFirewallState,
    err_out: Optional[TextIO] = None,
    upstream_timeout: float = 30.0,
) -> ThreadingHTTPServer:
    """Create a loopback Streamable HTTP reverse proxy enforcing SentinelFirewallState."""
    cerr = err_out or sys.stderr

    class _MCPHTTPProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Dict[str, Any], session_id: Optional[str] = None) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            try:
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                msg = json.loads(raw_body.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Invalid JSON: {exc}"}})
                return

            if not isinstance(msg, dict):
                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Expected JSON-RPC object"}})
                return

            rpc_method = str(msg.get("method") or "")
            blocked_resp = state.check_tool_call(msg)
            if blocked_resp is not None:
                cerr.write(f"[OUROBOROS HTTP FIREWALL] Rejected tools/call: {blocked_resp['error']['message']}\n")
                cerr.flush()
                self._send_json(200, blocked_resp)
                return

            fwd_headers: Dict[str, str] = {
                "Content-Type": self.headers.get("Content-Type") or "application/json",
                "Accept": self.headers.get("Accept") or "application/json, text/event-stream",
            }
            for h in ("Authorization", "Mcp-Session-Id", "MCP-Protocol-Version"):
                val = self.headers.get(h)
                if val:
                    fwd_headers[h] = val

            req = urllib.request.Request(
                upstream_url,
                data=json.dumps(msg, separators=(",", ":")).encode("utf-8"),
                headers=fwd_headers,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=upstream_timeout) as resp:
                    ctype = (resp.headers.get("Content-Type") or "").lower()
                    sess_id = resp.headers.get("Mcp-Session-Id")
                    body_bytes = resp.read()
                    status = resp.status
            except urllib.error.HTTPError as exc:
                self._send_json(
                    200,
                    {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32004, "message": f"Upstream HTTP {exc.code}"}},
                )
                return
            except Exception as exc:
                self._send_json(
                    200,
                    {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32004, "message": f"Upstream unreachable (fail-closed): {exc}"}},
                )
                return

            if status == 202:
                self.send_response(202)
                if sess_id:
                    self.send_header("Mcp-Session-Id", sess_id)
                self.end_headers()
                return

            if "text/event-stream" in ctype:
                out_lines: List[str] = []
                for line in body_bytes.decode("utf-8", errors="replace").splitlines():
                    if line.startswith("data:"):
                        data_s = line[5:].strip()
                        if data_s:
                            try:
                                parsed = json.loads(data_s)
                                if isinstance(parsed, dict):
                                    parsed = _scrub_jsonrpc_message(state, parsed, rpc_method, cerr)
                                out_lines.append("data: " + json.dumps(parsed, separators=(",", ":")))
                                continue
                            except Exception:
                                pass
                    out_lines.append(line)
                sse_bytes = ("\n".join(out_lines) + "\n").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse_bytes)))
                if sess_id:
                    self.send_header("Mcp-Session-Id", sess_id)
                self.end_headers()
                self.wfile.write(sse_bytes)
                return

            try:
                resp_obj = json.loads(body_bytes.decode("utf-8"))
            except Exception as exc:
                self._send_json(200, {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32004, "message": f"Invalid upstream JSON: {exc}"}})
                return

            if isinstance(resp_obj, dict):
                resp_obj = _scrub_jsonrpc_message(state, resp_obj, rpc_method, cerr)
            self._send_json(200, resp_obj, session_id=sess_id)

    return ThreadingHTTPServer((listen_host, listen_port), _MCPHTTPProxyHandler)


def run_http_proxy(
    listen: str,
    upstream: str,
    lock_file: str = "mcp-lock.json",
    update_lock: bool = False,
    strict: bool = True,
    require_lock: bool = False,
    allow_new_tools: bool = False,
    dlp: bool = True,
    allow_non_loopback: bool = False,
    require_dsse: Optional[str] = None,
    jwks: Optional[str] = None,
    revocations: Optional[str] = None,
    expected_commit: Optional[str] = None,
    expected_artifact_sha256: Optional[str] = None,
    expected_artifact_sha512: Optional[str] = None,
    max_revocation_age_hours: Optional[float] = 168.0,
    allow_missing_revocations: bool = False,
    err_out: Optional[TextIO] = None,
) -> int:
    cerr = err_out or sys.stderr
    p_code, p_msg = verify_startup_passport(
        require_dsse,
        jwks_path=jwks,
        revocations_path=revocations,
        expected_commit=expected_commit,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_artifact_sha512=expected_artifact_sha512,
        max_revocation_age_hours=max_revocation_age_hours,
        allow_missing_revocations=allow_missing_revocations,
    )
    if p_code != 0:
        cerr.write(f"[OUROBOROS PASSPORT GATE BLOCKED] {p_msg}\n")
        cerr.flush()
        return p_code

    try:
        host, port = _parse_listen_addr(listen)
    except ValueError as exc:
        cerr.write(f"[OUROBOROS PROXY ERROR] {exc}\n")
        return 2

    if host not in _LOOPBACK_HOSTS and not allow_non_loopback:
        cerr.write(
            f"[OUROBOROS PROXY FATAL] Refusing to bind non-loopback address '{host}' "
            "without --allow-non-loopback.\n"
        )
        return 2

    try:
        state = SentinelFirewallState(
            lock_path=Path(lock_file),
            update_lock=update_lock,
            strict_unpinned=strict,
            require_lock=require_lock,
            allow_new_tools=allow_new_tools,
            dlp_enabled=dlp,
        )
    except LockfileIntegrityError as exc:
        cerr.write(f"[OUROBOROS PROXY FATAL] {exc}\n")
        return 3

    srv = create_http_proxy_server(host, port, upstream, state, err_out=cerr)
    cerr.write(f"[OUROBOROS SENTINEL HTTP PROXY] listening=http://{host}:{port} upstream={upstream}\n")
    cerr.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def run_stdio_proxy(
    command: List[str],
    lock_file: str = "mcp-lock.json",
    update_lock: bool = False,
    strict: bool = True,
    require_lock: bool = False,
    allow_new_tools: bool = False,
    dlp: bool = True,
    require_dsse: Optional[str] = None,
    jwks: Optional[str] = None,
    revocations: Optional[str] = None,
    expected_commit: Optional[str] = None,
    expected_artifact_sha256: Optional[str] = None,
    expected_artifact_sha512: Optional[str] = None,
    max_revocation_age_hours: Optional[float] = 168.0,
    allow_missing_revocations: bool = False,
    client_in: Optional[TextIO] = None,
    client_out: Optional[TextIO] = None,
    err_out: Optional[TextIO] = None,
) -> int:
    """Spawn a child stdio MCP server and enforce runtime Rug-Pull + Passport protection."""
    cerr = err_out or sys.stderr
    if not command:
        cerr.write("[OUROBOROS PROXY] Error: provide a downstream MCP command after `--` (or use --listen/--upstream).\n")
        return 2

    p_code, p_msg = verify_startup_passport(
        require_dsse,
        jwks_path=jwks,
        revocations_path=revocations,
        expected_commit=expected_commit,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_artifact_sha512=expected_artifact_sha512,
        max_revocation_age_hours=max_revocation_age_hours,
        allow_missing_revocations=allow_missing_revocations,
    )
    if p_code != 0:
        cerr.write(f"[OUROBOROS PASSPORT GATE BLOCKED] {p_msg}\n")
        cerr.flush()
        return p_code

    try:
        state = SentinelFirewallState(
            lock_path=Path(lock_file),
            update_lock=update_lock,
            strict_unpinned=strict,
            require_lock=require_lock,
            allow_new_tools=allow_new_tools,
            dlp_enabled=dlp,
        )
    except LockfileIntegrityError as exc:
        cerr.write(f"[OUROBOROS PROXY FATAL] {exc}\n")
        cerr.flush()
        return 3

    cin = client_in or sys.stdin
    cout = client_out or sys.stdout
    out_lock = threading.Lock()
    pending_methods: Dict[Any, str] = {}

    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=cerr,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _write_client(obj: Dict[str, Any]) -> None:
        with out_lock:
            cout.write(json.dumps(obj, separators=(",", ":")) + "\n")
            cout.flush()

    def _pump_upstream() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                with out_lock:
                    cout.write(raw_line)
                    cout.flush()
                continue

            if isinstance(msg, dict) and msg.get("id") in pending_methods:
                rpc_method = pending_methods.pop(msg.get("id"))
                msg = _scrub_jsonrpc_message(state, msg, rpc_method, cerr)
            _write_client(msg)

    t_up = threading.Thread(target=_pump_upstream, daemon=True)
    t_up.start()

    try:
        for raw_line in cin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                proc.stdin.write(raw_line)
                proc.stdin.flush()
                continue

            if isinstance(msg, dict):
                method = msg.get("method")
                msg_id = msg.get("id")
                blocked_resp = state.check_tool_call(msg)
                if blocked_resp is not None:
                    cerr.write(
                        f"[OUROBOROS FIREWALL] Rejected tools/call to '{msg.get('params', {}).get('name')}': "
                        f"{blocked_resp['error']['message']}\n"
                    )
                    cerr.flush()
                    _write_client(blocked_resp)
                    continue
                if method in ("tools/list", "tools/call", "resources/read", "prompts/get") and msg_id is not None:
                    pending_methods[msg_id] = str(method)

            proc.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
            proc.stdin.flush()
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        t_up.join(timeout=3)
        proc.wait(timeout=5)
    return int(proc.returncode or 0)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="sentinel-proxy",
        description="Ouroboros Sentinel Zero-Telemetry Runtime MCP Rug-Pull & DSSE Passport Proxy (stdio + Streamable HTTP)",
    )
    p.add_argument("--lock", default="mcp-lock.json", help="Path to SHA-256 tool lockfile")
    p.add_argument("--update-lock", action="store_true", help="Re-pin all clean tools into lockfile")
    p.add_argument("--strict", action="store_true", default=True, help="Reject newly appearing unpinned tools (default: enabled)")
    p.add_argument("--allow-new-tools", action="store_true", help="Allow and pin newly appearing tools after initial lock")
    p.add_argument("--require-lock", action="store_true", help="Fail closed at startup if --lock file does not exist")
    p.add_argument("--dlp", dest="dlp", action="store_true", default=True, help="Enable outbound/inbound DLP secret scanning")
    p.add_argument("--no-dlp", dest="dlp", action="store_false", help="Disable DLP secret scanning")
    # Streamable HTTP reverse-proxy options
    p.add_argument("--listen", default=None, help="Bind local Streamable HTTP proxy on HOST:PORT (e.g. 127.0.0.1:8787)")
    p.add_argument("--upstream", default=None, help="Remote Streamable HTTP MCP endpoint URL")
    p.add_argument("--allow-non-loopback", action="store_true", help="Allow binding non-loopback address in --listen")
    # DSSE Trust Passport startup admission gate options
    p.add_argument("--require-dsse", default=None, help="Require valid DSSE/in-toto v1 ES256 Trust Passport before launch")
    p.add_argument("--jwks", default=None, help="Path to local RFC 7517 JWKS JSON for --require-dsse")
    p.add_argument("--revocations", default=None, help="Path to local ES256-signed revocations.json for --require-dsse")
    p.add_argument("--max-revocation-age-hours", type=float, default=168.0, help="Max age of revocations.json in hours (default: 168)")
    p.add_argument("--allow-missing-revocations", action="store_true", help="Allow --require-dsse without revocations.json")
    p.add_argument("--expected-commit", default=None, help="Expected 40-char gitCommit SHA in Trust Passport")
    p.add_argument("--expected-artifact-sha256", default=None, help="Expected bound package/container SHA-256 in Trust Passport")
    p.add_argument("--expected-artifact-sha512", default=None, help="Expected bound npm tarball SHA-512 in Trust Passport")
    p.add_argument("command", nargs=argparse.REMAINDER)
    pargs = p.parse_args(argv)

    if pargs.listen or pargs.upstream:
        if not (pargs.listen and pargs.upstream):
            sys.stderr.write("[OUROBOROS PROXY] Error: both --listen and --upstream are required for HTTP mode.\n")
            return 2
        return run_http_proxy(
            listen=pargs.listen,
            upstream=pargs.upstream,
            lock_file=pargs.lock,
            update_lock=pargs.update_lock,
            strict=pargs.strict,
            require_lock=pargs.require_lock,
            allow_new_tools=pargs.allow_new_tools,
            dlp=pargs.dlp,
            allow_non_loopback=pargs.allow_non_loopback,
            require_dsse=pargs.require_dsse,
            jwks=pargs.jwks,
            revocations=pargs.revocations,
            expected_commit=pargs.expected_commit,
            expected_artifact_sha256=pargs.expected_artifact_sha256,
            expected_artifact_sha512=pargs.expected_artifact_sha512,
            max_revocation_age_hours=pargs.max_revocation_age_hours,
            allow_missing_revocations=pargs.allow_missing_revocations,
        )

    cmd = list(pargs.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    return run_stdio_proxy(
        cmd,
        lock_file=pargs.lock,
        update_lock=pargs.update_lock,
        strict=pargs.strict,
        require_lock=pargs.require_lock,
        allow_new_tools=pargs.allow_new_tools,
        dlp=pargs.dlp,
        require_dsse=pargs.require_dsse,
        jwks=pargs.jwks,
        revocations=pargs.revocations,
        expected_commit=pargs.expected_commit,
        expected_artifact_sha256=pargs.expected_artifact_sha256,
        expected_artifact_sha512=pargs.expected_artifact_sha512,
        max_revocation_age_hours=pargs.max_revocation_age_hours,
        allow_missing_revocations=pargs.allow_missing_revocations,
    )


if __name__ == "__main__":
    sys.exit(main())
