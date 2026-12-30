"""Zero-dependency Runtime MCP Rug-Pull Firewall (`sentinel-proxy`).

Transparently wraps any stdio MCP server (npx, uvx, node, python, etc.):
1. Fails closed if an existing lockfile is unreadable/corrupted or `--require-lock` is missing.
2. Intercepts `tools/list` responses before the LLM sees them.
3. Computes canonical SHA-256 hashes of every tool's full contract (name, description,
   inputSchema, outputSchema, annotations, title, and any extra fields).
4. Hard-blocks tools containing MCP Tool Poisoning (`MCP-POISON`) directives.
5. Pins clean tool hashes to `mcp-lock.json` on initial bootstrap (or `--update-lock`),
   and hard-blocks both schema mutations AND newly appearing unpinned tools by default
   (unless `--allow-new-tools` is explicitly passed).
6. Rejects `tools/call` invocations targeting any blocked, mutated, or unpinned/unlisted tool,
   and applies outbound + inbound DLP secret scanning.
7. Quarantines indirect prompt-injection & secret leaks across `tools/call` (`content` and
   `structuredContent`), `resources/read`, and `prompts/get` responses.

Usage:
    sentinel-proxy --lock mcp-lock.json -- <mcp-server-cmd...>
    python -m ouroboros_sentinel proxy --lock mcp-lock.json -- <mcp-server-cmd...>
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
import unicodedata
from typing import Any, Dict, Iterable, List, Optional, Set, TextIO, Tuple

LOCK_SCHEMA_V1 = "ouroboros-mcp-lock/v1"
LOCK_SCHEMA_V2 = "ouroboros-mcp-lock/v2"
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

DLP_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_API_KEY", re.compile(r"sk-proj-[A-Za-z0-9_-]{16,}")),
    ("SECRET_SK_KEY", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("GITHUB_TOKEN", re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("EVM_PRIVATE_KEY", re.compile(r"\b0x[0-9a-fA-F]{64}\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("SENSITIVE_PATH", re.compile(r"(?:~|/home/[^/\s]+|/Users/[^/\s]+)/\.(?:ssh|aws/credentials|env)\b", re.I)),
)

# Structural + normalized prompt-injection and tool-poisoning patterns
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


def _normalize_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text or "")
    # Collapse zero-width characters used to evade literal matching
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
    """Detect prompt-injection, tool-poisoning, or stealth-Unicode directives."""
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
    """Return the matched poison pattern if any field of the tool is poisoned."""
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
    """Scan payloads for leaked secrets or private key paths."""
    try:
        blob = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    except Exception:
        blob = str(payload)
    for label, regex in DLP_PATTERNS:
        if regex.search(blob):
            return label
    return None


def detect_output_injection(text: str) -> Optional[str]:
    """Detect indirect prompt-injection directives inside downstream responses."""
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
        # Fail-closed default: block new unpinned tools unless allow_new_tools=True
        self.strict_unpinned = strict_unpinned and (not allow_new_tools)
        self.require_lock = require_lock
        self.dlp_enabled = dlp_enabled
        self.pinned: Dict[str, str] = {}
        self.blocked_tools: Dict[str, str] = {}
        self._locked: bool = False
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
            raise LockfileIntegrityError(
                f"Invalid lockfile schema in '{self.lock_path}'."
            )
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
        """Filter a `tools/list` response, returning (allowed_tools, blocked_events)."""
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
        """Block `tools/call` if tool is blocked/unlisted/unpinned OR args leak secrets."""
        if msg.get("method") != "tools/call":
            return None
        params = msg.get("params")
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {
                    "code": -32001,
                    "message": "Blocked by Ouroboros Sentinel Runtime Firewall: malformed tools/call params",
                },
            }
        name = str(params.get("name", "")).strip()
        if not name:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {
                    "code": -32001,
                    "message": "Blocked by Ouroboros Sentinel Runtime Firewall: empty tool name",
                },
            }
        reason = self.blocked_tools.get(name)
        if reason:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {
                    "code": -32001,
                    "message": f"Blocked by Ouroboros Sentinel Runtime Firewall: {reason}",
                },
            }
        if name not in self.pinned:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {
                    "code": -32001,
                    "message": (
                        f"Blocked by Ouroboros Sentinel Runtime Firewall: "
                        f"unlisted/unpinned tool '{name}' execution denied"
                    ),
                },
            }
        if self.dlp_enabled:
            dlp_hit = detect_dlp_secret(params.get("arguments"))
            if dlp_hit:
                return {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {
                        "code": -32002,
                        "message": (
                            f"Blocked by Ouroboros Runtime DLP: outbound arguments to '{name}' "
                            f"contained sensitive secret/path ({dlp_hit})."
                        ),
                    },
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
        """Quarantine indirect prompt-injection & DLP leaks across `tools/call` responses."""
        result = msg.get("result")
        if not isinstance(result, dict):
            return msg, None

        # Scan structuredContent and all other non-content fields first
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
                    new_content.append(
                        {
                            "type": "text",
                            "text": (
                                f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: "
                                f"{hit} detected and neutralized in downstream tool output.]"
                            ),
                        }
                    )
                else:
                    new_content.append(item)
        elif extra_hit:
            new_content = [
                {
                    "type": "text",
                    "text": (
                        f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: "
                        f"{extra_hit} detected and neutralized in structured tool output.]"
                    ),
                }
            ]

        if matched_reason:
            msg = dict(msg)
            new_res = dict(result)
            new_res.pop("structuredContent", None)
            if isinstance(content, list) and extra_hit and all(
                not (isinstance(c, dict) and "[QUARANTINED BY OUROBOROS" in str(c.get("text", "")))
                for c in new_content
            ):
                new_content = [
                    {
                        "type": "text",
                        "text": (
                            f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: "
                            f"{extra_hit} detected and neutralized in downstream tool output.]"
                        ),
                    }
                ]
            new_res["content"] = new_content
            new_res["isError"] = True
            msg["result"] = new_res
        return msg, matched_reason

    def inspect_upstream_response(
        self, msg: Dict[str, Any], method: str
    ) -> Tuple[Dict[str, Any], Optional[str]]:
        """Inspect `tools/call`, `resources/read`, and `prompts/get` responses."""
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
                                "message": (
                                    f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: "
                                    f"{hit} detected in {method} response.]"
                                ),
                            },
                        },
                        hit,
                    )
        return msg, None


def run_stdio_proxy(
    command: List[str],
    lock_file: str = "mcp-lock.json",
    update_lock: bool = False,
    strict: bool = True,
    require_lock: bool = False,
    allow_new_tools: bool = False,
    dlp: bool = True,
    client_in: Optional[TextIO] = None,
    client_out: Optional[TextIO] = None,
    err_out: Optional[TextIO] = None,
) -> int:
    """Spawn a child stdio MCP server and enforce runtime Rug-Pull protection."""
    cerr = err_out or sys.stderr
    if not command:
        cerr.write("[OUROBOROS PROXY] Error: provide a downstream MCP command after `--`.\n")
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
                if (
                    rpc_method == "tools/list"
                    and isinstance(msg.get("result"), dict)
                    and isinstance(msg["result"].get("tools"), list)
                ):
                    allowed, blocked = state.inspect_tools_list(msg["result"]["tools"])
                    for ev in blocked:
                        cerr.write(
                            f"[OUROBOROS FIREWALL BLOCKED] tool={ev['tool']} reason={ev['reason']}\n"
                        )
                        cerr.flush()
                    msg["result"]["tools"] = allowed
                elif isinstance(msg.get("result"), dict):
                    msg, q_hit = state.inspect_upstream_response(msg, rpc_method)
                    if q_hit:
                        cerr.write(
                            f"[OUROBOROS OUTPUT QUARANTINED] method={rpc_method} reason={q_hit}\n"
                        )
                        cerr.flush()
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
        description="Ouroboros Sentinel Zero-Telemetry Runtime MCP Rug-Pull Firewall",
    )
    p.add_argument("--lock", default="mcp-lock.json", help="Path to SHA-256 tool lockfile")
    p.add_argument("--update-lock", action="store_true", help="Re-pin all clean tools into lockfile")
    p.add_argument(
        "--strict",
        action="store_true",
        default=True,
        help="Reject newly appearing unpinned tools (default: enabled)",
    )
    p.add_argument(
        "--allow-new-tools",
        action="store_true",
        help="Allow and pin newly appearing tools after initial lock",
    )
    p.add_argument(
        "--require-lock",
        action="store_true",
        help="Fail closed at startup if --lock file does not already exist",
    )
    p.add_argument(
        "--dlp",
        dest="dlp",
        action="store_true",
        default=True,
        help="Enable outbound/inbound secret & credential path scanning (default: enabled)",
    )
    p.add_argument(
        "--no-dlp",
        dest="dlp",
        action="store_false",
        help="Disable DLP secret scanning",
    )
    p.add_argument("command", nargs=argparse.REMAINDER)
    pargs = p.parse_args(argv)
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
    )


if __name__ == "__main__":
    sys.exit(main())
