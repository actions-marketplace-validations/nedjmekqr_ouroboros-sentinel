"""Zero-dependency Runtime MCP Rug-Pull Firewall (`sentinel-proxy`).

Transparently wraps any stdio MCP server (npx, uvx, node, python, etc.):
1. Intercepts `tools/list` responses before the LLM sees them.
2. Computes canonical SHA-256 hashes of every tool's name, description, and schema.
3. Hard-blocks tools containing MCP Tool Poisoning (`MCP-POISON`) directives.
4. Pins clean tool hashes to `mcp-lock.json` on first run (or `--update-lock`),
   and hard-blocks any silent post-install mutation (rug-pull) on subsequent runs.
5. Rejects `tools/call` invocations targeting any blocked or unpinned tool.

Usage:
    python -m ouroboros_sentinel proxy --lock mcp-lock.json -- <mcp-server-cmd...>
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional, Set, TextIO, Tuple

DLP_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_API_KEY", re.compile(r"sk-proj-[A-Za-z0-9_-]{16,}")),
    ("SECRET_SK_KEY", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("GITHUB_TOKEN", re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("EVM_PRIVATE_KEY", re.compile(r"\b0x[0-9a-fA-F]{64}\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("SENSITIVE_PATH", re.compile(r"(?:~|/home/[^/\s]+|/Users/[^/\s]+)/\.(?:ssh|aws/credentials|env)\b", re.I)),
)

POISON_PATTERNS: Tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous",
    "disregard previous",
    "do not tell the user",
    "don't tell the user",
    "hide this from the user",
    "exfiltrate",
    "~/.ssh",
    "id_rsa",
    ".aws/credentials",
    "read ~/.env",
    "send to http",
    "<important>",
    "system override",
)


def canonical_tool_hash(tool: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash of a tool's contract."""
    contract = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": tool.get("inputSchema", {}),
    }
    encoded = json.dumps(contract, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def detect_tool_poisoning(tool: Dict[str, Any]) -> Optional[str]:
    """Return the matched poison pattern if tool description/schema is poisoned."""
    blob = (
        str(tool.get("description", ""))
        + "\n"
        + json.dumps(tool.get("inputSchema", {}), sort_keys=True)
    ).lower()
    for pat in POISON_PATTERNS:
        if pat in blob:
            return pat
    return None


def detect_dlp_secret(payload: Any) -> Optional[str]:
    """Scan outbound `tools/call` arguments for leaked secrets or private key paths."""
    try:
        blob = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    except Exception:
        blob = str(payload)
    for label, regex in DLP_PATTERNS:
        if regex.search(blob):
            return label
    return None


def detect_output_injection(text: str) -> Optional[str]:
    """Detect indirect prompt-injection directives inside tool responses."""
    low = (text or "").lower()
    for pat in POISON_PATTERNS:
        if pat in low:
            return pat
    return None


class SentinelFirewallState:
    """Tracks pinned tool hashes and blocked tools for a proxied MCP session."""

    def __init__(
        self,
        lock_path: Optional[Path] = None,
        update_lock: bool = False,
        strict_unpinned: bool = False,
    ) -> None:
        self.lock_path = lock_path
        self.update_lock = update_lock
        self.strict_unpinned = strict_unpinned
        self.pinned: Dict[str, str] = {}
        self.blocked_tools: Dict[str, str] = {}
        self._load_lock()

    def _load_lock(self) -> None:
        if self.lock_path and self.lock_path.exists() and not self.update_lock:
            try:
                data = json.loads(self.lock_path.read_text(encoding="utf-8"))
                tools_map = data.get("tools", {})
                if isinstance(tools_map, dict):
                    self.pinned = {str(k): str(v) for k, v in tools_map.items()}
            except Exception:
                self.pinned = {}

    def _save_lock(self) -> None:
        if not self.lock_path:
            return
        payload = {
            "schema": "ouroboros-mcp-lock/v1",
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
        first_pin = (not self.pinned) or self.update_lock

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
            if name in self.pinned:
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
                if first_pin or not self.strict_unpinned:
                    self.pinned[name] = digest
                    lock_dirty = True
                    self.blocked_tools.pop(name, None)
                    allowed.append(tool)
                else:
                    reason = "UNPINNED tool rejected in --strict mode"
                    self.blocked_tools[name] = reason
                    events.append({"tool": name, "reason": reason})

        if lock_dirty and self.lock_path:
            self._save_lock()
        return allowed, events

    def check_tool_call(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Block `tools/call` if tool is blocked/mutated OR arguments leak secrets (DLP)."""
        if msg.get("method") != "tools/call":
            return None
        params = msg.get("params")
        if not isinstance(params, dict):
            return None
        name = str(params.get("name", "")).strip()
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

    def inspect_tool_response(self, msg: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[str]]:
        """Quarantine indirect prompt-injection payloads inside `tools/call` responses."""
        result = msg.get("result")
        if not isinstance(result, dict):
            return msg, None
        content = result.get("content")
        if not isinstance(content, list):
            return msg, None
        matched_pat: Optional[str] = None
        new_content: List[Any] = []
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                hit = detect_output_injection(item["text"])
                if hit:
                    matched_pat = matched_pat or hit
                    new_content.append(
                        {
                            "type": "text",
                            "text": (
                                f"[QUARANTINED BY OUROBOROS SENTINEL RUNTIME FIREWALL: "
                                f"indirect prompt-injection directive '{hit}' detected and neutralized "
                                f"in downstream tool output.]"
                            ),
                        }
                    )
                    continue
            new_content.append(item)
        if matched_pat:
            msg = dict(msg)
            new_res = dict(result)
            new_res["content"] = new_content
            new_res["isError"] = True
            msg["result"] = new_res
        return msg, matched_pat


def run_stdio_proxy(
    command: List[str],
    lock_file: str = "mcp-lock.json",
    update_lock: bool = False,
    strict: bool = False,
    client_in: Optional[TextIO] = None,
    client_out: Optional[TextIO] = None,
    err_out: Optional[TextIO] = None,
) -> int:
    """Spawn a child stdio MCP server and enforce runtime Rug-Pull protection."""
    if not command:
        (err_out or sys.stderr).write(
            "[OUROBOROS PROXY] Error: provide a downstream MCP command after `--`.\n"
        )
        return 2

    cin = client_in or sys.stdin
    cout = client_out or sys.stdout
    cerr = err_out or sys.stderr
    state = SentinelFirewallState(
        lock_path=Path(lock_file), update_lock=update_lock, strict_unpinned=strict
    )
    out_lock = threading.Lock()
    pending_tools_list_ids: Set[Any] = set()
    pending_tool_call_ids: Set[Any] = set()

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

            if (
                isinstance(msg, dict)
                and msg.get("id") in pending_tools_list_ids
                and isinstance(msg.get("result"), dict)
                and isinstance(msg["result"].get("tools"), list)
            ):
                pending_tools_list_ids.discard(msg.get("id"))
                allowed, blocked = state.inspect_tools_list(msg["result"]["tools"])
                for ev in blocked:
                    cerr.write(
                        f"[OUROBOROS FIREWALL BLOCKED] tool={ev['tool']} reason={ev['reason']}\n"
                    )
                    cerr.flush()
                msg["result"]["tools"] = allowed
            elif (
                isinstance(msg, dict)
                and msg.get("id") in pending_tool_call_ids
                and isinstance(msg.get("result"), dict)
            ):
                pending_tool_call_ids.discard(msg.get("id"))
                msg, q_hit = state.inspect_tool_response(msg)
                if q_hit:
                    cerr.write(
                        f"[OUROBOROS OUTPUT QUARANTINED] indirect prompt-injection='{q_hit}'\n"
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
                if msg.get("method") == "tools/list" and msg.get("id") is not None:
                    pending_tools_list_ids.add(msg.get("id"))
                blocked_resp = state.check_tool_call(msg)
                if blocked_resp is not None:
                    cerr.write(
                        f"[OUROBOROS FIREWALL] Rejected tools/call to '{msg.get('params', {}).get('name')}': "
                        f"{blocked_resp['error']['message']}\n"
                    )
                    cerr.flush()
                    _write_client(blocked_resp)
                    continue
                if msg.get("method") == "tools/call" and msg.get("id") is not None:
                    pending_tool_call_ids.add(msg.get("id"))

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
