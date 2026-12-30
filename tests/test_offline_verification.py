"""Air-gapped offline DSSE / in-toto v1 ES256 verification test suite.

Blocks all outbound sockets to prove zero network egress while verifying:
  1. VALID     -> exit code 0 (live ES256 signature for tavily-ai/tavily-mcp)
  2. TAMPERED  -> exit code 2 (1-byte payload mutation rejected)
  3. EXPIRED   -> exit code 3 (past 30-day freshness window rejected)
  4. REVOKED   -> exit code 4 (live revoked github/github-mcp-server nonce #317 rejected)
"""

from __future__ import annotations

import base64
import copy
import json
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT / "docs"))

import verify_offline  # noqa: E402


def _block_network(*_args, **_kwargs):
    raise RuntimeError("EGRESS_BLOCKED: offline verification must not open sockets")


class TestOfflineDSSEVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.jwks = json.loads((FIXTURES / "jwks.json").read_text(encoding="utf-8"))
        cls.revocations = json.loads((FIXTURES / "revocations.json").read_text(encoding="utf-8"))
        cls.valid_bundle = json.loads((FIXTURES / "tavily_dsse.json").read_text(encoding="utf-8"))
        cls.revoked_bundle = json.loads((FIXTURES / "github_revoked_dsse.json").read_text(encoding="utf-8"))

    def test_valid_dsse_passes_airgapped(self) -> None:
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, stmt = verify_offline.verify_bundle(
                self.valid_bundle, self.jwks, self.revocations, now=1798600000
            )
        self.assertEqual(code, 0, msg)
        self.assertIsNotNone(stmt)
        self.assertEqual(stmt["predicate"]["repository"], "tavily-ai/tavily-mcp")

    def test_tampered_payload_rejected_airgapped(self) -> None:
        tampered = copy.deepcopy(self.valid_bundle)
        raw = bytearray(base64.b64decode(tampered["payload"]))
        raw[-2] ^= 0x01  # flip 1 bit in signed statement
        tampered["payload"] = base64.b64encode(bytes(raw)).decode("ascii")
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, _ = verify_offline.verify_bundle(
                tampered, self.jwks, self.revocations, now=1798600000
            )
        self.assertEqual(code, 2, msg)
        self.assertIn("SIGNATURE_INVALID", msg)

    def test_expired_attestation_rejected_airgapped(self) -> None:
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, _ = verify_offline.verify_bundle(
                self.valid_bundle, self.jwks, self.revocations, now=1900000000
            )
        self.assertEqual(code, 3, msg)
        self.assertIn("EXPIRED", msg)

    def test_revoked_github_mcp_server_rejected_airgapped(self) -> None:
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, _ = verify_offline.verify_bundle(
                self.revoked_bundle, self.jwks, self.revocations, now=1798600000
            )
        self.assertEqual(code, 4, msg)
        self.assertIn("REVOKED", msg)


if __name__ == "__main__":
    unittest.main()
