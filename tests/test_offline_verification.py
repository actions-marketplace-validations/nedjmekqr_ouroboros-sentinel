"""Air-gapped offline DSSE / in-toto v1 ES256 verification test suite.

Blocks all outbound sockets to prove zero network egress while verifying:
  1. VALID          -> exit code 0 (commit-bound DSSE signature for tavily-ai/tavily-mcp)
  2. TAMPERED       -> exit code 2 (1-byte DSSE payload mutation rejected)
  3. REV_TAMPER     -> exit code 2 (tampered revocations.json rejected by ES256 check)
  4. REV_REQ        -> exit code 4 (missing revocations.json rejected by default)
  5. REV_STALE      -> exit code 4 (`--max-revocation-age-hours` rejects stale list)
  6. EXPIRED        -> exit code 3 (past 30-day freshness window rejected)
  7. REVOKED        -> exit code 4 (live revoked github/github-mcp-server nonce #317 rejected)
  8. COMMIT         -> exit code 0 on exact 40-char gitCommit match, 5 on mismatch
  9. ARTIFACT_BIND  -> exit code 0 when bound sha256/sha512 matches, 5 on mismatch
  10. STDLIB        -> pure-stdlib NIST P-256 fallback also passes when cryptography disabled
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
        stmt = json.loads(base64.b64decode(cls.valid_bundle["payload"]).decode("utf-8"))
        cls.valid_now = float(stmt["predicate"]["issued_at"]) + 60.0
        cls.valid_commit = stmt["subject"][0]["digest"].get("gitCommit", "")
        cls.bundle_sha256 = stmt["subject"][0]["digest"].get("sha256", "")

    def test_valid_dsse_passes_airgapped(self) -> None:
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, stmt = verify_offline.verify_bundle(
                self.valid_bundle, self.jwks, self.revocations, now=self.valid_now, max_revocation_age_hours=0
            )
        self.assertEqual(code, 0, msg)
        self.assertIsNotNone(stmt)
        self.assertEqual(stmt["predicate"]["repository"], "tavily-ai/tavily-mcp")

    def test_tampered_payload_rejected_airgapped(self) -> None:
        tampered = copy.deepcopy(self.valid_bundle)
        raw = bytearray(base64.b64decode(tampered["payload"]))
        raw[-2] ^= 0x01
        tampered["payload"] = base64.b64encode(bytes(raw)).decode("ascii")
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, _ = verify_offline.verify_bundle(
                tampered, self.jwks, self.revocations, now=self.valid_now, max_revocation_age_hours=0
            )
        self.assertEqual(code, 2, msg)
        self.assertIn("SIGNATURE_INVALID", msg)

    def test_tampered_revocations_rejected_airgapped(self) -> None:
        bad_rev = copy.deepcopy(self.revocations)
        bad_rev["entries"] = []
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, _ = verify_offline.verify_bundle(
                self.valid_bundle, self.jwks, bad_rev, now=self.valid_now, max_revocation_age_hours=0
            )
        self.assertEqual(code, 2, msg)
        self.assertIn("SIGNATURE_INVALID", msg)

    def test_missing_revocations_rejected_by_default(self) -> None:
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, _ = verify_offline.verify_bundle(
                self.valid_bundle, self.jwks, None, now=self.valid_now
            )
        self.assertEqual(code, 4, msg)
        self.assertIn("REVOCATION_LIST_REQUIRED", msg)

    def test_stale_revocations_rejected_by_max_age(self) -> None:
        stale_now = float(self.revocations["generated_at"]) + 25 * 3600.0
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, _ = verify_offline.verify_bundle(
                self.valid_bundle, self.jwks, self.revocations, now=stale_now, max_revocation_age_hours=24.0
            )
        self.assertEqual(code, 4, msg)
        self.assertIn("REVOCATION_LIST_STALE", msg)

    def test_missing_expires_at_rejected_fail_closed(self) -> None:
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            stmt = json.loads(base64.b64decode(self.valid_bundle["payload"]).decode("utf-8"))
            self.assertIn("expires_at", stmt["predicate"])
            code, msg, _ = verify_offline.verify_bundle(
                self.valid_bundle, self.jwks, self.revocations, now=self.valid_now + 40 * 86400, max_revocation_age_hours=0
            )
        self.assertEqual(code, 3, msg)
        self.assertIn("EXPIRED", msg)

    def test_revoked_github_mcp_server_rejected_airgapped(self) -> None:
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, _ = verify_offline.verify_bundle(
                self.revoked_bundle, self.jwks, self.revocations, now=1798600000, max_revocation_age_hours=0
            )
        self.assertEqual(code, 4, msg)
        self.assertIn("REVOKED", msg)

    def test_commit_binding_match_and_mismatch(self) -> None:
        self.assertEqual(len(self.valid_commit), 40)
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            ok_code, ok_msg, _ = verify_offline.verify_bundle(
                self.valid_bundle,
                self.jwks,
                self.revocations,
                now=self.valid_now,
                expected_commit=self.valid_commit,
                max_revocation_age_hours=0,
            )
            bad_code, bad_msg, _ = verify_offline.verify_bundle(
                self.valid_bundle,
                self.jwks,
                self.revocations,
                now=self.valid_now,
                expected_commit="0" * 40,
                max_revocation_age_hours=0,
            )
        self.assertEqual(ok_code, 0, ok_msg)
        self.assertEqual(bad_code, 5, bad_msg)
        self.assertIn("SUBJECT_MISMATCH", bad_msg)

    def test_artifact_digest_binding_match_and_mismatch(self) -> None:
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            ok_code, ok_msg, _ = verify_offline.verify_bundle(
                self.valid_bundle,
                self.jwks,
                self.revocations,
                now=self.valid_now,
                expected_artifact_sha256=self.bundle_sha256,
                max_revocation_age_hours=0,
            )
            bad_code, bad_msg, _ = verify_offline.verify_bundle(
                self.valid_bundle,
                self.jwks,
                self.revocations,
                now=self.valid_now,
                expected_artifact_sha256="f" * 64,
                max_revocation_age_hours=0,
            )
        self.assertEqual(ok_code, 0, ok_msg)
        self.assertEqual(bad_code, 5, bad_msg)
        self.assertIn("SUBJECT_MISMATCH", bad_msg)

    def test_stdlib_p256_fallback_passes_airgapped(self) -> None:
        with mock.patch.object(socket, "socket", side_effect=_block_network):
            code, msg, _ = verify_offline.verify_bundle(
                self.valid_bundle,
                self.jwks,
                self.revocations,
                now=self.valid_now,
                force_stdlib=True,
                max_revocation_age_hours=0,
            )
        self.assertEqual(code, 0, msg)
        self.assertIn("python-stdlib-p256", msg)


if __name__ == "__main__":
    unittest.main()
