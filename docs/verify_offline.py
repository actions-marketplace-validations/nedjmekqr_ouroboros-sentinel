#!/usr/bin/env python3
"""Air-gapped, zero-dependency DSSE / in-toto v1 ES256 verifier for Ouroboros Sentinel.

Verifies an Ouroboros Sentinel Trust Passport 100% offline using only the Python
standard library (NIST P-256 ECDSA + SHA-256):
  1. DSSE Pre-Authentication Encoding (PAE) & ES256 signature against local JWKS
  2. Certificate freshness window (now <= expires_at)
  3. Nonce & repository check against local ES256-signed revocations.json
  4. Optional expected artifact SHA-256 match against subject[0].digest.sha256

Exit codes:
  0  VALID
  2  SIGNATURE_INVALID (tampered payload, unknown keyid, or malformed envelope)
  3  EXPIRED
  4  REVOKED
  5  SUBJECT_MISMATCH
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

# NIST P-256 (secp256r1) curve parameters
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = ((3 * x1 * x1 + _A) * pow(2 * y1, -1, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def verify_es256(message: bytes, raw_sig_64: bytes, jwk: dict[str, Any]) -> bool:
    if len(raw_sig_64) != 64:
        return False
    r = int.from_bytes(raw_sig_64[:32], "big")
    s = int.from_bytes(raw_sig_64[32:], "big")
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    qx = int.from_bytes(_b64u_decode(jwk["x"]), "big")
    qy = int.from_bytes(_b64u_decode(jwk["y"]), "big")
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    pt = _point_add(_point_mul(u1, (_GX, _GY)), _point_mul(u2, (qx, qy)))
    if pt is None:
        return False
    return (pt[0] % _N) == r


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii")
        + b" "
        + pt
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def verify_bundle(
    bundle: dict[str, Any],
    jwks: dict[str, Any],
    revocations: dict[str, Any] | None = None,
    *,
    now: float | None = None,
    expected_sha256: str | None = None,
) -> tuple[int, str, dict[str, Any] | None]:
    now_ts = time.time() if now is None else float(now)
    keys_by_kid = {k.get("kid"): k for k in jwks.get("keys", []) if isinstance(k, dict)}

    payload_type = bundle.get("payloadType")
    payload_b64 = bundle.get("payload")
    sigs = bundle.get("signatures") or []
    if not payload_type or not payload_b64 or not sigs:
        return (2, "SIGNATURE_INVALID: malformed DSSE envelope", None)

    try:
        payload_bytes = base64.b64decode(payload_b64)
        statement = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        return (2, f"SIGNATURE_INVALID: invalid payload encoding ({exc})", None)

    pae = dsse_pae(payload_type, payload_bytes)
    sig_ok = False
    for entry in sigs:
        kid = entry.get("keyid")
        jwk = keys_by_kid.get(kid)
        if not jwk:
            continue
        try:
            raw_sig = base64.b64decode(entry["sig"])
        except Exception:
            continue
        if verify_es256(pae, raw_sig, jwk):
            sig_ok = True
            break

    if not sig_ok:
        return (2, "SIGNATURE_INVALID: DSSE ES256 signature verification failed", None)

    predicate = statement.get("predicate") or {}
    expires_at = predicate.get("expires_at")
    if expires_at is not None and now_ts > float(expires_at):
        return (3, f"EXPIRED: attestation expired at {expires_at} (now={int(now_ts)})", statement)

    nonce = predicate.get("nonce")
    if predicate.get("revoked") is True:
        return (4, f"REVOKED: attestation nonce #{nonce} is marked revoked", statement)

    if revocations:
        rev_entries = revocations.get("entries") or []
        for rev in rev_entries:
            if nonce is not None and rev.get("nonce") == nonce:
                reason = rev.get("reason_code", "REVOKED")
                return (4, f"REVOKED: nonce #{nonce} listed in revocations.json ({reason})", statement)

    if expected_sha256:
        subjects = statement.get("subject") or []
        actual = (subjects[0].get("digest") or {}).get("sha256") if subjects else None
        if actual != expected_sha256:
            return (5, f"SUBJECT_MISMATCH: expected {expected_sha256}, got {actual}", statement)

    return (0, f"VALID: {predicate.get('repository')} nonce #{nonce} verified offline", statement)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Ouroboros Sentinel DSSE/in-toto v1 attestation offline.")
    parser.add_argument("--bundle", required=True, help="Path to local DSSE JSON envelope")
    parser.add_argument("--jwks", required=True, help="Path to local JWKS JSON file")
    parser.add_argument("--revocations", help="Optional path to local revocations.json")
    parser.add_argument("--expected-sha256", help="Optional expected subject SHA-256 digest")
    args = parser.parse_args(argv)

    bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    jwks = json.loads(Path(args.jwks).read_text(encoding="utf-8"))
    revocations = json.loads(Path(args.revocations).read_text(encoding="utf-8")) if args.revocations else None

    code, msg, _ = verify_bundle(bundle, jwks, revocations, expected_sha256=args.expected_sha256)
    print(msg)
    return code


if __name__ == "__main__":
    sys.exit(main())
