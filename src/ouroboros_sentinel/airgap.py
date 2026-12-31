#!/usr/bin/env python3
"""Air-gap bundle exporter/verifier, Enterprise Approval signer & A/B Promotion State verifier.

Implements OS-SEALED-01 primitives with zero external dependencies (ES256 signing uses
`cryptography` or an external `--signer-cmd` HSM hook; verification is 100% pure-stdlib
capable via `verifier.py`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time
import unicodedata
from typing import Any

from . import verifier

MAX_BUNDLE_FILES = 128
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_es256_p256(pae: bytes, priv_jwk: dict[str, Any] | None = None, signer_cmd: list[str] | None = None) -> bytes:
    if signer_cmd:
        proc = subprocess.run(signer_cmd, input=pae, capture_output=True, check=False)
        if proc.returncode != 0 or len(proc.stdout) != 64:
            raise RuntimeError(f"External signer failed (rc={proc.returncode}, len={len(proc.stdout)})")
        return proc.stdout
    if not priv_jwk:
        raise ValueError("Provide a private P-256 JWK or --signer-cmd")
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
    except Exception as exc:
        raise RuntimeError("ES256 signing requires `cryptography` or an external `--signer-cmd` HSM hook") from exc

    d_int = int.from_bytes(verifier._b64u_decode(priv_jwk["d"]), "big")
    qx = int.from_bytes(verifier._b64u_decode(priv_jwk["x"]), "big")
    qy = int.from_bytes(verifier._b64u_decode(priv_jwk["y"]), "big")
    priv = ec.EllipticCurvePrivateNumbers(d_int, ec.EllipticCurvePublicNumbers(qx, qy, ec.SECP256R1())).private_key()
    der_sig = priv.sign(pae, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der_sig)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def sign_dsse_envelope(
    payload_type: str,
    statement: dict[str, Any],
    priv_jwk: dict[str, Any] | None = None,
    kid: str = "",
    signer_cmd: list[str] | None = None,
) -> dict[str, Any]:
    payload_bytes = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pae = verifier.dsse_pae(payload_type, payload_bytes)
    sig_raw = _sign_es256_p256(pae, priv_jwk=priv_jwk, signer_cmd=signer_cmd)
    key_id = kid or (str(priv_jwk.get("kid") or "") if priv_jwk else "enterprise-iak-1")
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{"keyid": key_id, "sig": base64.b64encode(sig_raw).decode("ascii")}],
    }


def create_enterprise_approval(
    passport_bundle: dict[str, Any],
    priv_jwk: dict[str, Any] | None,
    *,
    approvers: list[str],
    risk_class: str = "medium",
    change_ticket: str = "CHG-0001",
    environment_id: str = "prod-airgap",
    authorization_sequence: int = 1,
    minimum_revocation_sequence: int = 1,
    validity_hours: float = 720.0,
    now: float | None = None,
    signer_cmd: list[str] | None = None,
    kid: str = "",
) -> dict[str, Any]:
    """Create a Dual-Trust Enterprise Deployment Approval DSSE envelope bound to vendor PAE & sig."""
    now_ts = int(time.time() if now is None else now)
    pt = str(passport_bundle["payloadType"])
    pbytes = base64.b64decode(passport_bundle["payload"], validate=True)
    v_stmt = verifier.loads_strict(pbytes.decode("utf-8"))
    v_pred = v_stmt.get("predicate") or {}
    v_sig = base64.b64decode(passport_bundle["signatures"][0]["sig"], validate=True)
    pae_sha = hashlib.sha256(verifier.dsse_pae(pt, pbytes)).hexdigest()
    sig_sha = hashlib.sha256(v_sig).hexdigest()

    approval_stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": f"ouroboros:passport:{v_pred.get('repository')}",
                "digest": {"sha256": pae_sha},
            }
        ],
        "predicateType": "https://ouroboros-sentinel.dev/schemas/enterprise-approval/v1",
        "predicate": {
            "schema_version": "1.0",
            "environment_id": environment_id,
            "authorization_sequence": int(authorization_sequence),
            "repository": v_pred.get("repository"),
            "vendor_nonce": v_pred.get("nonce"),
            "vendor_signature_sha256": sig_sha,
            "approvers": list(approvers),
            "risk_class": risk_class,
            "change_ticket": change_ticket,
            "minimum_revocation_sequence": int(minimum_revocation_sequence),
            "not_before": now_ts - 60,
            "not_after": now_ts + int(validity_hours * 3600),
        },
    }
    return sign_dsse_envelope(
        "application/vnd.in-toto+json",
        approval_stmt,
        priv_jwk=priv_jwk,
        kid=kid,
        signer_cmd=signer_cmd,
    )


def _normalize_rel_path(raw: str) -> str:
    if not raw or "\\" in raw or raw.startswith("/") or "\x00" in raw:
        raise ValueError(f"Unsafe bundle path rejected: {raw!r}")
    s = raw
    while s.startswith("./"):
        s = s[2:]
    norm = unicodedata.normalize("NFC", s.lstrip("/"))
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Traversal bundle path rejected: {raw!r}")
    return "/".join(parts)


def export_airgap_bundle(
    out_tar_gz: Path,
    *,
    passport_path: Path,
    revocations_path: Path,
    priv_jwk: dict[str, Any] | None,
    enterprise_approval_path: Path | None = None,
    rules_manifest_path: Path | None = None,
    artifacts: list[Path] | None = None,
    signer_cmd: list[str] | None = None,
    kid: str = "",
) -> dict[str, Any]:
    """Package passport + revocations + optional approval/artifacts into a signed .osb.tar.gz."""
    files: dict[str, bytes] = {
        "passport.dsse.json": passport_path.read_bytes(),
        "revocations.json": revocations_path.read_bytes(),
    }
    roles: dict[str, str] = {
        "passport.dsse.json": "passport",
        "revocations.json": "revocations",
    }
    if enterprise_approval_path:
        files["enterprise-approval.dsse.json"] = enterprise_approval_path.read_bytes()
        roles["enterprise-approval.dsse.json"] = "enterprise_approval"
    if rules_manifest_path:
        files["rules-manifest.json"] = rules_manifest_path.read_bytes()
        roles["rules-manifest.json"] = "rules_manifest"
    for art in artifacts or []:
        rel = f"artifacts/{art.name}"
        files[rel] = art.read_bytes()
        roles[rel] = "artifact"

    entries = [
        {
            "path": rel,
            "role": roles[rel],
            "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        }
        for rel, blob in sorted(files.items())
    ]
    manifest_stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": e["path"], "digest": {"sha256": e["sha256"]}} for e in entries],
        "predicateType": "https://ouroboros-sentinel.dev/schemas/airgap-bundle/v1",
        "predicate": {
            "schema_version": "1.0",
            "created_at": int(time.time()),
            "files": entries,
        },
    }
    manifest_dsse = sign_dsse_envelope(
        "application/vnd.in-toto+json",
        manifest_stmt,
        priv_jwk=priv_jwk,
        kid=kid,
        signer_cmd=signer_cmd,
    )
    all_files = dict(files)
    all_files["manifest.dsse.json"] = (json.dumps(manifest_dsse, indent=2, sort_keys=True) + "\n").encode("utf-8")

    out_tar_gz.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_tar_gz, "w:gz") as tf:
        for rel, blob in sorted(all_files.items()):
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(blob)
            ti.mode = 0o444
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(blob))
    return manifest_dsse


def verify_airgap_bundle(
    bundle_path: Path,
    *,
    jwks_path: Path,
    enterprise_key_path: Path | None = None,
    revocation_state_path: Path | None = None,
    freshness_policy: str = "sealed-72h",
    allow_degraded: bool = False,
    exit_profile: str = "sealed",
    now: float | None = None,
) -> tuple[int, str]:
    """Verify a .osb.tar.gz (or directory) air-gap bundle strictly in memory without extractall()."""
    try:
        jwks = verifier.loads_strict(jwks_path.read_text(encoding="utf-8"))
        ent_jwks = None
        if enterprise_key_path:
            raw_ek = verifier.loads_strict(enterprise_key_path.read_text(encoding="utf-8"))
            ent_jwks = {"keys": [raw_ek]} if (isinstance(raw_ek, dict) and "keys" not in raw_ek) else raw_ek
    except Exception as exc:
        return (10 if exit_profile == "sealed" else 2), f"SCHEMA_OR_SERIALIZATION_INVALID: {exc}"

    raw_files: dict[str, bytes] = {}
    lower_seen: set[str] = set()
    total_bytes = 0
    try:
        if bundle_path.is_dir():
            for p in sorted(bundle_path.rglob("*")):
                if p.is_symlink():
                    return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: symlink {p}"
                if not p.is_file():
                    continue
                rel = _normalize_rel_path(p.relative_to(bundle_path).as_posix())
                if rel.lower() in lower_seen:
                    return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: case collision {rel}"
                lower_seen.add(rel.lower())
                blob = p.read_bytes()
                total_bytes += len(blob)
                if len(raw_files) + 1 > MAX_BUNDLE_FILES or total_bytes > MAX_BUNDLE_BYTES:
                    return (24 if exit_profile == "sealed" else 2), "ARCHIVE_SAFETY_VIOLATION: bundle size/count limit exceeded"
                raw_files[rel] = blob
        else:
            with tarfile.open(bundle_path, "r:gz") as tf:
                for m in tf.getmembers():
                    if not m.isfile() or m.issym() or m.islnk():
                        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: non-regular member {m.name}"
                    rel = _normalize_rel_path(m.name)
                    if rel.lower() in lower_seen:
                        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: duplicate/case collision {rel}"
                    lower_seen.add(rel.lower())
                    if m.size < 0 or len(raw_files) + 1 > MAX_BUNDLE_FILES or total_bytes + m.size > MAX_BUNDLE_BYTES:
                        return (24 if exit_profile == "sealed" else 2), "ARCHIVE_SAFETY_VIOLATION: bundle size/count limit exceeded"
                    ef = tf.extractfile(m)
                    if ef is None:
                        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: unreadable {rel}"
                    blob = ef.read(MAX_BUNDLE_BYTES + 1)
                    if len(blob) != m.size or total_bytes + len(blob) > MAX_BUNDLE_BYTES:
                        return (24 if exit_profile == "sealed" else 2), "ARCHIVE_SAFETY_VIOLATION: size mismatch or tarbomb"
                    total_bytes += len(blob)
                    raw_files[rel] = blob
    except Exception as exc:
        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: {exc}"

    if "manifest.dsse.json" not in raw_files:
        return (10 if exit_profile == "sealed" else 2), "SCHEMA_OR_SERIALIZATION_INVALID: missing manifest.dsse.json"

    try:
        manifest_dsse = verifier.loads_strict(raw_files["manifest.dsse.json"].decode("utf-8"))
    except Exception as exc:
        return (10 if exit_profile == "sealed" else 2), f"SCHEMA_OR_SERIALIZATION_INVALID: {exc}"

    combined_keys = {"keys": list(jwks.get("keys", [])) + (list(ent_jwks.get("keys", [])) if ent_jwks else [])}
    ok, err, m_stmt, _, _, m_kid, _ = verifier.verify_dsse_envelope(manifest_dsse, combined_keys)
    if not ok or m_stmt is None:
        return (11 if exit_profile == "sealed" else 2), f"MANIFEST_SIGNATURE_INVALID: {err}"

    m_files = ((m_stmt.get("predicate") or {}).get("files")) or []
    declared_paths = set()
    for entry in m_files:
        rel = _normalize_rel_path(str(entry["path"]))
        declared_paths.add(rel)
        if rel not in raw_files:
            return (14 if exit_profile == "sealed" else 5), f"ARTIFACT_MISMATCH: missing declared file {rel}"
        blob = raw_files[rel]
        if len(blob) != int(entry["size"]) or hashlib.sha256(blob).hexdigest() != str(entry["sha256"]):
            return (14 if exit_profile == "sealed" else 5), f"ARTIFACT_MISMATCH: digest/size mismatch on {rel}"

    extra = set(raw_files.keys()) - declared_paths - {"manifest.dsse.json"}
    if extra:
        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: unlisted files {sorted(extra)}"

    if "passport.dsse.json" not in raw_files or "revocations.json" not in raw_files:
        return (20 if exit_profile == "sealed" else 2), "INCOMPLETE_PROVENANCE: passport.dsse.json and revocations.json required"

    try:
        passport = verifier.loads_strict(raw_files["passport.dsse.json"].decode("utf-8"))
        revocations = verifier.loads_strict(raw_files["revocations.json"].decode("utf-8"))
        ent_approval = (
            verifier.loads_strict(raw_files["enterprise-approval.dsse.json"].decode("utf-8"))
            if "enterprise-approval.dsse.json" in raw_files
            else None
        )
    except Exception as exc:
        return (10 if exit_profile == "sealed" else 2), f"SCHEMA_OR_SERIALIZATION_INVALID: {exc}"

    if m_kid:
        for rk in revocations.get("revoked_kids") or []:
            if isinstance(rk, dict) and rk.get("kid") == m_kid:
                return (13 if exit_profile == "sealed" else 4), f"REVOKED: manifest signing key '{m_kid}' is revoked"

    code, msg, _ = verifier.verify_bundle(
        passport,
        jwks,
        revocations,
        now=now,
        enterprise_jwks=ent_jwks,
        enterprise_approval=ent_approval,
        revocation_state_path=revocation_state_path,
        freshness_policy=freshness_policy,
        allow_degraded=allow_degraded,
        exit_profile=exit_profile,
    )
    return code, msg


def verify_promotion_transition(
    candidate_state: dict[str, Any],
    current_state: dict[str, Any] | None,
    *,
    enterprise_jwks: dict[str, Any] | None = None,
    candidate_envelope: dict[str, Any] | None = None,
    break_glass_envelope: dict[str, Any] | None = None,
    state_out_path: Path | None = None,
) -> tuple[int, str]:
    """Verify Schema E monotonic promotion / anti-rollback state transition (returns §7 exit codes)."""
    if enterprise_jwks is not None and candidate_envelope is not None:
        ok, err, stmt, _, _, _, _ = verifier.verify_dsse_envelope(candidate_envelope, enterprise_jwks)
        if not ok or stmt is None:
            return 11 if "SIGNATURE" in err else 12, f"PROMOTION_SIGNATURE_INVALID: {err}"
        cand = stmt.get("predicate") or stmt
    else:
        cand = candidate_state

    req_keys = ("promotion_sequence", "release_sequence", "approval_sequence", "active_slot", "active_version", "minimum_permitted_release_sequence", "last_revocation_sequence")
    for k in req_keys:
        if k not in cand:
            return 10, f"SCHEMA_OR_SERIALIZATION_INVALID: missing {k}"

    if current_state is not None:
        c_prom = int(cand["promotion_sequence"])
        o_prom = int(current_state["promotion_sequence"])
        c_rel = int(cand["release_sequence"])
        o_rel = int(current_state["release_sequence"])
        o_min_rel = int(current_state["minimum_permitted_release_sequence"])
        c_app = int(cand["approval_sequence"])
        o_app = int(current_state["approval_sequence"])
        c_rev = int(cand["last_revocation_sequence"])
        o_rev = int(current_state["last_revocation_sequence"])

        bg = cand.get("break_glass") or {}
        is_break_glass = bool(isinstance(bg, dict) and bg.get("used"))

        if c_prom <= o_prom:
            return 15, f"ANTI_ROLLBACK_VIOLATION: promotion_sequence {c_prom} <= {o_prom}"
        if c_app <= o_app:
            return 15, f"ANTI_ROLLBACK_VIOLATION: approval_sequence {c_app} <= {o_app}"
        if c_rev < o_rev:
            return 15, f"ANTI_ROLLBACK_VIOLATION: last_revocation_sequence {c_rev} < {o_rev}"

        if c_rel < o_min_rel or c_rel < o_rel:
            if not is_break_glass:
                return 15, f"ANTI_ROLLBACK_VIOLATION: release_sequence {c_rel} < HWM {max(o_rel, o_min_rel)}"
            if not break_glass_envelope or not enterprise_jwks:
                return 25, "RECOVERY_AUTH_INVALID: break-glass downgrade requires signed recovery authorization"
            bg_ok, bg_err, bg_stmt, _, _, _, _ = verifier.verify_dsse_envelope(break_glass_envelope, enterprise_jwks)
            if not bg_ok or bg_stmt is None:
                return 25, f"RECOVERY_AUTH_INVALID: {bg_err}"
            bg_pred = bg_stmt.get("predicate") or {}
            custodians = bg_pred.get("custodians") or []
            t_prom = bg_pred.get("target_promotion_sequence")
            if len({str(c) for c in custodians if str(c).strip()}) < 2 or int(bg_pred.get("target_release_sequence") or 0) != c_rel or (t_prom is not None and int(t_prom) != c_prom):
                return 25, "RECOVERY_AUTH_INVALID: break-glass requires 2 custodians and exact target sequences"

    if state_out_path is not None:
        try:
            verifier.atomic_write_json(state_out_path, cand)
        except Exception as exc:
            return 22, f"STATE_PERSISTENCE_FAILED: {exc}"
    return 0, f"PROMOTION_VERIFIED: slot={cand['active_slot']} version={cand['active_version']} seq={cand['promotion_sequence']}"
