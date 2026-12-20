"""Ed25519 cryptographic signing and verification for RegistryLens counterparty receipts."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import threading

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DEFAULT_KEY_PATH = Path(
    os.environ.get("RL_SIGNING_KEY_PATH", "/home/hermes/.config/open-agents/rl-signing-ed25519.pem")
)
RULESET_VERSION = "2.0.0"

_LOCK = threading.Lock()
_CACHED: dict[str, tuple[Ed25519PrivateKey, str, str]] = {}


def canonical_json(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _load_or_create(key_path: Path = DEFAULT_KEY_PATH) -> tuple[Ed25519PrivateKey, str, str]:
    key_path = Path(key_path)
    cache_key = str(key_path)
    with _LOCK:
        if cache_key in _CACHED and key_path.is_file():
            return _CACHED[cache_key]
        if key_path.is_file():
            priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            if not isinstance(priv, Ed25519PrivateKey):
                raise ValueError("Configured signing key is not Ed25519")
            created_utc = datetime.fromtimestamp(key_path.stat().st_mtime, tz=timezone.utc).isoformat(timespec="seconds")
        else:
            key_path.parent.mkdir(parents=True, exist_ok=True)
            priv = Ed25519PrivateKey.generate()
            pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            tmp = key_path.with_suffix(".pem.tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, pem)
            finally:
                os.close(fd)
            os.chmod(tmp, 0o600)
            os.replace(tmp, key_path)
            os.chmod(key_path, 0o600)
            created_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
        raw_pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        kid = "rl-ed25519-" + hashlib.sha256(raw_pub).hexdigest()[:12]
        _CACHED[cache_key] = (priv, kid, created_utc)
        return priv, kid, created_utc


def public_key_document(key_path: Path = DEFAULT_KEY_PATH) -> dict:
    priv, kid, created_utc = _load_or_create(key_path)
    pub = priv.public_key()
    raw_pub = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pem_pub = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return {
        "issuer": "https://global-transit-authority.org",
        "kid": kid,
        "alg": "Ed25519",
        "created_at_utc": created_utc,
        "public_key_b64": base64.b64encode(raw_pub).decode("ascii"),
        "public_key_pem": pem_pub,
        "jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": _b64url(raw_pub),
            "kid": kid,
            "use": "sig",
            "alg": "EdDSA",
        },
    }


def sign_receipt(
    *,
    inputs: dict,
    assessment: dict,
    mode: str = "trial",
    key_path: Path = DEFAULT_KEY_PATH,
) -> dict:
    priv, kid, _ = _load_or_create(key_path)
    inputs_sha256 = hashlib.sha256(canonical_json(inputs)).hexdigest()
    payload_sha256 = hashlib.sha256(canonical_json(assessment)).hexdigest()
    receipt_body = {
        "receipt_id": "rcpt_" + secrets.token_hex(12),
        "issuer": "https://global-transit-authority.org",
        "ruleset_version": RULESET_VERSION,
        "issued_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": "production" if mode == "production" else "trial",
        "verdict": assessment["verdict"],
        "risk_score": assessment["risk_score"],
        "confidence": assessment["confidence"],
        "reason_codes": assessment["reason_codes"],
        "evidence_gaps": assessment["evidence_gaps"],
        "inputs_fingerprint_sha256": inputs_sha256,
        "payload_sha256": payload_sha256,
        "kid": kid,
        "alg": "Ed25519",
    }
    sig = priv.sign(canonical_json(receipt_body))
    return {
        **receipt_body,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "verify_url": "https://global-transit-authority.org/.well-known/registrylens-signing-key.json",
    }


def verify_receipt(
    receipt: dict,
    *,
    public_key_b64: str | None = None,
    key_path: Path = DEFAULT_KEY_PATH,
) -> dict:
    if not isinstance(receipt, dict):
        return {"valid": False, "reason": "receipt_must_be_object"}
    sig_b64 = receipt.get("signature_b64")
    if not isinstance(sig_b64, str) or not sig_b64:
        return {"valid": False, "reason": "missing_signature"}
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return {"valid": False, "reason": "invalid_signature_encoding"}

    if public_key_b64:
        try:
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64, validate=True))
            expected_kid = None
        except Exception:
            return {"valid": False, "reason": "invalid_public_key"}
    else:
        priv, expected_kid, _ = _load_or_create(key_path)
        pub = priv.public_key()

    body = {k: v for k, v in receipt.items() if k not in ("signature_b64", "verify_url")}
    try:
        pub.verify(sig, canonical_json(body))
    except InvalidSignature:
        return {
            "valid": False,
            "reason": "signature_mismatch",
            "kid": receipt.get("kid"),
            "expected_kid": expected_kid,
        }
    return {
        "valid": True,
        "reason": "signature_verified",
        "issuer_key_pinned": public_key_b64 is None,
        "receipt_id": receipt.get("receipt_id"),
        "kid": receipt.get("kid"),
        "mode": receipt.get("mode"),
        "verdict": receipt.get("verdict"),
        "risk_score": receipt.get("risk_score"),
        "issued_at_utc": receipt.get("issued_at_utc"),
        "ruleset_version": receipt.get("ruleset_version"),
        "payload_sha256": receipt.get("payload_sha256"),
    }
