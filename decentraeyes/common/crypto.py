"""Cryptographic identity, canonical hashing, Ed25519 event signing, and FIM hashing."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from decentraeyes.common.schemas import (
    CanonicalSpecEvent,
    IntegrityMetadata,
    SignedEventEnvelope,
    TelemetryEvent,
)


@dataclass(frozen=True, slots=True)
class KeyPair:
    private_key_pem: str
    public_key_pem: str
    key_id: str


def _json_default(value: Any) -> str:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical_json(data: dict[str, Any]) -> bytes:
    """Serialize a dictionary deterministically for hashing and signing."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        default=_json_default,
        ensure_ascii=False,
    ).encode("utf-8")


def compute_key_id(public_key_pem: str) -> str:
    """Return a short deterministic fingerprint for a PEM-encoded public key."""
    return hashlib.sha256(public_key_pem.strip().encode("utf-8")).hexdigest()[:16]


def generate_ed25519_keypair() -> KeyPair:
    """Generate a new Ed25519 keypair in PEM format."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return KeyPair(
        private_key_pem=private_pem,
        public_key_pem=public_pem,
        key_id=compute_key_id(public_pem),
    )


def load_or_create_keypair(private_key_path: Path) -> KeyPair:
    """Load an agent's private key from disk or create one with restrictive permissions."""
    if private_key_path.exists():
        private_pem = private_key_path.read_text(encoding="utf-8")
        private_key = serialization.load_pem_private_key(
            private_pem.encode("utf-8"), password=None
        )
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("Loaded key is not an Ed25519 private key")
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        return KeyPair(
            private_key_pem=private_pem,
            public_key_pem=public_pem,
            key_id=compute_key_id(public_pem),
        )

    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    pair = generate_ed25519_keypair()
    private_key_path.write_text(pair.private_key_pem, encoding="utf-8")
    try:
        private_key_path.chmod(0o600)
    except OSError:
        pass
    pub_path = private_key_path.with_suffix(".pub.pem")
    pub_path.write_text(pair.public_key_pem, encoding="utf-8")
    return pair


def compute_event_hash(event: TelemetryEvent | dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over canonicalized event data."""
    raw = event.model_dump(mode="json") if isinstance(event, TelemetryEvent) else event
    return hashlib.sha256(canonical_json(raw)).hexdigest()


def sign_bytes(data: bytes, private_key_pem: str) -> str:
    """Sign arbitrary bytes with an Ed25519 private key and return base64 signature."""
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"), password=None
    )
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 private key")
    sig = private_key.sign(data)
    return base64.b64encode(sig).decode("ascii")


def verify_bytes(data: bytes, signature_b64: str, public_key_pem: str) -> bool:
    """Verify a base64-encoded Ed25519 signature against bytes and PEM public key."""
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        if not isinstance(public_key, Ed25519PublicKey):
            return False
        sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        public_key.verify(sig, data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign_event(event: TelemetryEvent, private_key_pem: str) -> SignedEventEnvelope:
    """Hash and sign a TelemetryEvent into a SignedEventEnvelope."""
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"), password=None
    )
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 private key")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    payload_hash = compute_event_hash(event)
    signature = sign_bytes(payload_hash.encode("utf-8"), private_key_pem)
    return SignedEventEnvelope(
        event=event,
        payload_hash=payload_hash,
        signature=signature,
        key_id=compute_key_id(public_pem),
    )


def sign_canonical_spec_event(
    event_data: dict[str, Any], private_key_pem: str
) -> CanonicalSpecEvent:
    """Hash and sign a Section 8 flat canonical event dictionary."""
    draft = CanonicalSpecEvent(
        **event_data,
        integrity=IntegrityMetadata(
            hash_algorithm="SHA-256",
            signature_algorithm="Ed25519",
            payload_hash="",
            signature="",
        ),
    )
    payload_hash = compute_event_hash(draft.canonical_signing_body())
    signature = sign_bytes(payload_hash.encode("utf-8"), private_key_pem)
    draft.integrity.payload_hash = payload_hash
    draft.integrity.signature = signature
    return draft


def verify_canonical_spec_event(
    spec_event: CanonicalSpecEvent, public_key_pem: str
) -> tuple[bool, str, str]:
    """Verify hash and Ed25519 signature of a Section 8 CanonicalSpecEvent."""
    computed_hash = compute_event_hash(spec_event.canonical_signing_body())
    if spec_event.integrity.payload_hash and spec_event.integrity.payload_hash != computed_hash:
        return False, "tampered_hash", computed_hash
    # Verify signature over payload_hash bytes or raw canonical JSON bytes
    if verify_bytes(computed_hash.encode("utf-8"), spec_event.integrity.signature, public_key_pem):
        return True, "verified", computed_hash
    if verify_bytes(
        canonical_json(spec_event.canonical_signing_body()),
        spec_event.integrity.signature,
        public_key_pem,
    ):
        return True, "verified", computed_hash
    return False, "invalid_signature", computed_hash


def verify_event_envelope(
    envelope: SignedEventEnvelope, public_key_pem: str
) -> tuple[bool, str]:
    """Verify hash integrity and Ed25519 signature for an incoming SignedEventEnvelope."""
    expected_hash = compute_event_hash(envelope.event)
    if expected_hash != envelope.payload_hash:
        return False, "tampered_hash"
    if not verify_bytes(
        envelope.payload_hash.encode("utf-8"), envelope.signature, public_key_pem
    ):
        return False, "invalid_signature"
    return True, "verified"


def hash_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file for File Integrity Monitoring."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
