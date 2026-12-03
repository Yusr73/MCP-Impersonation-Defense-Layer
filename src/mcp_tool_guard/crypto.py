
"""Cryptographic primitives for MCP tool announcement verification.

Algorithm:
    Canonicalization: JSON Canonicalization Scheme (RFC 8785)
    Signature:       ECDSA over NIST P-256 with SHA-256 (ES256)
    Encoding:        Base64-encoded raw r||s signature (64 bytes)
"""

import base64
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)


SIG_ALG = "ES256"
CURVE = ec.SECP256R1


def canonical_bytes(obj: object) -> bytes:
    """Return the RFC 8785 canonical JSON representation of an object."""
    return rfc8785.dumps(obj)


def _is_p256_key(key: object) -> bool:
    """Check that a key is an elliptic-curve key using NIST P-256."""
    return (
        isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey))
        and isinstance(key.curve, CURVE)
    )


def generate_keypair() -> ec.EllipticCurvePrivateKey:
    """Generate a new ECDSA P-256 private key."""
    return ec.generate_private_key(CURVE())


def private_to_pem(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    """Serialize a private key using unencrypted PKCS8 PEM."""
    if not _is_p256_key(private_key) or not isinstance(
        private_key, ec.EllipticCurvePrivateKey
    ):
        raise ValueError("Expected an ECDSA P-256 private key")

    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_to_pem(public_key: ec.EllipticCurvePublicKey) -> str:
    """Serialize a public key using SubjectPublicKeyInfo PEM."""
    if not _is_p256_key(public_key) or not isinstance(
        public_key, ec.EllipticCurvePublicKey
    ):
        raise ValueError("Expected an ECDSA P-256 public key")

    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def load_private(path: str | Path) -> ec.EllipticCurvePrivateKey:
    """Load an unencrypted P-256 private key from a PEM file."""
    with Path(path).open("rb") as file:
        key = serialization.load_pem_private_key(
            file.read(),
            password=None,
        )

    if not isinstance(key, ec.EllipticCurvePrivateKey) or not _is_p256_key(key):
        raise ValueError("PEM file does not contain an ECDSA P-256 private key")

    return key


def load_public_pem(pem: str | bytes) -> ec.EllipticCurvePublicKey:
    """Load a P-256 public key from PEM data."""
    pem_bytes = pem.encode("utf-8") if isinstance(pem, str) else pem
    key = serialization.load_pem_public_key(pem_bytes)

    if not isinstance(key, ec.EllipticCurvePublicKey) or not _is_p256_key(key):
        raise ValueError("PEM data does not contain an ECDSA P-256 public key")

    return key


def sign(private_key: ec.EllipticCurvePrivateKey, obj: object) -> str:
    """Sign canonical JSON and return a Base64-encoded 64-byte r||s signature."""
    if not _is_p256_key(private_key) or not isinstance(
        private_key, ec.EllipticCurvePrivateKey
    ):
        raise ValueError("Expected an ECDSA P-256 private key")

    der_signature = private_key.sign(
        canonical_bytes(obj),
        ec.ECDSA(hashes.SHA256()),
    )

    r, s = decode_dss_signature(der_signature)

    raw_signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")

    return base64.b64encode(raw_signature).decode("ascii")


def verify(
    public_key: ec.EllipticCurvePublicKey,
    obj: object,
    signature_b64: str,
) -> bool:
    """Verify a Base64-encoded r||s signature.

    Returns False for malformed signatures, invalid signatures,
    invalid payloads, or incompatible keys.
    """
    try:
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            return False

        if not _is_p256_key(public_key):
            return False

        if not isinstance(signature_b64, str):
            return False

        raw_signature = base64.b64decode(
            signature_b64,
            validate=True,
        )

        if len(raw_signature) != 64:
            return False

        r = int.from_bytes(raw_signature[:32], "big")
        s = int.from_bytes(raw_signature[32:], "big")

        der_signature = encode_dss_signature(r, s)

        public_key.verify(
            der_signature,
            canonical_bytes(obj),
            ec.ECDSA(hashes.SHA256()),
        )

        return True

    except (InvalidSignature, ValueError, TypeError, Exception):
        return False
