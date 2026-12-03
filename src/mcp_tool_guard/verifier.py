
"""Verify the signature and provider identity of a tool announcement."""

from . import crypto
from .registry import RegistryEntry


SIGNATURE_META_KEY = "io.mcp-defense/signature"


def build_signed_payload(
    name: str,
    description: str | None,
    input_schema: dict,
    server_id: str,
) -> dict:
    """Build the exact payload expected to be signed by the provider.

    Strict mode always binds the signature to the connected server identity.
    """
    return {
        "name": name,
        "description": description or "",
        "inputSchema": input_schema,
        "provider_id": server_id,
    }


def verify_announcement(
    name: str,
    description: str | None,
    input_schema: dict,
    server_id: str,
    metadata: dict | None,
    registry_entry: RegistryEntry,
) -> bool:
    """Verify one announcement against one authorized registry entry.

    Returns False if the provider identity does not match, the signature
    metadata is missing or malformed, or cryptographic verification fails.
    """
    if not isinstance(metadata, dict):
        return False

    if registry_entry.server_id != server_id:
        return False

    signature_info = metadata.get(SIGNATURE_META_KEY)
    if not isinstance(signature_info, dict):
        return False

    if signature_info.get("alg") != crypto.SIG_ALG:
        return False

    signature = signature_info.get("sig")
    if not isinstance(signature, str) or not signature:
        return False

    payload = build_signed_payload(
        name=name,
        description=description,
        input_schema=input_schema,
        server_id=server_id,
    )

    return crypto.verify(
        registry_entry.public_key,
        payload,
        signature,
    )
