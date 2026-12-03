
"""Load and verify the administrator-signed tool trust registry."""

import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey

from . import crypto


class RegistryError(Exception):
    """Raised when the trust registry cannot be safely loaded."""


@dataclass(frozen=True)
class RegistryEntry:
    """A public key authorized to provide a particular tool."""

    key_id: str
    server_id: str
    public_key: EllipticCurvePublicKey


class Registry:
    """Verified mapping of tool names to their authorized providers."""

    def __init__(self, table: dict[str, tuple[RegistryEntry, ...]]):
        self._table = table

    @classmethod
    def load(
        cls,
        path: str | Path,
        admin_public_key: EllipticCurvePublicKey,
    ) -> "Registry":
        """Load a JSON registry and verify its administrator signature.

        The registry is not used unless its signature is valid.
        Any loading or validation error raises RegistryError.
        """
        try:
            with Path(path).open("r", encoding="utf-8") as file:
                document = json.load(file)
        except (OSError, json.JSONDecodeError) as exc:
            raise RegistryError(f"Cannot read registry: {exc}") from exc

        if not isinstance(document, dict):
            raise RegistryError("Registry document must be a JSON object")

        payload = document.get("payload")
        signature = document.get("signature")

        if not isinstance(payload, dict) or not isinstance(signature, str):
            raise RegistryError("Registry must contain a payload and signature")

        # Verify the administrator's signature before trusting registry contents.
        if not crypto.verify(admin_public_key, payload, signature):
            raise RegistryError("Invalid registry signature")

        try:
            if payload.get("version") != 1:
                raise RegistryError("Unsupported registry version")

            tools = payload["tools"]
            if not isinstance(tools, dict):
                raise RegistryError("'tools' must be a JSON object")

            table = {}

            for tool_name, raw_entries in tools.items():
                if not isinstance(tool_name, str) or not tool_name:
                    raise RegistryError("Invalid tool name in registry")

                if not isinstance(raw_entries, list):
                    raise RegistryError(
                        f"Entries for tool '{tool_name}' must be a list"
                    )

                entries = []
                seen = set()

                for raw_entry in raw_entries:
                    if not isinstance(raw_entry, dict):
                        raise RegistryError(
                            f"Invalid entry for tool '{tool_name}'"
                        )

                    key_id = raw_entry["key_id"]
                    server_id = raw_entry["server_id"]
                    public_key_pem = raw_entry["public_key_pem"]

                    if not all(
                        isinstance(value, str) and value
                        for value in (key_id, server_id, public_key_pem)
                    ):
                        raise RegistryError(
                            f"Invalid key metadata for tool '{tool_name}'"
                        )

                    identity = (key_id, server_id)
                    if identity in seen:
                        raise RegistryError(
                            f"Duplicate key entry for tool '{tool_name}'"
                        )
                    seen.add(identity)

                    public_key = crypto.load_public_pem(public_key_pem)

                    entries.append(
                        RegistryEntry(
                            key_id=key_id,
                            server_id=server_id,
                            public_key=public_key,
                        )
                    )

                table[tool_name] = tuple(entries)

        except RegistryError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise RegistryError(
                f"Invalid registry contents: {exc}"
            ) from exc

        return cls(table)

    def lookup(self, tool_name: str) -> tuple[RegistryEntry, ...]:
        """Return authorized entries for a tool, or an empty tuple."""
        return self._table.get(tool_name, ())

    def __len__(self) -> int:
        """Return the number of distinct tool names in the registry."""
        return len(self._table)
