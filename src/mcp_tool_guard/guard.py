
"""Public API for filtering untrusted MCP tool announcements."""

import multiprocessing
import time
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import serialization

from . import verifier
from .registry import Registry, RegistryEntry


@dataclass(frozen=True)
class ToolDecision:
    """Verification outcome for one tool announcement."""

    tool_name: str
    server_id: str
    accepted: bool
    reason: str
    key_id: str | None
    verification_time: float


@dataclass
class FilterResult:
    """Accepted tool catalogue and decisions for all announcements."""

    catalogue: list[dict[str, Any]]
    decisions: list[ToolDecision]


def _verification_worker(
    connection,
    name: str,
    description: str | None,
    input_schema: dict,
    server_id: str,
    metadata: dict | None,
    key_id: str,
    entry_server_id: str,
    public_key_pem: bytes,
) -> None:
    """Run one verification in an isolated process."""
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)

        entry = RegistryEntry(
            key_id=key_id,
            server_id=entry_server_id,
            public_key=public_key,
        )

        valid = verifier.verify_announcement(
            name=name,
            description=description,
            input_schema=input_schema,
            server_id=server_id,
            metadata=metadata,
            registry_entry=entry,
        )

        connection.send(("result", valid))

    except Exception:
        try:
            connection.send(("error", None))
        except (BrokenPipeError, OSError):
            pass

    finally:
        connection.close()


def _run_process_with_timeout(
    target,
    args: tuple,
    timeout: float,
) -> tuple[str, Any]:
    """Run a worker process and enforce a hard deadline."""
    if timeout <= 0:
        return "TIMEOUT", None

    parent_connection, child_connection = multiprocessing.Pipe(
        duplex=False
    )

    process = multiprocessing.get_context("spawn").Process(
        target=target,
        args=(child_connection, *args),
    )

    deadline = time.perf_counter() + timeout

    try:
        process.start()
        child_connection.close()

        remaining = max(0.0, deadline - time.perf_counter())

        if not parent_connection.poll(remaining):
            return "TIMEOUT", None

        try:
            status, result = parent_connection.recv()
        except EOFError:
            return "ERROR", None

        # Receiving a result is not enough: the worker must also exit.
        remaining = max(0.0, deadline - time.perf_counter())
        process.join(remaining)

        if process.is_alive():
            return "TIMEOUT", None

        return status, result

    except Exception:
        return "ERROR", None

    finally:
        if process.pid is not None and process.is_alive():
            process.terminate()
            process.join()

        parent_connection.close()
        child_connection.close()


def _verify_with_timeout(
    announcement: dict,
    entry: RegistryEntry,
    timeout: float,
) -> tuple[str, bool]:
    """Verify one announcement using the supplied remaining time."""
    if timeout <= 0:
        return "TIMEOUT", False

    public_key_pem = entry.public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    status, valid = _run_process_with_timeout(
        target=_verification_worker,
        args=(
            announcement["name"],
            announcement.get("description"),
            announcement["inputSchema"],
            announcement["server_id"],
            announcement.get("meta"),
            entry.key_id,
            entry.server_id,
            public_key_pem,
        ),
        timeout=timeout,
    )

    if status == "TIMEOUT":
        return "TIMEOUT", False

    if status != "result":
        return "ERROR", False

    return ("VALID" if valid else "INVALID_SIGNATURE"), valid


class ToolGuard:
    """Filter tool announcements using an administrator-signed registry."""

    def __init__(
        self,
        registry: Registry,
        timeout: float = 2.0,
    ):
        if timeout <= 0:
            raise ValueError("timeout must be greater than zero")

        self.registry = registry
        self.timeout = timeout

    def filter_tools(
        self,
        tool_index: list[dict[str, Any]],
    ) -> FilterResult:
        """Return accepted announcements and decisions for all entries."""
        if not isinstance(tool_index, list):
            raise ValueError("tool_index must be a list")

        catalogue = []
        decisions = []

        for announcement in tool_index:
            start = time.perf_counter()

            if not isinstance(announcement, dict):
                decisions.append(
                    ToolDecision(
                        tool_name="<unknown>",
                        server_id="<unknown>",
                        accepted=False,
                        reason="ERROR",
                        key_id=None,
                        verification_time=time.perf_counter() - start,
                    )
                )
                continue

            name = announcement.get("name", "<unknown>")
            server_id = announcement.get("server_id", "<unknown>")

            try:
                if not isinstance(name, str) or not name:
                    raise ValueError("Invalid tool name")

                if not isinstance(server_id, str) or not server_id:
                    raise ValueError("Invalid server ID")

                input_schema = announcement["inputSchema"]
                description = announcement.get("description")
                metadata = announcement.get("meta")

                if not isinstance(input_schema, dict):
                    raise ValueError("inputSchema must be a dictionary")

                if description is not None and not isinstance(
                    description, str
                ):
                    raise ValueError("description must be a string")

                entries = self.registry.lookup(name)

                if not entries:
                    decisions.append(
                        ToolDecision(
                            name, server_id, False, "UNKNOWN_NAME",
                            None, time.perf_counter() - start
                        )
                    )
                    continue

                signature_info = (
                    metadata.get(verifier.SIGNATURE_META_KEY)
                    if isinstance(metadata, dict)
                    else None
                )

                if not isinstance(signature_info, dict):
                    decisions.append(
                        ToolDecision(
                            name, server_id, False, "MISSING_SIGNATURE",
                            None, time.perf_counter() - start
                        )
                    )
                    continue

                # The identity comes from the MCP client's connection
                # configuration, not from the remote announcement.
                if signature_info.get("provider_id") != server_id:
                    decisions.append(
                        ToolDecision(
                            name, server_id, False, "PROVIDER_MISMATCH",
                            None, time.perf_counter() - start
                        )
                    )
                    continue

                matching_entries = [
                    entry for entry in entries
                    if entry.server_id == server_id
                ]

                if not matching_entries:
                    decisions.append(
                        ToolDecision(
                            name, server_id, False, "PROVIDER_MISMATCH",
                            None, time.perf_counter() - start
                        )
                    )
                    continue

                # All authorized keys share one deadline for this tool.
                deadline = time.perf_counter() + self.timeout

                accepted = False
                final_reason = "INVALID_SIGNATURE"
                used_key_id = None

                for entry in matching_entries:
                    remaining = deadline - time.perf_counter()

                    if remaining <= 0:
                        final_reason = "TIMEOUT"
                        break

                    reason, valid = _verify_with_timeout(
                        announcement,
                        entry,
                        remaining,
                    )

                    if valid:
                        accepted = True
                        final_reason = "ACCEPTED"
                        used_key_id = entry.key_id
                        break

                    if reason == "TIMEOUT":
                        final_reason = "TIMEOUT"
                        break

                    if reason == "ERROR":
                        final_reason = "ERROR"

                decisions.append(
                    ToolDecision(
                        tool_name=name,
                        server_id=server_id,
                        accepted=accepted,
                        reason=final_reason,
                        key_id=used_key_id,
                        verification_time=time.perf_counter() - start,
                    )
                )

                if accepted:
                    catalogue.append(announcement)

            except Exception:
                # Reject malformed announcements without stopping the index.
                decisions.append(
                    ToolDecision(
                        tool_name=str(name),
                        server_id=str(server_id),
                        accepted=False,
                        reason="ERROR",
                        key_id=None,
                        verification_time=time.perf_counter() - start,
                    )
                )

        return FilterResult(
            catalogue=catalogue,
            decisions=decisions,
        )
