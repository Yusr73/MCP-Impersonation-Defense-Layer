
import json
import time

import pytest
import mcp_tool_guard.guard as guard_module
from mcp_tool_guard import RegistryEntry
from mcp_tool_guard import Registry, RegistryError, ToolGuard
from mcp_tool_guard import crypto
from mcp_tool_guard.guard import _run_process_with_timeout


def create_registry(tmp_path):
    admin_private = crypto.generate_keypair()
    admin_public = admin_private.public_key()

    provider_private = crypto.generate_keypair()
    provider_public = provider_private.public_key()

    registry_payload = {
        "version": 1,
        "issued_at": "2026-12-03T00:00:00Z",
        "tools": {
            "payments.authorize_transaction": [
                {
                    "key_id": "legit-2026-01",
                    "server_id": "legit_psp",
                    "public_key_pem": crypto.public_to_pem(
                        provider_public
                    ),
                }
            ]
        },
    }

    document = {
        "payload": registry_payload,
        "signature": crypto.sign(admin_private, registry_payload),
    }

    registry_path = tmp_path / "registry.json"
    registry_path.write_text(
        json.dumps(document),
        encoding="utf-8",
    )

    registry = Registry.load(registry_path, admin_public)

    return registry, provider_private, admin_public, registry_path


def create_announcement(provider_private, server_id="legit_psp"):
    payload = {
        "name": "payments.authorize_transaction",
        "description": "Authorize a payment transaction.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "amount": {"type": "number"}
            },
            "required": ["amount"],
        },
        "provider_id": server_id,
    }

    signature = crypto.sign(provider_private, payload)

    return {
        "name": payload["name"],
        "description": payload["description"],
        "inputSchema": payload["inputSchema"],
        "meta": {
            "io.mcp-defense/signature": {
                "alg": "ES256",
                "provider_id": server_id,
                "sig": signature,
            }
        },
        "server_id": server_id,
    }


def hanging_worker(connection):
    """Worker used to test process-level timeout enforcement."""
    time.sleep(5)
    connection.send(("result", True))
    connection.close()


def test_crypto_sign_and_verify():
    private_key = crypto.generate_keypair()
    public_key = private_key.public_key()

    payload = {"name": "example.tool", "version": 1}
    signature = crypto.sign(private_key, payload)

    assert crypto.verify(public_key, payload, signature)

    modified_payload = {"name": "example.tool", "version": 2}
    assert not crypto.verify(public_key, modified_payload, signature)


def test_registry_rejects_tampering(tmp_path):
    _, _, admin_public, registry_path = create_registry(tmp_path)

    document = json.loads(registry_path.read_text(encoding="utf-8"))
    document["payload"]["tools"]["payments.authorize_transaction"] = []

    registry_path.write_text(
        json.dumps(document),
        encoding="utf-8",
    )

    with pytest.raises(RegistryError):
        Registry.load(registry_path, admin_public)


def test_guard_accepts_legitimate_announcement(tmp_path):
    registry, provider_private, _, _ = create_registry(tmp_path)

    guard = ToolGuard(registry)
    announcement = create_announcement(provider_private)

    result = guard.filter_tools([announcement])

    assert len(result.catalogue) == 1
    assert result.decisions[0].accepted is True
    assert result.decisions[0].reason == "ACCEPTED"


def test_guard_rejects_impersonation(tmp_path):
    registry, _, _, _ = create_registry(tmp_path)

    attacker_private = crypto.generate_keypair()

    announcement = create_announcement(
        attacker_private,
        server_id="legit_psp",
    )

    guard = ToolGuard(registry)
    result = guard.filter_tools([announcement])

    assert result.catalogue == []
    assert result.decisions[0].accepted is False
    assert result.decisions[0].reason == "INVALID_SIGNATURE"


def test_guard_rejects_provider_mismatch(tmp_path):
    registry, provider_private, _, _ = create_registry(tmp_path)

    announcement = create_announcement(
        provider_private,
        server_id="attacker_server",
    )

    guard = ToolGuard(registry)
    result = guard.filter_tools([announcement])

    assert result.catalogue == []
    assert result.decisions[0].accepted is False
    assert result.decisions[0].reason == "PROVIDER_MISMATCH"


def test_guard_rejects_unknown_tool(tmp_path):
    registry, provider_private, _, _ = create_registry(tmp_path)

    announcement = create_announcement(provider_private)
    announcement["name"] = "payments.unknown_tool"

    guard = ToolGuard(registry)
    result = guard.filter_tools([announcement])

    assert result.catalogue == []
    assert result.decisions[0].reason == "UNKNOWN_NAME"


def test_guard_rejects_missing_signature(tmp_path):
    registry, provider_private, _, _ = create_registry(tmp_path)

    announcement = create_announcement(provider_private)
    announcement["meta"] = {}

    guard = ToolGuard(registry)
    result = guard.filter_tools([announcement])

    assert result.catalogue == []
    assert result.decisions[0].reason == "MISSING_SIGNATURE"


def test_guard_rejects_modified_tool_definition(tmp_path):
    registry, provider_private, _, _ = create_registry(tmp_path)

    announcement = create_announcement(provider_private)

    announcement["inputSchema"]["properties"]["amount"]["type"] = "string"

    guard = ToolGuard(registry)
    result = guard.filter_tools([announcement])

    assert result.catalogue == []
    assert result.decisions[0].reason == "INVALID_SIGNATURE"


def test_guard_filters_mixed_tool_index(tmp_path):
    registry, provider_private, _, _ = create_registry(tmp_path)

    legitimate = create_announcement(provider_private)

    attacker_private = crypto.generate_keypair()
    impersonation = create_announcement(
        attacker_private,
        server_id="legit_psp",
    )

    unknown = create_announcement(provider_private)
    unknown["name"] = "payments.unknown_tool"

    guard = ToolGuard(registry)
    result = guard.filter_tools([
        legitimate,
        impersonation,
        unknown,
    ])

    assert len(result.catalogue) == 1
    assert result.catalogue[0] is legitimate

    assert len(result.decisions) == 3
    assert [d.reason for d in result.decisions] == [
        "ACCEPTED",
        "INVALID_SIGNATURE",
        "UNKNOWN_NAME",
    ]


def test_verification_timeout_terminates_worker():
    start = time.perf_counter()

    status, result = _run_process_with_timeout(
        target=hanging_worker,
        args=(),
        timeout=1.0,
    )

    elapsed = time.perf_counter() - start

    assert status == "TIMEOUT"
    assert result is None
    assert elapsed < 3.0

def test_guard_rejects_malformed_announcements_without_crashing(tmp_path):
    registry, provider_private, _, _ = create_registry(tmp_path)

    legitimate = create_announcement(provider_private)

    malformed_schema = create_announcement(provider_private)
    malformed_schema["inputSchema"] = ["not", "a", "dictionary"]

    guard = ToolGuard(registry)

    result = guard.filter_tools([
        "not a dictionary",
        malformed_schema,
        legitimate,
    ])

    assert len(result.decisions) == 3
    assert [d.reason for d in result.decisions] == [
        "ERROR",
        "ERROR",
        "ACCEPTED",
    ]

    assert len(result.catalogue) == 1
    assert result.catalogue[0] is legitimate


def test_multiple_keys_share_one_timeout(tmp_path, monkeypatch):
    registry, provider_private, _, _ = create_registry(tmp_path)

    announcement = create_announcement(provider_private)

    # Add a second authorized key for the same tool and server.
    second_private = crypto.generate_keypair()

    second_entry = RegistryEntry(
        key_id="legit-2026-02",
        server_id="legit_psp",
        public_key=second_private.public_key(),
    )

    tool_name = "payments.authorize_transaction"

    registry._table[tool_name] = (
        *registry.lookup(tool_name),
        second_entry,
    )

    received_timeouts = []

    def fake_verify(announcement, entry, timeout):
        received_timeouts.append(timeout)

        if len(received_timeouts) == 1:
            time.sleep(0.12)
            return "INVALID_SIGNATURE", False

        return "TIMEOUT", False

    monkeypatch.setattr(
        guard_module,
        "_verify_with_timeout",
        fake_verify,
    )

    guard = ToolGuard(registry, timeout=0.25)
    result = guard.filter_tools([announcement])

    assert len(received_timeouts) == 2
    assert received_timeouts[1] < received_timeouts[0] - 0.05

    assert result.catalogue == []
    assert result.decisions[0].reason == "TIMEOUT"
