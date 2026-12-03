
# MCP Tool Guard

**A Python library for cryptographically verifying MCP tool announcements before they are exposed to an MCP client or application.**

MCP clients discover tools from remote servers. However, a discovered tool's name and description do not prove who published it or whether it is authorized.

An untrusted or impersonating server could advertise a tool with the same name as a legitimate one. If the client accepts that announcement without verification, it may expose an attacker-controlled implementation to the application.

MCP Tool Guard addresses this trust problem by verifying tool announcements against an administrator-signed registry of authorized providers.

The library follows a **strict verification model**: an announcement is accepted only when its signature is valid and its provider identity matches the identity configured by the client and authorized by the registry.

---

## 1. Design goals

- **Provider authentication:** verify that a tool announcement was signed by an authorized provider.
- **Tool authorization:** accept only tool names and provider identities registered by an administrator.
- **Integrity:** verify the signature over a canonical representation of the tool definition.
- **Strict provider binding:** bind the signature to the provider identity supplied by the MCP client.
- **Fail-closed behavior:** reject announcements when verification fails, required metadata is missing, or an error occurs.
- **MCP SDK independence:** operate on tool-announcement data without managing MCP connections or executing tools.

MCP Tool Guard is a verification component, not an MCP client, server, proxy, or tool execution engine.

---

## 2. Architecture

The library is organized into five modules.

| Module | Responsibility |
|---|---|
| `crypto.py` | JSON canonicalization, ECDSA signing and verification, and PEM key handling |
| `registry.py` | Load and verify the administrator-signed trust registry |
| `verifier.py` | Verify an individual announcement against an authorized provider key |
| `guard.py` | Process an index of announcements and produce accepted tools and verification decisions |
| `__init__.py` | Expose the public package API |

### Verification flow

1. The MCP client connects to its configured servers.
2. The client discovers their advertised tools.
3. The client associates each announcement with the server identity from its own connection configuration.
4. The client passes the resulting tool index to `ToolGuard`.
5. The library looks up the tool name in the verified registry.
6. It checks the provider identity and signature metadata.
7. It verifies the signature using an authorized provider public key.
8. It returns an accepted catalogue and a decision for every announcement.

Only the accepted catalogue should be exposed to the application.

---

## 3. Trust model

MCP Tool Guard relies on two levels of trust.

### Administrator trust

The administrator signs the registry using an ECDSA private key.

The library receives the corresponding administrator public key and verifies the registry signature before using its contents.

This protects the authorization data from unauthorized modification.

### Provider trust

Each registry entry associates a tool with an authorized provider and its public key.

A provider signs its tool definition using its private key. The library verifies that signature using the corresponding public key from the registry.

The registry therefore defines which providers are authorized to publish which tools.

### Strict provider binding

The provider identity used for verification must come from the MCP client's own connection configuration.

It must not be trusted merely because it appears in a remote announcement.

The signature also covers the provider identity, preventing a valid announcement from being reused under a different configured provider identity.

### Important distinction

A valid signature proves that the corresponding private key signed the canonicalized definition. It does not prove that the tool implementation is safe, that its behavior matches its description, or that the provider's infrastructure has not been compromised.

---

## 4. Cryptographic design

The implementation uses:

- **ECDSA** for digital signatures.
- **NIST P-256 / SECP256R1** as the elliptic curve.
- **SHA-256** as the signature hash function.
- **RFC 8785 (JCS)** for JSON canonicalization.
- **Base64** to encode signatures.

Canonicalization ensures that equivalent JSON objects produce the same byte representation before signing and verification.

The signature is represented as Base64-encoded raw `r || s` values, with each value occupying 32 bytes.

The algorithm identifier used in signature metadata is `ES256`.

---

## 5. Installation

Clone the repository:

```bash
git clone <repository-url>
cd mcp-tool-guard
```

Create and activate a virtual environment:

```bash
python -m venv .venv
```

On Windows:

```powershell
.venv\Scripts\activate
```

On Linux or macOS:

```bash
source .venv/bin/activate
```

Install the package in editable mode:

```bash
pip install -e .
```

For development and testing:

```bash
pip install -e ".[dev]"
```

---

## 6. Registry format

The registry is a JSON document containing a signed payload and its administrator signature.

Its structure is:

```json
{
  "payload": {
    "version": 1,
    "issued_at": "2026-01-01T00:00:00Z",
    "tools": {
      "payments.authorize_transaction": [
        {
          "key_id": "legit-2026-01",
          "server_id": "legit_psp",
          "public_key_pem": "-----BEGIN PUBLIC KEY-----..."
        }
      ]
    }
  },
  "signature": "<administrator-signature>"
}
```

Each tool name maps to one or more authorized provider entries.

| Field | Description |
|---|---|
| `version` | Registry format version |
| `issued_at` | Registry issuance timestamp |
| `tools` | Mapping between tool names and authorized provider keys |
| `key_id` | Identifier for a provider key |
| `server_id` | Identity of the authorized provider |
| `public_key_pem` | Provider's public key in PEM format |
| `signature` | Administrator's signature over the payload |

The registry signature covers the `payload` object, not the entire JSON document.

A registry with an invalid signature or malformed contents must not be used.

---

## 7. Public API

The package exposes `Registry` and `ToolGuard`.

First, load and verify the registry:

```python
from mcp_tool_guard import Registry, ToolGuard

registry = Registry.load(
    path="registry.json",
    admin_public_key=admin_public_key,
)
```

Then initialize the guard:

```python
guard = ToolGuard(
    registry=registry,
    timeout=2.0,
)
```

The `timeout` parameter specifies the maximum time allowed for an individual signature-verification attempt.

### Tool announcement format

The library accepts a list of dictionaries.

Each announcement must contain:

```python
announcement = {
    "name": "payments.authorize_transaction",
    "description": "Authorize a payment transaction.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "amount": {"type": "number"}
        },
        "required": ["amount"]
    },
    "meta": {
        "io.mcp-defense/signature": {
            "alg": "ES256",
            "provider_id": "legit_psp",
            "sig": "<provider-signature>"
        }
    },
    "server_id": "legit_psp"
}
```

The `server_id` field is supplied by the MCP client. It is not a trusted field received from the server.

The signature metadata contains:

- `alg`: signature algorithm identifier.
- `provider_id`: provider identity claimed by the signer.
- `sig`: Base64-encoded signature.

The signed payload contains the tool name, description, input schema, and provider identity.

### Filtering an index

```python
result = guard.filter_tools(tool_index)
```

The result contains two collections:

```python
result.catalogue
result.decisions
```

- `catalogue` contains only accepted announcements.
- `decisions` contains the verification outcome for every processed announcement.

A decision exposes:

| Attribute | Meaning |
|---|---|
| `tool_name` | Announced tool name |
| `server_id` | Client-supplied provider identity |
| `accepted` | Whether the announcement passed verification |
| `reason` | Verification outcome |
| `key_id` | Authorized provider key used, if accepted |
| `verification_time` | Time spent processing the announcement |

### Decision reasons

| Reason | Meaning |
|---|---|
| `ACCEPTED` | Signature and provider identity were verified |
| `UNKNOWN_NAME` | Tool name is absent from the registry |
| `MISSING_SIGNATURE` | Required signature metadata is missing |
| `INVALID_SIGNATURE` | Signature verification failed |
| `PROVIDER_MISMATCH` | Claimed or configured provider identity is not authorized |
| `TIMEOUT` | Verification exceeded its allowed time |
| `ERROR` | An unexpected verification or processing error occurred |

---

## 8. Integration boundary

MCP Tool Guard deliberately leaves connection management and tool execution to the MCP client.

The intended integration is:

```text
       MCP Client
           |
           | Discover tools
           v
    Tool Announcements
           |
           | Add configured server identity
           v
      MCP Tool Guard
           |
           | Verify against signed registry
           v
    +------+------+
    |             |
 Accepted       Rejected
 Catalogue      Decisions
    |
    v
 Application
```

The client is responsible for:

- Connecting to MCP servers.
- Discovering their tools.
- Associating announcements with configured server identities.
- Passing announcements to the library.
- Exposing only accepted tools to the application.
- Executing tool calls after selection.

The library is responsible for:

- Verifying the administrator-signed registry.
- Looking up authorized provider keys.
- Checking provider identity and signature metadata.
- Verifying tool-definition signatures.
- Returning accepted announcements and rejection decisions.

This separation keeps the package reusable across different MCP clients and integration strategies.

---

## 9. Timeout behavior

Signature verification is performed in an isolated process so that an operation exceeding its timeout can be terminated.

This is different from merely measuring elapsed time after verification has completed.

**Windows note:** Python's `spawn` multiprocessing mode requires the application's entry point to be protected:

```python
if __name__ == "__main__":
    result = guard.filter_tools(tool_index)
```

Applications should also account for the overhead of starting a process for each verification attempt.

---

## 10. Security considerations and limitations

MCP Tool Guard provides cryptographic authentication and authorization of tool announcements. It does not provide complete MCP runtime security.

In particular:

- It does not inspect tool implementation code.
- It does not validate the runtime behavior of a tool.
- It does not prevent a compromised authorized provider from signing malicious definitions.
- It does not secure the communication channel between the MCP client and server.
- It does not protect provider or administrator private keys.
- It does not automatically revoke compromised keys.
- It does not execute or monitor tool calls.

Private keys must be protected and must never be distributed as part of the package or its public examples.

The administrator public key is a trust anchor: replacing it changes which registries the library accepts.

A production deployment should also define key rotation, revocation, registry updates, and secure private-key storage.

---

## 11. Development

Install development dependencies:

```bash
pip install -e ".[dev]"
```

Run the test suite:

```bash
pytest
```

The tests should cover:

- Canonicalization and cryptographic signing.
- Valid and invalid signatures.
- Administrator registry verification.
- Unknown tools and unauthorized providers.
- Missing and malformed signature metadata.
- Timeout and error handling.
- Mixed indexes containing accepted and rejected announcements.

---


