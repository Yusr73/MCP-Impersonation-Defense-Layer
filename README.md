# MCP Tool Guard

**A Python library for cryptographically verifying MCP tool announcements before they become available to an application.**

MCP servers advertise tools to clients. A malicious server can advertise a tool using the same name as a legitimate one, potentially causing the client to expose an attacker-controlled tool.

MCP Tool Guard adds a verification step between **tool discovery** and **tool availability**. It checks each announcement against an administrator-signed registry of authorized providers.

Only verified announcements are included in the returned catalogue.

**Repository:** [github.com/Yusr73/MCP-Impersonation-Defense-Layer](https://github.com/Yusr73/MCP-Impersonation-Defense-Layer)

---

## 1. How it works

The library follows a strict verification model.

1. The administrator maintains a signed registry containing authorized tool names, provider identities, and public keys.
2. Each provider signs its tool definitions using its private key.
3. The MCP client discovers tools from its configured servers.
4. The client associates each announcement with the corresponding server identity from its own configuration.
5. The client passes the discovered tool index to `ToolGuard`.
6. The library verifies the announcements and returns accepted tools and verification decisions.

```text
              MCP CLIENT
                  |
                  v
           Discover tools
                  |
                  v
          Discovered tool index
                  |
                  v
             ToolGuard
                  |
          Verify announcements
                  |
             +----+----+
             |         |
             v         v
          Accepted   Rejected
          catalogue  decisions
             |
             v
          Application
```

**Responsibility boundary**

| MCP client | MCP Tool Guard |
|---|---|
| Connects to MCP servers | Verifies the signed registry |
| Discovers tools | Checks provider authorization |
| Assigns configured server identities | Verifies tool signatures |
| Passes announcements to the library | Filters the tool catalogue |
| Executes selected tools | Returns verification decisions |

The library is independent of the MCP SDK. It does not connect to servers, discover tools, or execute tool calls.

---

## 2. Security model

The implementation uses two levels of trust:

- **Administrator trust:** the administrator signs the registry. The client verifies it using the administrator's public key.
- **Provider trust:** each authorized provider signs its tool definitions. The library verifies them using the public key registered for that provider.

A signature covers:

- Tool name
- Tool description
- Input schema
- Provider identity

The provider identity is also supplied independently by the MCP client through `server_id`. It must match the identity authorized by the registry.

### Cryptographic algorithms

| Component | Algorithm |
|---|---|
| Digital signature | ECDSA |
| Elliptic curve | NIST P-256 |
| Hash function | SHA-256 |
| JSON canonicalization | RFC 8785 (JCS) |
| Signature encoding | Base64-encoded raw `r || s` |
| Algorithm identifier | `ES256` |

The library uses strict, fail-closed verification: an announcement that cannot be verified is rejected.

---

## 3. Installation

Clone the repository:

```bash
git clone https://github.com/Yusr73/MCP-Impersonation-Defense-Layer.git
cd MCP-Impersonation-Defense-Layer
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it.

**Windows (PowerShell):**

```powershell
.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
source .venv/bin/activate
```

Install the library:

```bash
pip install .
```

For development and testing, install the optional development dependencies:

```bash
pip install ".[dev]"
```

The package requires Python 3.10 or newer. Its cryptographic and canonicalization dependencies are installed automatically.

---

## 4. Configure the trust registry

The registry defines which providers are authorized to publish each tool.

It is a JSON document containing a signed `payload` and an administrator signature.

Example:

```json
{
  "payload": {
    "version": 1,
    "issued_at": "2026-01-01T00:00:00Z",
    "tools": {
      "payments.authorize_transaction": [
        {
          "key_id": "payments-key-2026",
          "server_id": "legit_psp",
          "public_key_pem": "-----BEGIN PUBLIC KEY-----..."
        }
      ]
    }
  },
  "signature": "<administrator-signature>"
}
```

Each tool name maps to one or more authorized provider keys.

| Field | Purpose |
|---|---|
| `version` | Registry format version |
| `issued_at` | Registry issuance time |
| `tools` | Authorized tool/provider associations |
| `key_id` | Provider key identifier |
| `server_id` | Authorized provider identity |
| `public_key_pem` | Provider public key |
| `signature` | Administrator signature over the payload |

The administrator public key must be obtained through a trusted channel. It is the trust anchor used to authenticate the registry.

A registry with an invalid signature or malformed contents must not be used.

---

## 5. Integrate the library into an MCP client

The package exposes two main classes:

```python
from mcp_tool_guard import Registry, ToolGuard
```

The client must already have:

- The administrator's trusted public key.
- The signed registry.
- A list of discovered tool announcements.
- A `server_id` assigned from its own connection configuration to each announcement.

### Step 1 — Load and authenticate the registry

```python
from mcp_tool_guard import Registry, ToolGuard
from mcp_tool_guard import crypto

admin_public_key = crypto.load_public_pem(
    open("admin_public.pem", encoding="utf-8").read()
)

registry = Registry.load(
    path="registry.json",
    admin_public_key=admin_public_key
)
```

`Registry.load()` verifies the administrator's signature before making the registry available.

### Step 2 — Initialize ToolGuard

```python
guard = ToolGuard(
    registry=registry,
    timeout=2.0
)
```

`timeout` is the maximum time allowed for an individual verification attempt, in seconds.

### Step 3 — Pass the discovered tool index

The MCP client is responsible for discovery. Each announcement must include the server identity assigned by the client.

```python
result = guard.filter_tools(tool_index)
```

This is the main integration point.

### Step 4 — Use the results

```python
available_tools = result.catalogue
verification_decisions = result.decisions
```

- `result.catalogue` contains only accepted announcements.
- `result.decisions` contains the verification outcome for every processed announcement.

The application should expose only `result.catalogue` to its tool-selection logic.

Keep `result.decisions` for logging, auditing, and monitoring.

---

## 6. Tool announcement format

The library expects a list of dictionaries.

Each announcement follows this structure:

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

The signature metadata contains:

- `alg`: signature algorithm.
- `provider_id`: identity claimed by the signer.
- `sig`: Base64-encoded signature.

**Important:** `server_id` must be assigned by the MCP client using its own connection configuration. Do not simply copy a server-provided identity into this field.

The signed payload contains the tool name, description, input schema, and provider identity.

---

## 7. Understanding verification decisions

Every processed announcement receives a decision.

| Reason | Meaning |
|---|---|
| `ACCEPTED` | Valid signature and authorized provider |
| `UNKNOWN_NAME` | Tool name is absent from the registry |
| `MISSING_SIGNATURE` | Required signature metadata is missing |
| `INVALID_SIGNATURE` | Signature verification failed |
| `PROVIDER_MISMATCH` | Provider identity is not authorized |
| `TIMEOUT` | Verification exceeded its time limit |
| `ERROR` | Unexpected verification or processing error |

Each decision exposes:

| Attribute | Description |
|---|---|
| `tool_name` | Announced tool name |
| `server_id` | Client-supplied provider identity |
| `accepted` | Whether verification succeeded |
| `reason` | Verification outcome |
| `key_id` | Authorized provider key used, when accepted |
| `verification_time` | Processing time in seconds |

---

## 8. Run the demonstration

The repository includes an interactive PowerShell demonstration.

It simulates tool discovery, generates temporary administrator and provider identities, creates a signed registry, and passes five announcements to the actual library.

The scenarios include:

- Two legitimate tool announcements.
- An impersonator using an unauthorized signing key.
- An unauthorized provider advertising an existing tool.
- An unknown tool name.

From the repository root, run:

```powershell
.\demo.ps1
```

The demonstration displays the client integration, verification decisions, and accepted catalogue.

**Note:** the demonstration simulates MCP discovery. It does not connect to real MCP servers or external services. Its generated private keys are temporary and are not saved.

---

## 9. Run the tests

Install the development dependencies:

```bash
pip install ".[dev]"
```

Run the test suite:

```bash
pytest -v
```

The tests cover cryptographic verification, registry integrity, legitimate announcements, impersonation, provider authorization, malformed or missing signatures, and mixed tool indexes.

---

## 10. Limitations and security considerations

MCP Tool Guard authenticates and authorizes tool announcements. It does not provide complete MCP runtime security.

It does not:

- Inspect tool implementation code.
- Guarantee that a tool behaves as described.
- Prevent a compromised authorized provider from signing malicious definitions.
- Secure communication between the client and server.
- Protect administrator or provider private keys.
- Automatically revoke or rotate keys.
- Execute or monitor tool calls.

Private keys must be protected and must never be distributed with the library.

A deployment should define procedures for key storage, rotation, revocation, and registry updates.

**Windows multiprocessing note:** the verification timeout mechanism uses separate processes. Protect the application's entry point with:

```python
if __name__ == "__main__":
    result = guard.filter_tools(tool_index)
```

---

## Project structure

```text
mcp-tool-guard/
│
├── src/
│   └── mcp_tool_guard/
│       ├── __init__.py
│       ├── crypto.py
│       ├── registry.py
│       ├── verifier.py
│       └── guard.py
│
├── examples/
│   ├── client_integration.py
│   └── prepare_demo.py
│
├── tests/
│   └── test_mcp_tool_guard.py
│
├── demo.ps1
├── pyproject.toml
└── README.md
```

