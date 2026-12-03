
"""MCP client integration example using MCP Tool Guard."""

import json
import sys
from pathlib import Path

from mcp_tool_guard import Registry, ToolGuard
from mcp_tool_guard import crypto


def main():
    if len(sys.argv) != 2:
        raise ValueError("Usage: client_integration.py <state_directory>")

    state_dir = Path(sys.argv[1])

    # DEMO_STEP_1_START
    admin_public_key = crypto.load_public_pem(
        (state_dir / "admin_public.pem").read_text(encoding="utf-8")
    )

    registry = Registry.load(
        state_dir / "registry.json",
        admin_public_key,
    )
    # DEMO_STEP_1_END

    # DEMO_STEP_2_START
    tool_index = json.loads(
        (state_dir / "discovered_tools.json").read_text(encoding="utf-8")
    )

    guard = ToolGuard(registry, timeout=2.0)
    # DEMO_STEP_2_END

    # DEMO_STEP_3_START
    result = guard.filter_tools(tool_index)
    # DEMO_STEP_3_END

    # DEMO_STEP_4_START
    available_tools = result.catalogue
    verification_decisions = result.decisions
    # DEMO_STEP_4_END

    output = {
        "decisions": [
            {
                "tool_name": decision.tool_name,
                "server_id": decision.server_id,
                "accepted": decision.accepted,
                "reason": decision.reason,
                "key_id": decision.key_id,
                "verification_time_ms": round(
                    decision.verification_time * 1000,
                    2,
                ),
            }
            for decision in verification_decisions
        ],
        "catalogue": [
            {
                "name": tool["name"],
                "server_id": tool["server_id"],
            }
            for tool in available_tools
        ],
        "summary": {
            "received": len(tool_index),
            "accepted": len(available_tools),
            "rejected": len(verification_decisions) - len(available_tools),
        },
    }

    print(json.dumps(output))


if __name__ == "__main__":
    main()
