"""Runnable external LangGraph agent using AgentGuard via the Python SDK.

Required environment variables (never hardcode API keys):
    AGENTGUARD_BASE_URL=http://127.0.0.1:8000
    AGENTGUARD_API_KEY=<your-provisioned-agent-api-key>
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from uuid import uuid4

_ROOT = Path(__file__).resolve().parents[2]
_SDK_DIR = str(_ROOT / "sdk" / "python")
for _p in (str(_ROOT), _SDK_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agentguard import AgentGuardClient  # noqa: E402

from integrations.langgraph import build_agentguard_graph  # noqa: E402


def main() -> int:
    if not os.environ.get("AGENTGUARD_API_KEY"):
        print("Set AGENTGUARD_API_KEY before running this example.", file=sys.stderr)
        return 1

    with AgentGuardClient.from_env() as client:
        graph = build_agentguard_graph(client=client)
        final_state = graph.invoke(
            {
                "task_input": "Check inventory for SKU-1001",
                "action_type": "inventory.read",
                "tool_name": "Inventory Check",
                "requested_payload": {"sku": "SKU-1001"},
                "context": {"request_source": "examples/langgraph_agent"},
                "idempotency_key": f"lg-demo-{uuid4().hex}",
            }
        )
        print(
            f"outcome={final_state.get('outcome')} "
            f"action_id={final_state.get('action_id')} "
            f"execution_status={final_state.get('execution_status')}"
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
