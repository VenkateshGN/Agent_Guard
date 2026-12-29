"""LangGraph protected-tool example using integrations.langgraph (no local side effects).

Uses ``payment.refund`` with ``order_id`` and ``amount`` inside ``requested_payload``
and a synthetic ``payment_intent_id`` (required when ``StripeRefundTestAdapter`` is
enabled; ignored by ``MockExecutionAdapter``). Never use real payment identifiers or live keys.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Ensure repository root is importable when invoked directly as a script.
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from agentguard import AgentGuardClient  # noqa: E402

from integrations.langgraph import build_agentguard_graph  # noqa: E402


def main() -> None:
    with AgentGuardClient.from_env() as client:
        # `client` is closed over by graph nodes and never placed inside LangGraph state.
        graph = build_agentguard_graph(client=client)
        result = graph.invoke(
            {
                "action_type": "payment.refund",
                "tool_name": "issue_refund",
                "requested_payload": {
                    "order_id": "ord_lg_001",
                    "amount": 3500,
                    "currency": "USD",
                    "payment_intent_id": "pi_example_001",
                },
                "idempotency_key": "pub-rel-langgraph-001",
                "context": {"source": "public-release-example"},
            }
        )
        print(
            "LangGraph result:",
            {
                "outcome": result.get("outcome"),
                "action_id": result.get("action_id"),
                "error": result.get("error"),
            },
        )


if __name__ == "__main__":
    main()
