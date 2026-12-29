"""Minimal custom tool-using agent that delegates sensitive execution to AgentGuard.

Uses ``payment.refund`` with ``order_id`` and ``amount`` inside ``requested_payload``
(required by ``app/modules/safety/registry.py``). When ``StripeRefundTestAdapter`` is
enabled, pass exactly one synthetic ``payment_intent_id`` or ``charge_id`` (ignored by
``MockExecutionAdapter``). Never pass real payment identifiers or live keys.
"""

from __future__ import annotations

from typing import Any

from agentguard import AgentGuardClient


class SafeRefundTool:
    """Thin wrapper that never invokes a local payment client directly."""

    def __init__(self, client: AgentGuardClient) -> None:
        self._client = client

    def propose_and_run(
        self,
        *,
        order_id: str,
        amount_cents: int,
        currency: str,
        idempotency_key: str,
        payment_intent_id: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "order_id": order_id,
            "amount": amount_cents,
            "currency": currency.upper(),
        }
        if payment_intent_id is not None:
            payload["payment_intent_id"] = payment_intent_id
        action = self._client.actions.submit(
            action_type="payment.refund",
            name=f"Refund order {order_id}",
            idempotency_key=idempotency_key,
            requested_payload=payload,
            context={"source": "public-release-example"},
        )
        evaluation = self._client.actions.evaluate(action.id)
        if evaluation.status == "AWAITING_APPROVAL":
            return {
                "outcome": "AWAITING_APPROVAL",
                "action_id": str(action.id),
                "approval_id": str(evaluation.approval.id) if evaluation.approval else None,
            }
        if evaluation.status != "APPROVED":
            return {"outcome": evaluation.status, "action_id": str(action.id)}

        execution = self._client.actions.execute(action.id)
        return {
            "outcome": execution.status,
            "action_id": str(action.id),
            "execution_id": str(execution.id),
        }


def main() -> None:
    with AgentGuardClient.from_env() as client:
        tool = SafeRefundTool(client)
        result = tool.propose_and_run(
            order_id="ord_custom_001",
            amount_cents=2500,
            currency="USD",
            idempotency_key="pub-rel-custom-tool-001",
            payment_intent_id="pi_example_001",
        )
        print("Agent tool result:", result)


if __name__ == "__main__":
    main()
