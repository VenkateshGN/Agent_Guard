"""Caller-owned idempotency replay, conflict handling, and approval-required inspection.

Uses ``payment.refund`` with ``order_id`` and ``amount`` inside ``requested_payload``
(required by ``app/modules/safety/registry.py``) and a synthetic ``payment_intent_id``
(required when ``StripeRefundTestAdapter`` is enabled; ignored by ``MockExecutionAdapter``).
"""

from __future__ import annotations

from agentguard import AgentGuardClient, AgentGuardIdempotencyConflictError


def main() -> None:
    idem_key = "pub-rel-idem-001"
    # Synthetic test-only payload — never use real payment identifiers or live keys.
    payload = {
        "order_id": "ord_example_001",
        "amount": 7500,
        "currency": "USD",
        "payment_intent_id": "pi_example_001",
    }
    with AgentGuardClient.from_env() as client:
        first = client.actions.submit(
            action_type="payment.refund",
            name="Example refund requiring approval",
            idempotency_key=idem_key,
            requested_payload=payload,
            context={"source": "public-release-example"},
        )
        # Safe replay: identical key + identical payload returns the same logical action.
        replayed = client.actions.submit(
            action_type="payment.refund",
            name="Example refund requiring approval",
            idempotency_key=idem_key,
            requested_payload=payload,
            context={"source": "public-release-example"},
        )
        print(f"Same logical action on replay: {first.id == replayed.id} ({first.id})")

        # Conflicting payload with the same idempotency key raises 409 conflict.
        try:
            client.actions.submit(
                action_type="payment.refund",
                name="Example refund requiring approval",
                idempotency_key=idem_key,
                requested_payload={**payload, "amount": 9900},
                context={"source": "public-release-example"},
            )
        except AgentGuardIdempotencyConflictError as exc:
            print(f"Expected conflict caught: code={exc.code}, status={exc.status_code}")

        evaluation = client.actions.evaluate(first.id)
        approval = client.actions.get_approval(first.id)
        if evaluation.status == "AWAITING_APPROVAL" and approval is not None:
            print(f"Approval required: approval_id={approval.id}, status={approval.status}")
        else:
            print(f"Evaluation status: {evaluation.status}")


if __name__ == "__main__":
    main()
