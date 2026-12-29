"""Handling UNKNOWN outcomes, failure diagnosis, and recovery decisions without blind retry.

Demonstrates the SDK/client-side handling contract. Note: the default
``MockExecutionAdapter`` returns ``SUCCEEDED`` immediately, so running this script against
a default local API will not automatically produce ``UNKNOWN``. To reproduce a live timeout
and ``UNKNOWN`` reconciliation deterministically, see ``examples/local_stripe_provider/``
and run ``tests/integration/test_week8_e2e_stripe_scenarios.py``.
"""

from __future__ import annotations

from agentguard import (
    AgentGuardClient,
    AgentGuardConnectionError,
    AgentGuardTimeoutError,
)


def inspect_and_request_recovery(client: AgentGuardClient, action_id: str) -> None:
    execution = client.actions.get_execution(action_id)
    print(f"Execution {execution.id}: status={execution.status}")

    if execution.status in {"UNKNOWN", "FAILED"}:
        diagnosis = client.executions.get_diagnosis(execution.id)
        print(
            f"Diagnosis: category={diagnosis.category}, "
            f"certainty={diagnosis.certainty}, "
            f"may_have_executed={diagnosis.may_have_executed}"
        )
        # Never execute a blind retry; record a governed recovery decision instead.
        decision = client.recovery.create_decision(execution.id)
        history = client.recovery.list_decisions(execution.id)
        print(
            f"Recovery decision {decision.id}: action={decision.recovery_action}, "
            f"status={decision.status} (total decisions={len(history.items)})"
        )


def main() -> None:
    with AgentGuardClient.from_env() as client:
        action = client.actions.submit(
            action_type="inventory.read",
            name="Example timeout-aware action",
            idempotency_key="pub-rel-unknown-001",
            requested_payload={"sku": "demo-item-001"},
        )
        evaluation = client.actions.evaluate(action.id)
        if evaluation.status != "APPROVED":
            print(f"Action not approved (status={evaluation.status}); stopping.")
            return

        try:
            client.actions.execute(action.id)
        except (AgentGuardTimeoutError, AgentGuardConnectionError) as exc:
            # Critical invariant: NEVER resubmit with a new Idempotency-Key on transport failure.
            print(f"Transport ambiguity ({exc.code}); checking persisted state instead.")
        inspect_and_request_recovery(client, str(action.id))


if __name__ == "__main__":
    main()
