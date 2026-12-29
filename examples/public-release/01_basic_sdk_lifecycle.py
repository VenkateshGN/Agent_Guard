"""Basic Python SDK lifecycle: authenticate, submit, evaluate, and execute if approved.

Uses ``inventory.read`` (registered in ``DEFAULT_ACTION_TYPE_REGISTRY`` and
``MockExecutionAdapter`` for ``development``/``test`` environments).
"""

from __future__ import annotations

from agentguard import AgentGuardClient


def main() -> None:
    with AgentGuardClient.from_env() as client:
        identity = client.agents.me()
        print(f"Agent: {identity.name} ({identity.environment})")

        action = client.actions.submit(
            action_type="inventory.read",
            name="Example inventory read",
            idempotency_key="pub-rel-basic-001",
            requested_payload={"sku": "demo-item-001"},
            context={"source": "public-release-example"},
        )
        evaluation = client.actions.evaluate(action.id)
        print(f"Action {action.id} evaluated: status={evaluation.status}")

        if evaluation.status == "APPROVED":
            execution = client.actions.execute(action.id)
            attempts = client.actions.list_execution_attempts(action.id)
            print(
                f"Execution {execution.id}: status={execution.status}, "
                f"attempts={len(attempts.items)}"
            )
        else:
            print(f"Not executed automatically (current status: {evaluation.status}).")


if __name__ == "__main__":
    main()
