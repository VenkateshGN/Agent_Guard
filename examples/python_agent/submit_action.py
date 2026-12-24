"""Minimal runnable example showing an external Python agent using AgentGuardClient.

Required environment variables (never hardcode API keys in source):
    AGENTGUARD_BASE_URL=http://127.0.0.1:8000
    AGENTGUARD_API_KEY=<your-provisioned-agent-api-key>
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from uuid import uuid4

# Allow running directly from the repository root without installing the package first.
_SDK_DIR = Path(__file__).resolve().parents[2] / "sdk" / "python"
if str(_SDK_DIR) not in sys.path:
    sys.path.insert(0, str(_SDK_DIR))

from agentguard import (  # noqa: E402
    AgentGuardClient,
    AgentGuardIdempotencyConflictError,
    AgentGuardSDKError,
    AgentGuardTransportError,
)


def main() -> int:
    if not os.environ.get("AGENTGUARD_API_KEY"):
        print("Set AGENTGUARD_API_KEY before running this example.", file=sys.stderr)
        return 1

    # Generate one caller-owned idempotency key per logical action and reuse it on any retry.
    idempotency_key = f"example-refund-{uuid4().hex}"

    with AgentGuardClient.from_env() as client:
        try:
            identity = client.agents.me()
            print(f"Authenticated as agent={identity.name} env={identity.environment}")

            action = client.actions.submit(
                action_type="payment.refund",
                name="Customer refund request",
                idempotency_key=idempotency_key,
                requested_payload={"order_id": "ord_example_1001", "amount": 25, "currency": "USD"},
                context={"request_source": "examples/python_agent"},
            )
            print(f"Submitted action={action.id} status={action.status}")

            details = client.actions.get(action.id)
            print(f"Current status={details.status} correlation_id={details.correlation_id}")

            evaluation = client.actions.evaluate(action.id)
            print(f"Evaluation status={evaluation.status}")
            if evaluation.approval is not None:
                print(
                    f"Approval required: approval_id={evaluation.approval.id} "
                    f"status={evaluation.approval.status}"
                )
            return 0
        except AgentGuardTransportError as exc:
            # Outcome is UNKNOWN — reuse the same idempotency_key when checking/retrying!
            print(f"Transport error ({exc.code}): {exc.message}", file=sys.stderr)
            return 2
        except AgentGuardIdempotencyConflictError as exc:
            print(f"Idempotency conflict ({exc.code}): {exc.message}", file=sys.stderr)
            return 3
        except AgentGuardSDKError as exc:
            print(f"AgentGuard error ({exc.code}, HTTP {exc.status_code}): {exc.message}")
            return 4


if __name__ == "__main__":
    raise SystemExit(main())
