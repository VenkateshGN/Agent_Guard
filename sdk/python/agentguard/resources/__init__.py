"""Resource namespaces exposed on AgentGuardClient."""

from agentguard.resources.actions import ActionsResource
from agentguard.resources.agents import AgentsResource
from agentguard.resources.executions import ExecutionsResource
from agentguard.resources.recovery import RecoveryResource

__all__ = [
    "ActionsResource",
    "AgentsResource",
    "ExecutionsResource",
    "RecoveryResource",
]
