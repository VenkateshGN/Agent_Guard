"""Exceptions for the AgentGuard LangGraph integration."""

from __future__ import annotations


class LangGraphIntegrationError(Exception):
    """Base error raised by the AgentGuard LangGraph integration."""


class ProtectedExecutionBypassError(LangGraphIntegrationError):
    """Raised if caller attempts to bypass AgentGuard or store credentials in graph state."""
