"""Exceptions raised by the subprocess execution isolation boundary."""

from __future__ import annotations


class IsolationError(Exception):
    """Base error for subprocess execution isolation failures."""


class ProtocolValidationError(IsolationError):
    """Raised when a subprocess request or response violates protocol v1.0 constraints."""


class SubprocessTimeoutError(IsolationError):
    """Raised when an isolated adapter subprocess exceeds its hard wall-clock deadline."""


class SubprocessExecutionError(IsolationError):
    """Raised when a subprocess fails to start, crashes, or exits without a valid response."""
