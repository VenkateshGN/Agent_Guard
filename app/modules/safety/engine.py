"""Core pure, deterministic Action Safety Engine."""

from __future__ import annotations

import math
from decimal import Decimal
from typing import Any

from app.modules.gateway.schemas import ACTION_TYPE_PATTERN, MAX_JSON_DEPTH
from app.modules.safety.models import ActionLike, ActionTypeSpec, SafetyFinding, SafetyResult
from app.modules.safety.registry import DEFAULT_ACTION_TYPE_REGISTRY, ActionTypeRegistry
from app.modules.safety.secrets import check_sensitive_key, check_sensitive_value

_ALLOWED_SCALAR_TYPES = (type(None), bool, int, float, Decimal, str)
_SENTINEL = object()


def _has_unsafe_control_chars(value: str, *, allow_multiline: bool) -> bool:
    """Detect NUL and unexpected ASCII control characters."""
    for ch in value:
        code = ord(ch)
        if code == 0 or code == 127:
            return True
        if code < 32:
            if allow_multiline and ch in ("\t", "\n", "\r"):
                continue
            return True
    return False


def _is_number(value: Any) -> bool:
    """Return True for numeric values while excluding booleans (bool subclasses int)."""
    return not isinstance(value, bool) and isinstance(value, (int, float, Decimal))


def _is_finite_number(value: int | float | Decimal) -> bool:
    if isinstance(value, int):
        return True
    if isinstance(value, Decimal):
        return value.is_finite()
    return math.isfinite(value)


def _lookup_dot_path(data: dict[str, Any], path: str) -> Any:
    """Traverse a dot-delimited field path inside a dict; return _SENTINEL when missing."""
    current: Any = data
    for segment in path.split("."):
        if not isinstance(current, dict) or segment not in current:
            return _SENTINEL
        current = current[segment]
    return current


def _inspect_value(
    value: Any,
    *,
    path: str,
    depth: int,
    findings: list[SafetyFinding],
    check_secrets: bool,
) -> None:
    """Recursively validate types, finiteness, depth, control chars, and secret patterns."""
    if depth > MAX_JSON_DEPTH:
        findings.append(
            SafetyFinding(
                code="MAX_DEPTH_EXCEEDED",
                path=path,
                message=f"Nested structure exceeds maximum allowed depth ({MAX_JSON_DEPTH}).",
            )
        )
        return

    if isinstance(value, dict):
        for raw_key, nested_value in value.items():
            if not isinstance(raw_key, str):
                findings.append(
                    SafetyFinding(
                        code="INVALID_VALUE_TYPE",
                        path=path,
                        message="Object keys must be strings.",
                    )
                )
                continue
            child_path = f"{path}.{raw_key}"
            if _has_unsafe_control_chars(raw_key, allow_multiline=False):
                findings.append(
                    SafetyFinding(
                        code="UNSAFE_CONTROL_CHAR",
                        path=child_path,
                        message="Field name contains unsafe control characters.",
                    )
                )
            if check_secrets:
                key_finding = check_sensitive_key(raw_key, child_path)
                if key_finding is not None:
                    findings.append(key_finding)
            _inspect_value(
                nested_value,
                path=child_path,
                depth=depth + 1,
                findings=findings,
                check_secrets=check_secrets,
            )
        return

    if isinstance(value, list):
        for idx, item in enumerate(value):
            _inspect_value(
                item,
                path=f"{path}[{idx}]",
                depth=depth + 1,
                findings=findings,
                check_secrets=check_secrets,
            )
        return

    if not isinstance(value, _ALLOWED_SCALAR_TYPES):
        findings.append(
            SafetyFinding(
                code="INVALID_VALUE_TYPE",
                path=path,
                message=f"Unsupported value type '{type(value).__name__}'.",
            )
        )
        return

    if isinstance(value, (float, Decimal)) and not _is_finite_number(value):
        findings.append(
            SafetyFinding(
                code="NON_FINITE_NUMBER",
                path=path,
                message="Non-finite numeric values (NaN, Infinity) are not allowed.",
            )
        )
        return

    if isinstance(value, str):
        if _has_unsafe_control_chars(value, allow_multiline=True):
            findings.append(
                SafetyFinding(
                    code="UNSAFE_CONTROL_CHAR",
                    path=path,
                    message="String value contains unsafe control characters.",
                )
            )
        if check_secrets:
            secret_finding = check_sensitive_value(value, path)
            if secret_finding is not None:
                findings.append(secret_finding)


def _check_universal_payload_fields(
    payload: dict[str, Any],
    findings: list[SafetyFinding],
) -> None:
    """Validate universal target and amount invariants independent of any policy."""
    if "target" in payload:
        target = payload["target"]
        if (
            not isinstance(target, str)
            or not target.strip()
            or _has_unsafe_control_chars(target, allow_multiline=False)
        ):
            findings.append(
                SafetyFinding(
                    code="INVALID_TARGET",
                    path="requested_payload.target",
                    message="Target must be a non-empty string without control characters.",
                )
            )

    if "amount" in payload:
        amount = payload["amount"]
        # Universal check verifies numeric validity only (booleans/non-numbers rejected;
        # NaN/Infinity rejected by _inspect_value). Sign rules belong to ActionTypeSpec.
        if amount is not None and not _is_number(amount):
            findings.append(
                SafetyFinding(
                    code="INVALID_AMOUNT_TYPE",
                    path="requested_payload.amount",
                    message="Amount must be a finite numeric value.",
                )
            )


def _check_action_type_spec(
    action: ActionLike,
    spec: ActionTypeSpec,
    findings: list[SafetyFinding],
) -> None:
    """Validate structural requirements declared by a registered ActionTypeSpec."""
    payload = action.requested_payload
    context = action.context

    for req_field in spec.required_payload_fields:
        val = _lookup_dot_path(payload, req_field)
        if val is _SENTINEL or val is None or (isinstance(val, str) and not val.strip()):
            findings.append(
                SafetyFinding(
                    code="MISSING_REQUIRED_PAYLOAD_FIELD",
                    path=f"requested_payload.{req_field}",
                    message="Required payload field is missing or empty.",
                )
            )

    for req_ctx in spec.required_context_fields:
        val = _lookup_dot_path(context, req_ctx)
        if val is _SENTINEL or val is None or (isinstance(val, str) and not val.strip()):
            findings.append(
                SafetyFinding(
                    code="MISSING_REQUIRED_CONTEXT_FIELD",
                    path=f"context.{req_ctx}",
                    message="Required context field is missing or empty.",
                )
            )

    for field_path, allowed_types in spec.field_types.items():
        val = _lookup_dot_path(payload, field_path)
        if val is _SENTINEL or val is None:
            continue
        # Never let bool satisfy int/float numeric type expectations.
        if (isinstance(val, bool) and bool not in allowed_types) or not isinstance(
            val, allowed_types
        ):
            findings.append(
                SafetyFinding(
                    code="INVALID_FIELD_TYPE",
                    path=f"requested_payload.{field_path}",
                    message="Payload field does not match the expected structural type.",
                )
            )

    for amt_field in spec.non_negative_amount_fields:
        val = _lookup_dot_path(payload, amt_field)
        if val is _SENTINEL or val is None or not _is_number(val) or not _is_finite_number(val):
            continue
        if Decimal(str(val)) < 0:
            findings.append(
                SafetyFinding(
                    code="NEGATIVE_AMOUNT",
                    path=f"requested_payload.{amt_field}",
                    message="Amount must not be negative.",
                )
            )

    for amt_field in spec.strictly_positive_amount_fields:
        val = _lookup_dot_path(payload, amt_field)
        if val is _SENTINEL or val is None or not _is_number(val) or not _is_finite_number(val):
            continue
        if Decimal(str(val)) <= 0:
            findings.append(
                SafetyFinding(
                    code="NON_POSITIVE_AMOUNT",
                    path=f"requested_payload.{amt_field}",
                    message="Amount must be greater than zero.",
                )
            )


def evaluate_safety(
    action: ActionLike,
    *,
    registry: ActionTypeRegistry | None = None,
) -> SafetyResult:
    """Run pure, deterministic, policy-independent safety validation on an action.

    Does not log raw payloads, call external services, invoke LLMs, or mutate the action.
    Unknown action types still undergo all universal safety checks; authorization/default-deny
    is handled strictly by the Policy Evaluation Engine (Step 3C).
    """
    active_registry = registry if registry is not None else DEFAULT_ACTION_TYPE_REGISTRY
    findings: list[SafetyFinding] = []

    # 1. Header field safety.
    if (
        not isinstance(action.action_type, str)
        or not (1 <= len(action.action_type) <= 120)
        or not ACTION_TYPE_PATTERN.fullmatch(action.action_type)
    ):
        findings.append(
            SafetyFinding(
                code="INVALID_ACTION_TYPE",
                path="action_type",
                message="action_type is missing or does not match the valid identifier format.",
            )
        )

    if not isinstance(action.name, str) or not action.name.strip():
        findings.append(
            SafetyFinding(
                code="INVALID_ACTION_NAME",
                path="name",
                message="Action name must be a non-empty string.",
            )
        )
    elif _has_unsafe_control_chars(action.name, allow_multiline=False):
        findings.append(
            SafetyFinding(
                code="UNSAFE_CONTROL_CHAR",
                path="name",
                message="Action name contains unsafe control characters.",
            )
        )

    if action.description is not None:
        if not isinstance(action.description, str):
            findings.append(
                SafetyFinding(
                    code="INVALID_VALUE_TYPE",
                    path="description",
                    message="Description must be a string or null.",
                )
            )
        else:
            if _has_unsafe_control_chars(action.description, allow_multiline=True):
                findings.append(
                    SafetyFinding(
                        code="UNSAFE_CONTROL_CHAR",
                        path="description",
                        message="Description contains unsafe control characters.",
                    )
                )
            desc_secret = check_sensitive_value(action.description, "description")
            if desc_secret is not None:
                findings.append(desc_secret)

    # 2. Payload & context structural + secret inspection.
    payload = action.requested_payload
    context = action.context
    payload_is_dict = isinstance(payload, dict)
    context_is_dict = isinstance(context, dict)

    if not payload_is_dict:
        findings.append(
            SafetyFinding(
                code="INVALID_PAYLOAD_TYPE",
                path="requested_payload",
                message="requested_payload must be a JSON object.",
            )
        )
    else:
        _inspect_value(
            payload,
            path="requested_payload",
            depth=0,
            findings=findings,
            check_secrets=True,
        )
        _check_universal_payload_fields(payload, findings)

    if not context_is_dict:
        findings.append(
            SafetyFinding(
                code="INVALID_CONTEXT_TYPE",
                path="context",
                message="context must be a JSON object.",
            )
        )
    else:
        _inspect_value(
            context,
            path="context",
            depth=0,
            findings=findings,
            check_secrets=True,
        )

    # 3. Optional structural spec validation (no policy thresholds or permissions).
    spec = active_registry.get(action.action_type) if isinstance(action.action_type, str) else None
    if spec is not None and payload_is_dict and context_is_dict:
        _check_action_type_spec(action, spec, findings)

    ordered = tuple(sorted(findings, key=lambda f: (f.path, f.code, f.message)))
    return SafetyResult(
        passed=len(ordered) == 0,
        findings=ordered,
        action_type_spec_found=spec is not None,
    )
