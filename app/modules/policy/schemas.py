"""Strict Pydantic v2 schema and canonical hashing for deterministic Policy.rules JSONB."""

from __future__ import annotations

import hashlib
import json
import math
import re
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.enums import AgentEnvironment, RiskLevel

_DOT_PATH_PATTERN = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)*$")
_CURRENCY_PATTERN = re.compile(r"^[A-Z]{3}$")
_TARGET_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._:/-]*$")


def _validate_strict_decimal(value: Any, *, field_name: str) -> Decimal | None:
    """Accept finite non-negative int/float/Decimal only (reject bool, str, NaN, Infinity)."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must not be a boolean.")
    if isinstance(value, str):
        raise ValueError(f"{field_name} must be a numeric value, not a string.")
    if isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{field_name} must be finite.")
        dec = Decimal(str(value))
    elif isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"{field_name} must be finite.")
        dec = value
    else:
        raise ValueError(f"{field_name} must be a finite numeric value.")

    if dec < 0:
        raise ValueError(f"{field_name} must be non-negative.")
    return dec


def _validate_strict_int(
    value: Any,
    *,
    field_name: str,
    minimum: int,
    maximum: int,
) -> int | None:
    """Accept plain int within bounds (reject bool, float, str)."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer.")
    if not (minimum <= value <= maximum):
        raise ValueError(f"{field_name} must be between {minimum} and {maximum}.")
    return value


def _validate_dot_path(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not _DOT_PATH_PATTERN.fullmatch(value):
        raise ValueError(f"{field_name} must be a valid dot-separated field path.")
    return value


def _normalize_decimal_str(value: Decimal) -> str:
    """Render Decimal deterministically without trailing fractional zeros or exponent noise."""
    normalized = value.normalize()
    text = format(normalized, "f")
    return "0" if text in ("-0", "") else text


class PolicyRulesSchema(BaseModel):
    """Frozen, strictly validated schema for ``policies.rules`` JSONB."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    allowed_environments: tuple[AgentEnvironment, ...] | None = None
    amount_field: str = "amount"
    currency_field: str = "currency"
    target_field: str = "target"
    min_amount: Decimal | None = None
    max_amount: Decimal | None = None
    allowed_currencies: tuple[str, ...] | None = None
    allowed_targets: tuple[str, ...] | None = None
    denied_targets: tuple[str, ...] | None = None
    required_payload_fields: tuple[str, ...] = ()
    required_context_fields: tuple[str, ...] = ()
    require_reversibility: bool = False
    sensitivity: RiskLevel | None = None
    max_risk_score_for_auto_approve: int | None = None
    approval_timeout_minutes: int | None = None
    approval_reason: str | None = Field(default=None, max_length=500)

    @field_validator("schema_version", mode="before")
    @classmethod
    def check_schema_version(cls, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value != 1:
            raise ValueError("schema_version must be integer 1.")
        return value

    @field_validator("allowed_environments", mode="before")
    @classmethod
    def check_allowed_environments(cls, value: Any) -> tuple[AgentEnvironment, ...] | None:
        if value is None:
            return None
        if not isinstance(value, (list, tuple)) or len(value) == 0:
            raise ValueError("allowed_environments must be a non-empty list.")
        parsed: list[AgentEnvironment] = []
        for item in value:
            if isinstance(item, AgentEnvironment):
                parsed.append(item)
            elif isinstance(item, str):
                parsed.append(AgentEnvironment(item))
            else:
                raise ValueError("allowed_environments entries must be valid environment names.")
        return tuple(sorted(set(parsed), key=lambda env: env.value))

    @field_validator("amount_field", "currency_field", "target_field")
    @classmethod
    def check_field_path(cls, value: str, info) -> str:
        return _validate_dot_path(value, field_name=info.field_name)

    @field_validator("min_amount", "max_amount", mode="before")
    @classmethod
    def check_amount_bounds(cls, value: Any, info) -> Decimal | None:
        return _validate_strict_decimal(value, field_name=info.field_name)

    @field_validator("allowed_currencies", mode="before")
    @classmethod
    def check_allowed_currencies(cls, value: Any) -> tuple[str, ...] | None:
        if value is None:
            return None
        if not isinstance(value, (list, tuple)) or len(value) == 0:
            raise ValueError("allowed_currencies must be a non-empty list.")
        validated: list[str] = []
        for item in value:
            if not isinstance(item, str) or not _CURRENCY_PATTERN.fullmatch(item):
                raise ValueError("Currencies must be uppercase 3-letter ISO 4217 codes.")
            validated.append(item)
        return tuple(sorted(set(validated)))

    @field_validator("allowed_targets", "denied_targets", mode="before")
    @classmethod
    def check_targets(cls, value: Any, info) -> tuple[str, ...] | None:
        if value is None:
            return None
        if not isinstance(value, (list, tuple)) or len(value) == 0:
            raise ValueError(f"{info.field_name} must be a non-empty list.")
        validated: list[str] = []
        for item in value:
            if not isinstance(item, str) or not _TARGET_ID_PATTERN.fullmatch(item):
                raise ValueError(
                    f"{info.field_name} entries must be exact lowercase resource identifiers."
                )
            validated.append(item)
        return tuple(sorted(set(validated)))

    @field_validator("required_payload_fields", "required_context_fields", mode="before")
    @classmethod
    def check_required_fields(cls, value: Any, info) -> tuple[str, ...]:
        if value is None:
            return ()
        if not isinstance(value, (list, tuple)):
            raise ValueError(f"{info.field_name} must be a list of dot-separated field paths.")
        return tuple(
            sorted({_validate_dot_path(item, field_name=info.field_name) for item in value})
        )

    @field_validator("require_reversibility", mode="before")
    @classmethod
    def check_require_reversibility(cls, value: Any) -> bool:
        if not isinstance(value, bool):
            raise ValueError("require_reversibility must be a boolean.")
        return value

    @field_validator("max_risk_score_for_auto_approve", mode="before")
    @classmethod
    def check_max_risk_cap(cls, value: Any) -> int | None:
        return _validate_strict_int(
            value,
            field_name="max_risk_score_for_auto_approve",
            minimum=0,
            maximum=100,
        )

    @field_validator("approval_timeout_minutes", mode="before")
    @classmethod
    def check_approval_timeout(cls, value: Any) -> int | None:
        return _validate_strict_int(
            value,
            field_name="approval_timeout_minutes",
            minimum=1,
            maximum=10_080,
        )

    @field_validator("approval_reason")
    @classmethod
    def check_approval_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("approval_reason must not be blank.")
        return cleaned

    @model_validator(mode="after")
    def check_amount_range(self) -> PolicyRulesSchema:
        if (
            self.min_amount is not None
            and self.max_amount is not None
            and self.min_amount > self.max_amount
        ):
            raise ValueError("min_amount must not exceed max_amount.")
        return self


def canonical_rules_dict(rules: PolicyRulesSchema) -> dict[str, Any]:
    """Convert validated PolicyRulesSchema into a canonical JSON-serializable dictionary."""
    return {
        "schema_version": rules.schema_version,
        "allowed_environments": (
            [env.value for env in rules.allowed_environments]
            if rules.allowed_environments is not None
            else None
        ),
        "amount_field": rules.amount_field,
        "currency_field": rules.currency_field,
        "target_field": rules.target_field,
        "min_amount": (
            _normalize_decimal_str(rules.min_amount) if rules.min_amount is not None else None
        ),
        "max_amount": (
            _normalize_decimal_str(rules.max_amount) if rules.max_amount is not None else None
        ),
        "allowed_currencies": (
            list(rules.allowed_currencies) if rules.allowed_currencies is not None else None
        ),
        "allowed_targets": (
            list(rules.allowed_targets) if rules.allowed_targets is not None else None
        ),
        "denied_targets": (
            list(rules.denied_targets) if rules.denied_targets is not None else None
        ),
        "required_payload_fields": list(rules.required_payload_fields),
        "required_context_fields": list(rules.required_context_fields),
        "require_reversibility": rules.require_reversibility,
        "sensitivity": rules.sensitivity.value if rules.sensitivity is not None else None,
        "max_risk_score_for_auto_approve": rules.max_risk_score_for_auto_approve,
        "approval_timeout_minutes": rules.approval_timeout_minutes,
        "approval_reason": rules.approval_reason,
    }


def rules_sha256(rules: PolicyRulesSchema) -> str:
    """Compute a deterministic SHA-256 hex digest of the canonical validated rules."""
    serialized = json.dumps(
        canonical_rules_dict(rules),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()
