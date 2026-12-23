"""Unit tests for Step 3F-1 reviewer authentication, configuration, and ConflictError."""

from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from pydantic import SecretStr, ValidationError
from starlette.datastructures import Headers

from app.core.config import Settings
from app.core.exceptions import (
    AgentGuardError,
    AuthenticationError,
    ConflictError,
    RequestValidationError,
)
from app.modules.approvals import AuthenticatedReviewer, get_authenticated_reviewer
from app.modules.approvals.dependencies import MAX_REVIEWER_KEY_LENGTH

_VALID_REVIEWER_KEY = "rev_test_key_0123456789abcdef_XYZ987654"
_VALID_REVIEWER_ID = "reviewer-alice@example.com"


def _make_settings(**overrides) -> Settings:
    defaults = {
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "reviewer_api_key": SecretStr(_VALID_REVIEWER_KEY),
    }
    defaults.update(overrides)
    return Settings(_env_file=None, **defaults)


def _make_request(headers: list[tuple[str, str]]) -> SimpleNamespace:
    return SimpleNamespace(
        headers=Headers(raw=[(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers]),
        state=SimpleNamespace(),
    )


def test_settings_valid_without_reviewer_api_key() -> None:
    cfg = _make_settings(reviewer_api_key=None)
    assert cfg.reviewer_api_key is None


@pytest.mark.parametrize("bad_key", ["", "   ", "a" * 31, " " * 40])
def test_settings_rejects_blank_or_short_reviewer_api_key(bad_key: str) -> None:
    with pytest.raises(ValidationError):
        _make_settings(reviewer_api_key=SecretStr(bad_key))


def test_conflict_error_contract() -> None:
    err = ConflictError("Approval already decided.", code="APPROVAL_ALREADY_DECIDED")
    assert err.status_code == 409
    assert err.code == "APPROVAL_ALREADY_DECIDED"
    payload = err.to_response_payload("corr_test")
    assert payload == {
        "error": {
            "code": "APPROVAL_ALREADY_DECIDED",
            "message": "Approval already decided.",
            "correlation_id": "corr_test",
            "details": {},
        }
    }
    default_err = ConflictError()
    assert default_err.status_code == 409
    assert default_err.code == "CONFLICT"


def test_valid_reviewer_authentication() -> None:
    request = _make_request(
        [
            ("x-reviewer-key", _VALID_REVIEWER_KEY),
            ("x-reviewer-id", _VALID_REVIEWER_ID),
        ]
    )
    with patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()):
        reviewer = get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert isinstance(reviewer, AuthenticatedReviewer)
    assert reviewer.reviewer_id == _VALID_REVIEWER_ID
    assert not hasattr(reviewer, "api_key")
    assert _VALID_REVIEWER_KEY not in repr(reviewer)


def test_unconfigured_reviewer_key_fails_closed_with_503(
    caplog: pytest.LogCaptureFixture,
) -> None:
    request = _make_request(
        [
            ("x-reviewer-key", _VALID_REVIEWER_KEY),
            ("x-reviewer-id", _VALID_REVIEWER_ID),
        ]
    )
    with (
        caplog.at_level(logging.INFO),
        patch(
            "app.modules.approvals.dependencies.get_settings",
            return_value=_make_settings(reviewer_api_key=None),
        ),
        pytest.raises(AgentGuardError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 503
    assert exc_info.value.code == "REVIEWER_AUTH_NOT_CONFIGURED"
    assert _VALID_REVIEWER_KEY not in exc_info.value.message
    assert _VALID_REVIEWER_KEY not in caplog.text


def test_missing_reviewer_key_returns_401() -> None:
    request = _make_request([("x-reviewer-id", _VALID_REVIEWER_ID)])
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()),
        pytest.raises(AuthenticationError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 401
    assert exc_info.value.code == "INVALID_REVIEWER_CREDENTIALS"


def test_invalid_reviewer_key_returns_401_without_leak(
    caplog: pytest.LogCaptureFixture,
) -> None:
    wrong_key = "wrong_secret_reviewer_key_should_not_leak_999"
    request = _make_request(
        [
            ("x-reviewer-key", wrong_key),
            ("x-reviewer-id", _VALID_REVIEWER_ID),
        ]
    )
    with (
        caplog.at_level(logging.INFO),
        patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()),
        pytest.raises(AuthenticationError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 401
    assert exc_info.value.code == "INVALID_REVIEWER_CREDENTIALS"
    assert wrong_key not in exc_info.value.message
    assert wrong_key not in caplog.text
    assert _VALID_REVIEWER_KEY not in caplog.text


def test_oversized_reviewer_key_rejected_with_401() -> None:
    oversized = "k" * (MAX_REVIEWER_KEY_LENGTH + 1)
    request = _make_request(
        [
            ("x-reviewer-key", oversized),
            ("x-reviewer-id", _VALID_REVIEWER_ID),
        ]
    )
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()),
        pytest.raises(AuthenticationError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 401
    assert exc_info.value.code == "INVALID_REVIEWER_CREDENTIALS"


def test_duplicate_reviewer_key_header_rejected_with_401() -> None:
    request = _make_request(
        [
            ("x-reviewer-key", _VALID_REVIEWER_KEY),
            ("x-reviewer-key", _VALID_REVIEWER_KEY),
            ("x-reviewer-id", _VALID_REVIEWER_ID),
        ]
    )
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()),
        pytest.raises(AuthenticationError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 401
    assert exc_info.value.code == "INVALID_REVIEWER_CREDENTIALS"


@pytest.mark.parametrize(
    "bad_key",
    [
        f" {_VALID_REVIEWER_KEY}",
        f"{_VALID_REVIEWER_KEY} ",
        f"{_VALID_REVIEWER_KEY}\n",
        f"{_VALID_REVIEWER_KEY}\r",
        f"{_VALID_REVIEWER_KEY}\t",
        f"abc\x00{_VALID_REVIEWER_KEY}",
    ],
)
def test_reviewer_key_whitespace_and_control_chars_rejected(bad_key: str) -> None:
    request = _make_request(
        [
            ("x-reviewer-key", bad_key),
            ("x-reviewer-id", _VALID_REVIEWER_ID),
        ]
    )
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()),
        pytest.raises(AuthenticationError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 401


def test_duplicate_reviewer_id_header_rejected_with_422() -> None:
    request = _make_request(
        [
            ("x-reviewer-key", _VALID_REVIEWER_KEY),
            ("x-reviewer-id", "reviewer-1"),
            ("x-reviewer-id", "reviewer-2"),
        ]
    )
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()),
        pytest.raises(RequestValidationError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "VALIDATION_ERROR"


def test_missing_reviewer_id_rejected_with_422() -> None:
    request = _make_request([("x-reviewer-key", _VALID_REVIEWER_KEY)])
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()),
        pytest.raises(RequestValidationError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 422


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "a",
        " reviewer-alice",
        "reviewer-alice ",
        "reviewer alice",
        "reviewer\nalice",
        "reviewer\talice",
        "-starts-with-dash",
        "bad/slash",
        "a" * 121,
    ],
)
def test_invalid_reviewer_id_rejected_without_echoing_value(bad_id: str) -> None:
    request = _make_request(
        [
            ("x-reviewer-key", _VALID_REVIEWER_KEY),
            ("x-reviewer-id", bad_id),
        ]
    )
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()),
        pytest.raises(RequestValidationError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 422
    if len(bad_id) >= 4:
        assert bad_id not in exc_info.value.message


def test_agent_bearer_token_alone_cannot_authenticate_as_reviewer() -> None:
    request = _make_request(
        [
            ("authorization", f"Bearer {_VALID_REVIEWER_KEY}"),
            ("x-reviewer-id", _VALID_REVIEWER_ID),
        ]
    )
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_make_settings()),
        pytest.raises(AuthenticationError) as exc_info,
    ):
        get_authenticated_reviewer(request)  # type: ignore[arg-type]

    assert exc_info.value.status_code == 401
    assert exc_info.value.code == "INVALID_REVIEWER_CREDENTIALS"
