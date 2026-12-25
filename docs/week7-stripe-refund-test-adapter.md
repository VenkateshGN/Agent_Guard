# Week 7 — Step 7D: Stripe Refund Test Adapter

## 1. Integration Architecture

`StripeRefundTestAdapter` (`app/modules/execution/adapters/stripe_refund.py`) is AgentGuard's first real external business-system adapter. It implements the existing `ExecutionAdapter` protocol (`execute`, `reconcile`, `verify`), registers through `build_adapter_registry(settings)`, uses `httpx` directly (zero extra dependencies, zero hidden auto-retries, TLS verification enforced), and runs automatically inside the **Step 7C isolated subprocess boundary**.

When `STRIPE_REFUND_ADAPTER_ENABLED=true`, `build_adapter_registry(settings)` excludes `payment.refund` from `MockExecutionAdapter` so failures **never** silently fall back to the mock adapter.

## 2. Supported Operation & Payload Schema

Supported operation: **`payment.refund`** only (`extra="forbid"`).

| Field | Type | Validation |
| --- | --- | --- |
| `payment_intent_id` | `str \| None` | `^pi_[A-Za-z0-9_]{6,120}$` (provide **exactly one** of `payment_intent_id` or `charge_id`) |
| `charge_id` | `str \| None` | `^ch_[A-Za-z0-9_]{6,120}$` |
| `amount` | `int \| None` | Positive integer in minor currency units (`1 <= amount <= STRIPE_MAX_REFUND_AMOUNT_MINOR`, rejects booleans/floats) |
| `currency` | `str \| None` | 3-letter ISO 4217 uppercase code |
| `reason` | `Literal \| None` | `duplicate` \| `fraudulent` \| `requested_by_customer` |
| `order_id` | `str \| None` | `^[A-Za-z0-9._:-]{1,128}$` (stored as Stripe `metadata[agentguard_order_id]`) |

Rejected: arbitrary URLs, arbitrary Stripe params, caller `api_key`, and caller `idempotency_key` overrides.

## 3. Stripe Test Mode Configuration

```text
STRIPE_REFUND_ADAPTER_ENABLED=false
STRIPE_TEST_API_KEY=sk_test_replace_with_stripe_test_mode_key
STRIPE_API_BASE_URL=https://api.stripe.com
STRIPE_CONNECT_TIMEOUT_SECONDS=3.0
STRIPE_READ_TIMEOUT_SECONDS=8.0
STRIPE_REQUEST_TIMEOUT_SECONDS=10.0
STRIPE_MAX_REFUND_AMOUNT_MINOR=1000000
```

Startup validation rejects live-mode keys (`sk_live_`, `rk_live_`) **even when disabled**, requires a valid `sk_test_` / `rk_test_` key when enabled, and requires `https://` outside `development`/`test`.

## 4. Credential Isolation & Step 7C Security Follow-ups

1. **Parent-side IPC output bounds (`runner.py`):** Replaced unbounded `proc.communicate()` with `_BoundedPipeReader` threads enforcing `max_response_bytes` and `max_stderr_bytes` strictly in the parent process. Flooded workers are forcefully terminated (`output_overflow`), pipes closed, and mapped to `UNKNOWN`.
2. **Hardened subprocess env:** Removed `USERPROFILE`, `HOME`, and arbitrary inherited `PYTHONPATH` from `BASE_ENV_ALLOWLIST`. `PYTHONPATH` is pinned to the trusted application root.
3. **Narrow Stripe credential transfer:** `STRIPE_TEST_API_KEY` is injected via `build_adapter_env(adapter_name, settings)` → `runner.run(..., adapter_env=...)` strictly for `stripe-refund-test` workers. It is **never** serialized into IPC request JSON, never passed to unrelated adapters, never logged, and never exposed in `__repr__` or dashboard responses.

## 5. Stable Idempotency & Retention Limitations

Relationship: `ActionRequest → Execution (unique idempotency_key ag_exec_...) → ExecutionAttempt → Stripe POST /v1/refunds (Idempotency-Key: ag_exec_...)`.

- AgentGuard's internal `executions.idempotency_key` is reused verbatim across attempts of the same logical execution.
- **Provider retention limitation:** Stripe idempotency keys are NOT permanent global guarantees (documented retention is bounded, typically ~24 hours). Never assume a key can be reused safely forever; ambiguous outcomes outside the retention window MUST stay `UNKNOWN` / escalate for manual review.

## 6. Conservative `AdapterCapabilities`

| Capability | Value | Reason |
| --- | :---: | --- |
| `supports_outcome_lookup` | `True` | Direct `GET /v1/refunds/{re_...}` when refund ID is known |
| `supports_authoritative_absence` | `False` | Unknown refund ID or `404` does NOT prove no refund was created |
| `supports_retry_after_absent` | `False` | Must stay `False` while absence is non-authoritative |
| `supports_retry_after_failed` | `False` | Conservative initial setting |
| `supports_outcome_verification` | `True` | Direct `GET /v1/refunds/{re_...}` verifies business state |

## 7. Outcome Mapping & Verification

| Stripe / API Condition | `execute()` Outcome | `reconcile()` | `verify()` |
| --- | --- | --- | --- |
| `200`/`201` refund `succeeded` | `SUCCEEDED` | `SUCCEEDED` | Checks `amount`, `currency`, `order_id`, `external_reference` → `VERIFIED` / `DISCREPANCY` |
| `200`/`201` refund `pending` | `SUCCEEDED` (pending verify) | `INDETERMINATE` | `INDETERMINATE` |
| `200`/`201` refund `failed` / `canceled` | `FAILED` | `FAILED` | `DISCREPANCY` (`STATUS_MISMATCH`) |
| Valid Stripe 4xx rejection (`400`/`401`/`402`/`403`/`404`) | `FAILED` | `INDETERMINATE` | `RECORD_NOT_FOUND` (on 404) |
| `429` rate limit | `UNKNOWN` | `INDETERMINATE` | `UNAVAILABLE` |
| `5xx`, timeout, connection reset, malformed JSON | `TIMEOUT` / `UNKNOWN` | `INDETERMINATE` | `UNAVAILABLE` |
| Missing/unknown refund ID | — | **`INDETERMINATE`** (never `ABSENT`) | `INDETERMINATE` |

## 8. Testing Strategy & Live Opt-In Tests

- **Automated (zero real Stripe credentials):** `tests/unit/test_stripe_refund_adapter.py`, `tests/integration/test_stripe_refund_integration.py` (real local `http.server` fake Stripe invoked through the real Step 7C worker subprocess against PostgreSQL 16), and Step 7C output-flood/env-hardening tests in `tests/unit/test_execution_isolation.py`.
- **Optional live Stripe Test Mode smoke test (skipped by default):**
  ```powershell
  $env:AGENTGUARD_RUN_LIVE_STRIPE_TESTS = "1"
  $env:STRIPE_TEST_API_KEY = "sk_test_..."
  uv run pytest tests/unit/test_stripe_refund_adapter.py -k test_live_stripe_test_mode_lookup_only
  ```

## 9. Known Limitations & Production Gaps

- Test Mode only; production live-mode payment credentials remain intentionally blocked.
- Unknown refund IDs after network drop cannot be automatically resolved via Stripe's eventually consistent search API — they remain `UNKNOWN` for manual investigation.
- No automatic background reconciliation scheduler yet (scheduled for **Step 7F**).
- No Redis rate limiting yet (scheduled for **Step 7E**).
