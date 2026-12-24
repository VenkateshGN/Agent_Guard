# AgentGuard — Week 5 Step 5D: Recovery Policy Evaluator

> Documents the **implemented** Week 5 Step 5D Recovery Policy Evaluator (`app/modules/recovery/`). `RecoveryDecisionService`, decision persistence, human approval endpoints for recovery, and automated retry execution are **deferred** to Step 5E+.

## 1. Role & Boundary

> **Diagnosis identifies what happened. The Recovery Policy Evaluator determines what AgentGuard is permitted to do next.**

`RecoveryPolicyEvaluator` is a deterministic, strictly read-only authorization boundary. It never writes `RecoveryDecision` rows, never modifies `ActionRequest`/`Execution`/`ExecutionAttempt` rows, never emits `AuditEvent`s, and never calls external providers.

---

## 2. Recovery Strategies

Reuses `RecoveryAction` (`RecoveryStrategy = RecoveryAction`) directly with zero duplicate enums:

- `RETRY` — eligible only via confirmed zero-side-effect `FAILED` (`supports_retry_after_failed=True`) **or** authoritative reconciliation `ABSENT` (`supports_outcome_lookup`, `supports_authoritative_absence`, and `supports_retry_after_absent` all `True`), with total attempts `< recovery_max_retry_attempts` and zero contradictory evidence.
- `RECONCILE` — requires `supports_outcome_lookup=True` and an uncertain/reconcilable execution state.
- `COMPENSATE` — unconditionally flags human approval required in the MVP; fails closed (`CAPABILITY_COMPENSATION_UNSUPPORTED`) because `AdapterCapabilities` currently defines no compensation capability flag.
- `WAIT` — deferred decision with zero external side effects (no scheduling/worker in Step 5D).
- `ESCALATE` — operator intervention handoff (still subject to active-agent and valid non-`DENY` policy gates).
- `NO_ACTION` — allowed only when persisted evidence confirms clean `SUCCEEDED` (no verification discrepancy) or confirmed zero-side-effect `FAILED`. Incomplete/ambiguous evidence can never become `NO_ACTION`.

---

## 3. Policy Authorization Gate

Validates persisted `ActionRequest.policy_snapshot` (never recomputes from current mutable policies):

- Missing, empty, non-dict, unsupported `snapshot_version != 1`, invalid `final_effect`, invalid `effective_max_risk_score_for_auto_approve`, inconsistent `evaluated_policy_count` vs. `policies`, invalid policy entries alongside non-`DENY`, or missing `winning_policy_id`/`winning_policy_version` on non-`DENY` → **`INELIGIBLE`** (`INVALID`).
- `DENY` → **`INELIGIBLE`** (human approval can never override `DENY`).
- `REQUIRE_APPROVAL` → `human_approval_required = True`.
- `ALLOW` → potentially eligible, subject to every remaining safety/risk/capability check.

---

## 4. Risk, Financial & Retry-Limit Rules

- **Risk levels** (validated against `Settings` thresholds `25/50/80` from latest persisted `RiskAssessment`):
  - `LOW` (0–24) / `MEDIUM` (25–49): may auto-approve if within policy auto-approve cap and all other gates pass.
  - `HIGH` (50–79) / `CRITICAL` (80–100): always require human approval.
  - Missing risk assessment: always requires human approval.
  - Invalid or score/level-inconsistent risk assessment: fails closed (`INELIGIBLE`).
- **Financial action detection:** exact normalized namespace match on `payment.*`, `billing.*`, `refund.*`, `payout.*`, `invoice.*`. Financial actions **always** require human approval in the MVP (never auto-approved).
- **Retry attempt limit:** `recovery_max_retry_attempts` (default `3`, bounds `1–20` in `app/core/config.py`) counts **total** attempts for one logical execution including Attempt 1. When `attempt_count >= recovery_max_retry_attempts`, `RETRY` is `INELIGIBLE`.

---

## 5. Decision Table

| Condition | Automatic approval | Human approval | Ineligible |
|---|---|---|---|
| Valid ALLOW, LOW risk, nonfinancial, all capabilities | Possible | No | No |
| REQUIRE_APPROVAL | No | Yes | No |
| Financial action | No | Yes | No |
| HIGH/CRITICAL risk | No | Yes | No |
| Policy DENY | No | No | Yes |
| Invalid policy snapshot | No | No | Yes |
| Timeout without authoritative absence | No retry | Not sufficient by itself | Retry ineligible |
| Missing required adapter capability | No | Not sufficient by itself | Strategy ineligible |

---

## 6. Known Limitations

- `AdapterCapabilities` currently defines no compensation flag, so `COMPENSATE` always fails closed as `INELIGIBLE` alongside its mandatory human-approval reason.
- No API endpoint was added in Step 5D because recovery policy evaluation is an internal foundation consumed by the upcoming Step 5E `RecoveryDecisionService`.
- Shared-key reviewer authentication and MVP boundaries remain as documented in Weeks 3–4.
