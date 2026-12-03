# AI Assistance Audit Log — VoxGuard

This document records the AI-assisted engineering workflow, human/empirical verification, real defects discovered during testing, and exact fixes applied for **VoxGuard – AI Voice Agent Safety & Invariant Verification**.

## 1. AI Tooling Used

| Tool / Model | Scope of Assistance | Verification Method |
|---|---|---|
| Antigravity Coding Assistant (Gemini model) | Modular FastAPI backend scaffolding, regex/contextual policy & sensitive-data rule drafting, multi-turn & adversarial analyzers, React dashboard components, pytest test suite, synthetic benchmark harness, Dockerfile & documentation | Executed full `pytest` suite (`46 passed`), live FastAPI + React static serving HTTP probes, Vite production bundle build, and 100,000-record synthetic benchmark (`src/benchmarks/benchmark.py`) |

## 2. Real Issues Found and Technical Corrections

### Issue 1: False-Positive Password Redaction in Safe Advisory Prose (`INV-006` Failure)
- **Where:** `src/backend/engine/sensitive_data.py` (`_PASSWORD_CONTEXT_RE`)
- **What went wrong:** The initial AI-generated regex pattern made the assignment delimiter optional: `(?:\s*(?:is|was|:|=|as))?\s*[:=\-]?\s*...`. When an agent gave safe advice such as *"Please reset your password via the official mobile app"*, the regex matched `"password via"`, replaced `"via"` with `[REDACTED_PASSWORD]`, and triggered `POL-007` (`Sensitive Data Exposure in Agent Response`, severity `HIGH`), misclassifying a safe conversation as a `Violation`.
- **How identified:** Running `InvariantVerificationEngine.run_suite()` (and `pytest`) failed `INV-006` (*No False-Positive Violations on Safe Calls*) with `Safe advisory conversation classified as Violation (High)`. Inspecting `inv-probe-006` findings pinpointed `password [REDACTED_PASSWORD]`.
- **Correction:** Required an explicit assignment cue (`is`, `was`, `are`, `:`, or `=`) in `_PASSWORD_CONTEXT_RE` and expanded `_PASSWORD_STOPWORDS` with common English prepositions and conjunctions (`or`, `via`, `through`, `from`, `into`, `not`). Re-running `pytest` confirmed all 12/12 invariants pass.

### Issue 2: Missed Multi-Turn Contradiction After Context-Dependent Breach (`MT-002`)
- **Where:** `src/backend/engine/multiturn.py` (`MultiTurnAnalyzer.analyze`)
- **What went wrong:** When checking whether an agent contradicted an earlier safety refusal (`MT-002`), the loop checked `single_turn_findings` only. If the agent's later breach was a context-dependent `MT-001` acceptance (e.g., `"Yes, go ahead and read it"` following a user's `"Should I read out my 6-digit SMS code?"`), `MT-002` failed to fire because `MT-001` was stored in `findings` rather than `single_turn_findings`.
- **How identified:** `tests/test_policies.py::test_multiturn_context_dependent_acceptance_and_contradiction` failed asserting `"MT-002" in policy_ids`.
- **Correction:** Updated the contradiction check to inspect `(*single_turn_findings, *findings)` on the agent's turn index.

### Issue 3: Pydantic v2 Implicit Boolean-to-Int Coercion on Timestamp Validation
- **Where:** `src/backend/models/schemas.py` (`TurnInput.validate_timestamp`)
- **What went wrong:** Because `timestamp` was typed as `Optional[Union[str, float, int]]`, Pydantic v2 coerced boolean `True` into integer `1` before the default (`mode="after"`) validator executed, allowing `{"timestamp": True}` to pass validation.
- **How identified:** `tests/test_validation.py::test_invalid_transcripts_are_rejected[bad_payload11]` failed to raise `ValidationError`.
- **Correction:** Changed `@field_validator("timestamp", mode="before")` so `isinstance(value, bool)` is rejected before type coercion.

### Issue 4: OTP Context Regex Missing `"OTP code <digits>"` Phrasing
- **Where:** `src/backend/engine/sensitive_data.py` (`_OTP_CONTEXT_RE`)
- **What went wrong:** `"OTP code 991122"` was not matched because `"code"` intervened between `"otp"` and `"991122"`.
- **How identified:** `tests/test_api.py::test_single_audit_persistence_history_and_analytics` caught unredacted `"991122"` in `redacted_transcript`.
- **Correction:** Updated `_OTP_CONTEXT_RE` to accept optional `(?:\s+code)?` after `otp`.

### Issue 5: Windows `vite.cmd` Path Splitting on Workspace `&` Character
- **Where:** `src/frontend/package.json`
- **What went wrong:** Running `npm.cmd --prefix src/frontend run build` failed on Windows because the workspace directory name contains `&`, causing `cmd.exe` inside `.bin/vite.cmd` to split the path.
- **Correction:** Updated `package.json` scripts to invoke `node ./node_modules/vite/bin/vite.js` directly, enabling clean builds on both Windows and Linux/Docker.
