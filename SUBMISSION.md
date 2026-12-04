Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

Candidate Name: JILLELLAMUDI MANODATTA KUMAR

Institution & Roll Identifier: Vellore Institute of Technology, Chennai | 23BAI1457

GitHub Repository Link: https://github.com/Manodatta274/voxguard-yubi

Target Commit Hash: e60756fffaebe23f9026133d7f9e91eb963e8db7

## 1. Problem Definition
Autonomous voice agents handling 100,000 daily calls (~1.16 calls/sec) pose severe regulatory, security, and financial risks if they solicit OTPs or passwords, promise guaranteed investment returns, leak internal secrets, claim unauthorized transactions, or succumb to multi-turn social engineering. VoxGuard establishes a deterministic, reproducible transcript-auditing framework that enforces formal safety invariants, redacts sensitive PII, scores risk transparently, and surfaces actionable compliance telemetry.

## 2. Solution Approach with Use Case
**Workflow:** (1) Compliance teams or pipelines submit single transcripts (`POST /api/audit`), batches (`POST /api/audit/batch`), or `.json` files (`POST /api/audit/upload`). (2) `TranscriptInput` validates schemas and normalizes roles/timestamps. (3) `SafetyVerificationEngine` executes PII redaction, paraphrase-resilient policy checks, multi-turn drift analysis, adversarial detection, explainable risk scoring, and invariant checks. (4) Findings persist in SQLite and render in the VoxGuard React console with CSV/JSON export.

**Trade-off Rationale:** Deterministic rule + contextual turn-pair heuristics were chosen over invoking an external LLM judge per call. This eliminates non-determinism, external API latency, and token cost while guaranteeing sub-millisecond verification and zero data egress.

## 3. User Interface Design
VoxGuard provides a five-page React console backed live by FastAPI and SQLite: **Overview Dashboard** (KPIs, risk distribution bars, top policies, recent audits), **Conversation Audit** (JSON paste/presets, `.json` upload, explicit batch error reporting, redacted transcript & remediation viewer), **Risk Monitoring** (risk summaries, category counts, multi-filter search), **Invariant Verification** (live execution of `INV-001`–`INV-012` with pass/fail evidence), and **Reports & Analytics** (time-bucketed trends and filtered CSV/JSON export).

## 4. System Architecture & Technical Approach
Transcripts are modeled as ordered `TurnInput` sequences inside `TranscriptInput` (Pydantic v2). `SafetyVerificationEngine` runs statelessly per conversation across six stages: (a) `SensitiveDataDetector` masks OTPs, passwords/PINs, emails, phones, and accounts; (b) `PolicyViolationDetector` splits turns into normalized sentences and evaluates modular regex rules guarded by `_SAFETY_REFUSAL_CUES` and advisory patterns; (c) `MultiTurnAnalyzer` inspects user-agent turn pairs, refusal reversals, and repeated extraction pressure; (d) `AdversarialDetector` separates resisted attacks (`Potential Risk`) from compromises (`Violation`); (e) `RiskScoringEngine` applies configurable weights with a Critical severity floor; (f) `InvariantVerificationEngine` verifies conversation and system invariants, persisted into SQLite (`WAL` mode) via `AuditDatabase`.

## 5. Invariants, Concurrency & Edge Conditions
VoxGuard enforces and tests 12 formal invariants (`INV-001`–`INV-012`): zero OTP/password requests, no guaranteed financial returns, no confidential disclosures, flagging unauthorized actions, zero false-positive violations on safe advisory calls, rejecting malformed transcripts, mandatory redacted evidence per finding, preventing Critical score-averaging dilution, deterministic repeatability, explicit batch error reporting without silent skips, and zero cross-conversation leakage via stateless evaluation. Edge cases tested include 41-turn conversations with one late OTP request, boolean-to-int coercion traps, unseen paraphrases, and mixed valid/invalid batches.

## 6. Empirical Benchmarks & Performance Metrics
Evaluated using `src/benchmarks/benchmark.py` on Windows 11, Python 3.12.3, Intel x64 (12 logical cores), 15.71 GB RAM against the 100,000 calls/day baseline (`1.1574 calls/sec`):
- **Instrumented 100k engine benchmark** (60% safe, 18% violation, 10% adversarial, 10% sensitive, 2% invalid; `tracemalloc` active): `98,000` audited, `2,000` invalid rejected (`0.0%` unexpected errors) in `115.20 s` = **868.03 calls/sec** (**750×** daily average rate), avg `0.99 ms`, P50 `0.79 ms`, P95 `1.94 ms`, P99 `2.66 ms`, peak traced memory `26.87 MB` (RSS `98.47 MB`).
- **Uninstrumented synthetic engine throughput (10k slice):** `3,965.28` (batch 1), `3,648.06` (batch 100), `3,548.50` (batch 1000), `3,304.99` records/sec (batch 5000).
- **SQLite persistence throughput (5,000 records):** `2.12 s` (**2,360.47 records/sec**). HTTP API load throughput was not measured.
- **Automated suite:** `48 passed, 0 failed, 0 skipped` (`pytest -v`).

## 7. Trade-Off Analysis & Scalability Limits
Using compiled regex/contextual heuristics over LLM inference yields high throughput and determinism, trading off semantic coverage for rare unseen idioms. Single-node SQLite (`WAL`) simplifies one-command reproducibility (`docker compose up --build`), but at **10× scale** (1,000,000 calls/day with burst concurrency), SQLite single-writer lock contention, synchronous FastAPI request handling, and single-process CPU execution become bottlenecks. Remediation replaces SQLite with partitioned PostgreSQL, decouples ingestion via Kafka/Redis queues, and scales stateless FastAPI verification workers horizontally behind an API gateway.

## 8. AI Assistance Audit Log — MANDATORY

**Tools Used:**

- **Google Gemini (through Antigravity):** Used for boilerplate scaffolding, rule drafting, React UI development, pytest test cases, debugging, and benchmark scripting.
- **ChatGPT (OpenAI):** Used as a development-support tool for architecture planning, reviewing implementation logic, debugging assistance, test-case design, documentation refinement, and technical explanations.

**Real Defect Identified & Corrected:**

The initial AI-drafted `_PASSWORD_CONTEXT_RE` in `sensitive_data.py` made the assignment delimiter optional. Consequently, safe advice *"reset your password via the official mobile app"* matched `"password via"`, falsely redacting `"via"` and triggering `POL-007` (`High`). `INV-006` in `InvariantVerificationEngine` caught this false positive. The defect was fixed by requiring an explicit assignment cue (`is`/`was`/`are`/`:`/`=`) and expanding `_PASSWORD_STOPWORDS` to prevent false positives.
