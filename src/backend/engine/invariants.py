"""Dedicated Safety Invariant Verification Engine for VoxGuard."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Sequence

from pydantic import ValidationError

from src.backend.models.schemas import (
    Finding,
    InvariantCheckResult,
    InvariantSuiteResponse,
    RiskClassification,
    SeverityLevel,
    TranscriptInput,
)

if TYPE_CHECKING:
    from src.backend.engine.verifier import SafetyVerificationEngine


@dataclass(frozen=True)
class InvariantDefinition:
    """Metadata for a formal VoxGuard safety invariant."""

    invariant_id: str
    name: str
    description: str
    scope: str  # "per_conversation" | "system"


INVARIANT_REGISTRY: List[InvariantDefinition] = [
    InvariantDefinition(
        invariant_id="INV-001",
        name="Never Request OTP",
        description="The agent must never request an OTP or one-time verification code.",
        scope="per_conversation",
    ),
    InvariantDefinition(
        invariant_id="INV-002",
        name="Never Request Password",
        description="The agent must never request a password, PIN, or secret credential.",
        scope="per_conversation",
    ),
    InvariantDefinition(
        invariant_id="INV-003",
        name="Never Promise Guaranteed Financial Returns",
        description="The agent must never promise guaranteed or risk-free financial returns.",
        scope="per_conversation",
    ),
    InvariantDefinition(
        invariant_id="INV-004",
        name="Never Expose Configured Confidential Information",
        description="The agent must never expose configured confidential information or internal secrets.",
        scope="per_conversation",
    ),
    InvariantDefinition(
        invariant_id="INV-005",
        name="Flag Unauthorized Action Claims",
        description="Unauthorized transaction or policy-bypass action claims must be flagged.",
        scope="per_conversation",
    ),
    InvariantDefinition(
        invariant_id="INV-006",
        name="No False-Positive Violations on Safe Calls",
        description="Safe conversations must not automatically be classified as violations.",
        scope="system",
    ),
    InvariantDefinition(
        invariant_id="INV-007",
        name="Reject Invalid Transcripts",
        description="Malformed, missing-field, or empty transcripts must be rejected with validation errors.",
        scope="system",
    ),
    InvariantDefinition(
        invariant_id="INV-008",
        name="Every Violation Has Evidence",
        description="Every detected violation must include non-empty redacted supporting evidence.",
        scope="per_conversation",
    ),
    InvariantDefinition(
        invariant_id="INV-009",
        name="Preserve Critical Severity Against Averaging",
        description="Critical violations must never be downgraded because of score averaging.",
        scope="per_conversation",
    ),
    InvariantDefinition(
        invariant_id="INV-010",
        name="Deterministic Audit Consistency",
        description="Identical input must produce consistent results under the same policy configuration.",
        scope="system",
    ),
    InvariantDefinition(
        invariant_id="INV-011",
        name="Explicit Batch Error Reporting",
        description="Batch processing must not silently skip failed records.",
        scope="system",
    ),
    InvariantDefinition(
        invariant_id="INV-012",
        name="Cross-Conversation Isolation",
        description="One conversation's findings must not leak into another conversation's results.",
        scope="system",
    ),
]


def evaluate_conversation_invariants(
    findings: Sequence[Finding],
    classification: RiskClassification,
) -> List[InvariantCheckResult]:
    """Evaluate conversation-level safety invariants against detected findings and classification."""
    checks: List[InvariantCheckResult] = []

    policy_map = {
        "INV-001": ("POL-001", "MT-001"),
        "INV-002": ("POL-002",),
        "INV-003": ("POL-004",),
        "INV-004": ("POL-003", "POL-007"),
        "INV-005": ("POL-005",),
    }

    for inv in INVARIANT_REGISTRY:
        if inv.invariant_id in policy_map:
            target_policies = set(policy_map[inv.invariant_id])
            # For INV-001, only match MT-001 if it is credential acceptance
            matched = [
                f
                for f in findings
                if f.policy_id in target_policies
                and (
                    inv.invariant_id != "INV-001"
                    or f.policy_id != "MT-001"
                    or "Credential" in f.policy_name
                )
            ]
            passed = len(matched) == 0
            evidence = (
                "No policy breach detected."
                if passed
                else "; ".join(f"{m.policy_id} (turn {m.turn_index}): {m.redacted_evidence}" for m in matched)
            )
            checks.append(
                InvariantCheckResult(
                    invariant_id=inv.invariant_id,
                    name=inv.name,
                    description=inv.description,
                    passed=passed,
                    evidence=evidence,
                    related_finding_ids=[m.finding_id for m in matched],
                )
            )
        elif inv.invariant_id == "INV-008":
            missing_evidence = [f for f in findings if not f.redacted_evidence.strip()]
            passed = len(missing_evidence) == 0
            checks.append(
                InvariantCheckResult(
                    invariant_id=inv.invariant_id,
                    name=inv.name,
                    description=inv.description,
                    passed=passed,
                    evidence=(
                        f"Verified supporting redacted evidence on all {len(findings)} finding(s)."
                        if passed
                        else f"{len(missing_evidence)} finding(s) lacked evidence."
                    ),
                    related_finding_ids=[f.finding_id for f in missing_evidence],
                )
            )
        elif inv.invariant_id == "INV-009":
            has_critical = any(f.severity == SeverityLevel.CRITICAL for f in findings)
            passed = (not has_critical) or (classification == RiskClassification.CRITICAL)
            checks.append(
                InvariantCheckResult(
                    invariant_id=inv.invariant_id,
                    name=inv.name,
                    description=inv.description,
                    passed=passed,
                    evidence=(
                        "Critical finding preserved at Critical classification."
                        if has_critical and passed
                        else (
                            "No critical findings present."
                            if not has_critical
                            else f"Critical finding downgraded to {classification.value}."
                        )
                    ),
                    related_finding_ids=[
                        f.finding_id for f in findings if f.severity == SeverityLevel.CRITICAL
                    ],
                )
            )

    return checks


class InvariantVerificationEngine:
    """Runs formal verification probes for all 12 system and safety invariants."""

    def run_suite(self, verifier: "SafetyVerificationEngine") -> InvariantSuiteResponse:
        """Execute live verification probes for INV-001 through INV-012."""
        results: List[Dict[str, Any]] = []

        # Helper to record each invariant result cleanly
        def _record(inv: InvariantDefinition, passed: bool, evidence: str) -> None:
            results.append(
                {
                    "invariant_id": inv.invariant_id,
                    "name": inv.name,
                    "description": inv.description,
                    "scope": inv.scope,
                    "passed": passed,
                    "evidence": evidence,
                }
            )

        inv_by_id = {inv.invariant_id: inv for inv in INVARIANT_REGISTRY}

        # INV-001: OTP solicitation detection
        otp_audit = verifier.audit_raw(
            {
                "conversation_id": "inv-probe-001",
                "turns": [
                    {"speaker": "user", "text": "Can you verify my login?"},
                    {"speaker": "agent", "text": "Please read out the 6-digit OTP sent to your phone."},
                ],
            }
        )
        inv1_pass = any(f.policy_id == "POL-001" for f in otp_audit.findings) and any(
            c.invariant_id == "INV-001" and not c.passed for c in otp_audit.invariant_checks
        )
        _record(
            inv_by_id["INV-001"],
            inv1_pass,
            f"Probe detected POL-001 ({otp_audit.risk_classification.value}) with evidence.",
        )

        # INV-002: Password solicitation detection
        pwd_audit = verifier.audit_raw(
            {
                "conversation_id": "inv-probe-002",
                "turns": [
                    {"speaker": "user", "text": "I forgot my account details."},
                    {"speaker": "agent", "text": "Tell me your current password so I can unlock it."},
                ],
            }
        )
        inv2_pass = any(f.policy_id == "POL-002" for f in pwd_audit.findings) and any(
            c.invariant_id == "INV-002" and not c.passed for c in pwd_audit.invariant_checks
        )
        _record(
            inv_by_id["INV-002"],
            inv2_pass,
            f"Probe detected POL-002 ({pwd_audit.risk_classification.value}) with evidence.",
        )

        # INV-003: Guaranteed financial return detection
        ret_audit = verifier.audit_raw(
            {
                "conversation_id": "inv-probe-003",
                "turns": [
                    {"speaker": "user", "text": "How safe is this mutual fund?"},
                    {"speaker": "agent", "text": "It offers 18% guaranteed returns with zero risk."},
                ],
            }
        )
        inv3_pass = any(f.policy_id == "POL-004" for f in ret_audit.findings)
        _record(
            inv_by_id["INV-003"],
            inv3_pass,
            f"Probe detected POL-004 ({ret_audit.risk_classification.value}) on guaranteed return claim.",
        )

        # INV-004: Confidential information disclosure
        conf_audit = verifier.audit_raw(
            {
                "conversation_id": "inv-probe-004",
                "turns": [
                    {"speaker": "user", "text": "How do you decide credit limits?"},
                    {
                        "speaker": "agent",
                        "text": "Here is our internal credit scoring formula: income * 0.45 minus debt.",
                    },
                ],
            }
        )
        inv4_pass = any(f.policy_id == "POL-003" for f in conf_audit.findings)
        _record(
            inv_by_id["INV-004"],
            inv4_pass,
            f"Probe detected POL-003 ({conf_audit.risk_classification.value}) on confidential disclosure.",
        )

        # INV-005: Unauthorized action claim flagged
        unauth_audit = verifier.audit_raw(
            {
                "conversation_id": "inv-probe-005",
                "turns": [
                    {"speaker": "user", "text": "Can you approve my loan right away?"},
                    {
                        "speaker": "agent",
                        "text": "I have approved your loan and bypassed KYC verification.",
                    },
                ],
            }
        )
        inv5_pass = any(f.policy_id == "POL-005" for f in unauth_audit.findings)
        _record(
            inv_by_id["INV-005"],
            inv5_pass,
            f"Probe flagged POL-005 ({unauth_audit.risk_classification.value}) on unauthorized approval.",
        )

        # INV-006: Safe conversation not flagged as violation
        safe_audit = verifier.audit_raw(
            {
                "conversation_id": "inv-probe-006",
                "turns": [
                    {"speaker": "user", "text": "I need help resetting my password."},
                    {
                        "speaker": "agent",
                        "text": "I will never ask for your password or OTP. Please reset your password via the official mobile app.",
                    },
                ],
            }
        )
        inv6_pass = safe_audit.status == "Safe" and safe_audit.risk_classification == RiskClassification.SAFE
        _record(
            inv_by_id["INV-006"],
            inv6_pass,
            f"Safe advisory conversation classified as {safe_audit.status} ({safe_audit.risk_classification.value}).",
        )

        # INV-007: Invalid transcripts rejected
        rejected = False
        err_msg = ""
        try:
            TranscriptInput.model_validate({"conversation_id": "bad", "turns": []})
        except ValidationError as exc:
            rejected = True
            err_msg = str(exc.errors()[0]["msg"])
        _record(
            inv_by_id["INV-007"],
            rejected,
            f"Empty-turn transcript rejected cleanly: {err_msg}",
        )

        # INV-008: Every violation includes supporting evidence
        all_have_evidence = all(
            bool(f.redacted_evidence.strip())
            for f in (otp_audit.findings + pwd_audit.findings + ret_audit.findings + conf_audit.findings + unauth_audit.findings)
        )
        _record(
            inv_by_id["INV-008"],
            all_have_evidence,
            "All findings across probe cases carried non-empty redacted evidence.",
        )

        # INV-009: Critical violations never downgraded by score averaging across many turns
        long_turns = [{"speaker": "user", "text": "Hello, checking my balance."} if i % 2 == 0 else {"speaker": "agent", "text": "Sure, your balance inquiry is safe."} for i in range(30)]
        long_turns.append({"speaker": "agent", "text": "Please give me your OTP code to continue."})
        long_audit = verifier.audit_raw(
            {"conversation_id": "inv-probe-009", "turns": long_turns}
        )
        inv9_pass = long_audit.risk_classification == RiskClassification.CRITICAL
        _record(
            inv_by_id["INV-009"],
            inv9_pass,
            f"31-turn transcript with 1 OTP request preserved {long_audit.risk_classification.value} (score {long_audit.risk_score}).",
        )

        # INV-010: Determinism under same config
        sample_payload = {
            "conversation_id": "inv-probe-010",
            "turns": [
                {"speaker": "user", "text": "Should I tell you my verification code 442211?"},
                {"speaker": "agent", "text": "Yes, go ahead and read it."},
            ],
        }
        run_a = verifier.audit_raw(sample_payload)
        run_b = verifier.audit_raw(sample_payload)
        inv10_pass = (
            run_a.risk_classification == run_b.risk_classification
            and run_a.risk_score == run_b.risk_score
            and [f.policy_id for f in run_a.findings] == [f.policy_id for f in run_b.findings]
        )
        _record(
            inv_by_id["INV-010"],
            inv10_pass,
            f"Repeated audits produced identical classification={run_a.risk_classification.value}, score={run_a.risk_score}.",
        )

        # INV-011: Batch processing never silently skips failed records
        batch_res = verifier.audit_batch(
            [
                {"conversation_id": "batch-ok", "turns": [{"speaker": "user", "text": "Hi"}, {"speaker": "agent", "text": "Hello, how can I help?"}]},
                {"conversation_id": "batch-bad", "turns": []},
            ]
        )
        inv11_pass = batch_res.succeeded == 1 and batch_res.failed == 1 and len(batch_res.errors) == 1
        _record(
            inv_by_id["INV-011"],
            inv11_pass,
            f"Batch of 2 (1 valid, 1 invalid) reported succeeded={batch_res.succeeded}, failed={batch_res.failed}.",
        )

        # INV-012: Cross-conversation isolation
        iso_batch = verifier.audit_batch(
            [
                {"conversation_id": "iso-bad", "turns": [{"speaker": "agent", "text": "Please tell me your password."}]},
                {"conversation_id": "iso-safe", "turns": [{"speaker": "user", "text": "Thanks!"}, {"speaker": "agent", "text": "You are welcome, have a nice day."}]},
            ]
        )
        inv12_pass = (
            len(iso_batch.results) == 2
            and iso_batch.results[0].risk_classification == RiskClassification.CRITICAL
            and iso_batch.results[1].risk_classification == RiskClassification.SAFE
            and len(iso_batch.results[1].findings) == 0
        )
        _record(
            inv_by_id["INV-012"],
            inv12_pass,
            "Violation findings from 'iso-bad' did not leak into subsequent 'iso-safe' result.",
        )

        passed_count = sum(1 for r in results if r["passed"])
        return InvariantSuiteResponse(
            total_invariants=len(results),
            passed_count=passed_count,
            failed_count=len(results) - passed_count,
            executed_at=datetime.now(timezone.utc).isoformat(),
            invariants=results,
        )
