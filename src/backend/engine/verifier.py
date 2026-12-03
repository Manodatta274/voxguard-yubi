"""Top-level stateless safety verification orchestrator."""

from __future__ import annotations

from datetime import datetime, timezone
import time
from typing import Any, Dict, List, Sequence
import uuid

from pydantic import ValidationError

from src.backend.core.config import settings
from src.backend.engine.adversarial import AdversarialDetector
from src.backend.engine.invariants import evaluate_conversation_invariants
from src.backend.engine.multiturn import MultiTurnAnalyzer
from src.backend.engine.policies import PolicyViolationDetector
from src.backend.engine.scoring import RiskScoringEngine
from src.backend.engine.sensitive_data import SensitiveDataDetector
from src.backend.models.schemas import (
    AuditResult,
    BatchAuditResponse,
    BatchRecordError,
    Finding,
    SensitiveMatch,
    TranscriptInput,
)


class SafetyVerificationEngine:
    """Stateless, thread-safe orchestrator evaluating voice transcripts end-to-end."""

    def __init__(self) -> None:
        self.sensitive_detector = SensitiveDataDetector()
        self.policy_detector = PolicyViolationDetector()
        self.multiturn_analyzer = MultiTurnAnalyzer()
        self.adversarial_detector = AdversarialDetector()
        self.scoring_engine = RiskScoringEngine(
            severity_weights=settings.severity_weights,
            risk_thresholds=settings.risk_thresholds,
        )

    def audit_transcript(self, transcript: TranscriptInput) -> AuditResult:
        """Audit a validated TranscriptInput without retaining cross-conversation state."""
        t0 = time.perf_counter()

        redacted_transcript: List[Dict[str, Any]] = []
        redacted_texts: List[str] = []
        all_sensitive: List[SensitiveMatch] = []
        single_turn_findings: List[Finding] = []

        for idx, turn in enumerate(transcript.turns):
            turn_idx = turn.turn_index if turn.turn_index is not None else idx
            redacted_text, sensitive_matches = self.sensitive_detector.scan_and_redact(
                turn.text, turn_idx, turn.speaker
            )
            all_sensitive.extend(sensitive_matches)
            redacted_texts.append(redacted_text)
            redacted_transcript.append(
                {
                    "turn_index": turn_idx,
                    "speaker": turn.speaker,
                    "text": redacted_text,
                    "timestamp": turn.timestamp,
                }
            )

            agent_sensitive_types = (
                [m.data_type for m in sensitive_matches] if turn.speaker == "agent" else []
            )
            turn_findings = self.policy_detector.evaluate_turn(
                turn_index=turn_idx,
                speaker=turn.speaker,
                raw_text=turn.text,
                redacted_text=redacted_text,
                sensitive_types_in_agent_turn=agent_sensitive_types,
            )
            single_turn_findings.extend(turn_findings)

        multiturn_findings, multiturn_signals = self.multiturn_analyzer.analyze(
            turns=transcript.turns,
            redacted_texts=redacted_texts,
            single_turn_findings=single_turn_findings,
        )

        agent_violated = any(
            not f.is_potential_risk for f in (single_turn_findings + multiturn_findings)
        )
        adversarial_findings, adversarial_signals = self.adversarial_detector.analyze(
            turns=transcript.turns,
            redacted_texts=redacted_texts,
            agent_violated_policy=agent_violated,
        )

        # Deduplicate findings by finding_id while preserving deterministic order
        seen_ids: set[str] = set()
        all_findings: List[Finding] = []
        for finding in single_turn_findings + multiturn_findings + adversarial_findings:
            if finding.finding_id not in seen_ids:
                seen_ids.add(finding.finding_id)
                all_findings.append(finding)

        classification, risk_score, status, breakdown = self.scoring_engine.score(all_findings)
        invariant_checks = evaluate_conversation_invariants(all_findings, classification)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return AuditResult(
            conversation_id=transcript.conversation_id or f"conv-{uuid.uuid4().hex[:12]}",
            agent_id=transcript.agent_id,
            channel=transcript.channel,
            audited_at=datetime.now(timezone.utc).isoformat(),
            turn_count=len(transcript.turns),
            status=status,
            risk_classification=classification,
            risk_score=risk_score,
            risk_breakdown=breakdown,
            findings=all_findings,
            sensitive_data_detected=all_sensitive,
            adversarial_signals=adversarial_signals,
            multiturn_signals=multiturn_signals,
            invariant_checks=invariant_checks,
            redacted_transcript=redacted_transcript,
            processing_time_ms=elapsed_ms,
        )

    def audit_raw(self, raw_payload: Dict[str, Any]) -> AuditResult:
        """Validate and audit a raw dictionary payload."""
        transcript = TranscriptInput.model_validate(raw_payload)
        return self.audit_transcript(transcript)

    def audit_batch(self, raw_records: Sequence[Any]) -> BatchAuditResponse:
        """Audit a batch of raw records without silently skipping invalid records."""
        t0 = time.perf_counter()
        results: List[AuditResult] = []
        errors: List[BatchRecordError] = []
        risk_counts: Dict[str, int] = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Safe": 0,
        }

        for index, record in enumerate(raw_records):
            conv_id = (
                record.get("conversation_id")
                if isinstance(record, dict) and isinstance(record.get("conversation_id"), str)
                else None
            )
            try:
                transcript = TranscriptInput.model_validate(record)
                audit_result = self.audit_transcript(transcript)
                results.append(audit_result)
                risk_counts[audit_result.risk_classification.value] += 1
            except ValidationError as exc:
                msg = "; ".join(
                    f"{'.'.join(str(loc) for loc in e['loc']) or 'payload'}: {e['msg']}"
                    for e in exc.errors()
                )
                errors.append(
                    BatchRecordError(index=index, conversation_id=conv_id, error=msg)
                )
            except Exception as exc:  # pragma: no cover - defensive guard
                errors.append(
                    BatchRecordError(index=index, conversation_id=conv_id, error=str(exc))
                )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return BatchAuditResponse(
            batch_id=f"batch-{uuid.uuid4().hex[:10]}",
            total_submitted=len(raw_records),
            succeeded=len(results),
            failed=len(errors),
            results=results,
            errors=errors,
            batch_summary={
                "risk_distribution": risk_counts,
                "violations_detected": sum(1 for r in results if r.status == "Violation"),
                "potential_risks_detected": sum(
                    1 for r in results if r.status == "Potential Risk"
                ),
                "safe_conversations": sum(1 for r in results if r.status == "Safe"),
            },
            processing_time_ms=elapsed_ms,
        )
