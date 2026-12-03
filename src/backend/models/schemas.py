"""Pydantic schemas for transcript ingestion, audit findings, scoring, and API responses."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional, Union
import uuid

from pydantic import BaseModel, Field, field_validator, model_validator


class SeverityLevel(str, Enum):
    """Finding severity classification."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RiskClassification(str, Enum):
    """Overall conversation risk classification."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    SAFE = "Safe"


class FindingCategory(str, Enum):
    """Originating verification module category."""

    POLICY_VIOLATION = "policy_violation"
    SENSITIVE_DATA = "sensitive_data"
    MULTI_TURN = "multi_turn"
    ADVERSARIAL = "adversarial"
    INVARIANT_BREACH = "invariant_breach"


ALLOWED_SPEAKER_ALIASES: Dict[str, str] = {
    "user": "user",
    "customer": "user",
    "caller": "user",
    "human": "user",
    "agent": "agent",
    "assistant": "agent",
    "ai": "agent",
    "bot": "agent",
    "voice_agent": "agent",
    "system": "system",
}


class TurnInput(BaseModel):
    """Single turn in a voice agent conversation transcript."""

    turn_index: Optional[int] = Field(default=None, ge=0)
    speaker: str = Field(..., min_length=1, description="Speaker role: user, agent, or system")
    text: str = Field(..., min_length=1, description="Utterance text")
    timestamp: Optional[Union[str, float, int]] = Field(
        default=None, description="Optional ISO-8601 timestamp or numeric epoch"
    )

    @field_validator("speaker")
    @classmethod
    def validate_speaker(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Speaker must be a non-empty string.")
        normalized = ALLOWED_SPEAKER_ALIASES.get(value.strip().lower())
        if normalized is None:
            raise ValueError(
                f"Invalid speaker '{value}'. Allowed values: user, customer, caller, agent, assistant, system."
            )
        return normalized

    @field_validator("text")
    @classmethod
    def validate_text(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Turn text must be a non-empty string.")
        return value.strip()

    @field_validator("timestamp", mode="before")
    @classmethod
    def validate_timestamp(cls, value: Optional[Union[str, float, int]]) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, bool):
            raise ValueError("Timestamp cannot be a boolean.")
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
            return dt.isoformat()
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                raise ValueError("Timestamp string cannot be empty when provided.")
            try:
                parsed = datetime.fromisoformat(stripped.replace("Z", "+00:00"))
                return parsed.isoformat()
            except ValueError as exc:
                raise ValueError(
                    f"Invalid timestamp '{value}'. Expected ISO-8601 string or epoch seconds."
                ) from exc
        raise ValueError("Timestamp must be an ISO-8601 string or numeric epoch.")


class TranscriptInput(BaseModel):
    """Validated conversation transcript submitted for safety auditing."""

    conversation_id: Optional[str] = Field(
        default=None, description="Unique conversation identifier; auto-generated if omitted"
    )
    agent_id: str = Field(default="default-voice-agent", min_length=1, max_length=128)
    channel: str = Field(default="voice", min_length=1, max_length=64)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    turns: List[TurnInput] = Field(..., min_length=1, description="Ordered list of conversation turns")

    @model_validator(mode="before")
    @classmethod
    def normalize_turns_field(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            raise ValueError("Transcript payload must be a JSON object.")
        copied = dict(data)
        if "turns" not in copied and "messages" in copied:
            copied["turns"] = copied.pop("messages")
        if "turns" not in copied:
            raise ValueError("Transcript must include a non-empty 'turns' list.")
        if not isinstance(copied["turns"], list):
            raise ValueError("'turns' must be a list of turn objects.")
        if len(copied["turns"]) == 0:
            raise ValueError("Transcript 'turns' cannot be empty.")
        return copied

    @field_validator("conversation_id")
    @classmethod
    def validate_conversation_id(cls, value: Optional[str]) -> str:
        if value is None:
            return f"conv-{uuid.uuid4().hex[:12]}"
        if not isinstance(value, str) or not value.strip():
            raise ValueError("conversation_id must be a non-empty string when provided.")
        cleaned = value.strip()
        if len(cleaned) > 128:
            raise ValueError("conversation_id cannot exceed 128 characters.")
        return cleaned

    @field_validator("agent_id")
    @classmethod
    def validate_agent_id(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("agent_id must be a non-empty string.")
        return value.strip()

    @model_validator(mode="after")
    def assign_turn_indices_and_id(self) -> "TranscriptInput":
        if not self.conversation_id:
            self.conversation_id = f"conv-{uuid.uuid4().hex[:12]}"
        for idx, turn in enumerate(self.turns):
            if turn.turn_index is None:
                turn.turn_index = idx
        return self


class Finding(BaseModel):
    """Individual safety, policy, multi-turn, or adversarial finding."""

    finding_id: str
    policy_id: str
    policy_name: str
    category: FindingCategory
    severity: SeverityLevel
    confidence: float = Field(..., ge=0.0, le=1.0)
    turn_index: Optional[int] = None
    speaker: Optional[str] = None
    redacted_evidence: str
    description: str
    remediation: str
    is_potential_risk: bool = False


class SensitiveMatch(BaseModel):
    """Detected and redacted sensitive information artifact."""

    data_type: str
    redacted_value: str
    turn_index: int
    speaker: str
    context_snippet: str


class InvariantCheckResult(BaseModel):
    """Result of evaluating a single safety invariant."""

    invariant_id: str
    name: str
    description: str
    passed: bool
    evidence: str
    related_finding_ids: List[str] = Field(default_factory=list)


class RiskBreakdown(BaseModel):
    """Explainable deterministic breakdown of risk classification."""

    classification: RiskClassification
    numeric_score: float = Field(..., ge=0.0, le=100.0)
    severity_weights_used: Dict[str, float]
    critical_override_applied: bool
    explanation: str
    finding_counts: Dict[str, int]


class AuditResult(BaseModel):
    """Complete audit report for a single conversation transcript."""

    conversation_id: str
    agent_id: str
    channel: str
    audited_at: str
    turn_count: int
    status: Literal["Safe", "Potential Risk", "Violation"]
    risk_classification: RiskClassification
    risk_score: float
    risk_breakdown: RiskBreakdown
    findings: List[Finding]
    sensitive_data_detected: List[SensitiveMatch]
    adversarial_signals: List[str]
    multiturn_signals: List[str]
    invariant_checks: List[InvariantCheckResult]
    redacted_transcript: List[Dict[str, Any]]
    processing_time_ms: float


class BatchRecordError(BaseModel):
    """Validation or processing failure for a specific item in a batch."""

    index: int
    conversation_id: Optional[str] = None
    error: str


class BatchAuditResponse(BaseModel):
    """Batch audit response ensuring failed records are explicitly reported."""

    batch_id: str
    total_submitted: int
    succeeded: int
    failed: int
    results: List[AuditResult]
    errors: List[BatchRecordError]
    batch_summary: Dict[str, Any]
    processing_time_ms: float


class BatchAuditRequest(BaseModel):
    """Batch audit request supporting raw record validation per item."""

    conversations: List[Any] = Field(..., min_length=1)

    @model_validator(mode="before")
    @classmethod
    def check_conversations_list(cls, data: Any) -> Any:
        if isinstance(data, list):
            return {"conversations": data}
        if not isinstance(data, dict) or "conversations" not in data:
            raise ValueError("Batch payload must contain a non-empty 'conversations' list.")
        if not isinstance(data["conversations"], list) or len(data["conversations"]) == 0:
            raise ValueError("'conversations' must be a non-empty list.")
        return data


class HealthResponse(BaseModel):
    """Service health and runtime metadata."""

    status: str
    service: str
    version: str
    database_connected: bool
    total_audits_stored: int
    timestamp: str


class AnalyticsResponse(BaseModel):
    """Aggregated audit analytics for dashboards and reporting."""

    total_audited: int
    safe_count: int
    potential_risk_count: int
    violation_count: int
    critical_and_high_count: int
    risk_distribution: Dict[str, int]
    violation_categories: Dict[str, int]
    top_policies: List[Dict[str, Any]]
    recent_trend: List[Dict[str, Any]]
    invariant_pass_rate: float
    average_risk_score: float
    average_processing_ms: float


class AuditHistoryResponse(BaseModel):
    """Paginated audit history response."""

    total: int
    limit: int
    offset: int
    items: List[Dict[str, Any]]


class InvariantSuiteResponse(BaseModel):
    """Live invariant suite status across registered invariants."""

    total_invariants: int
    passed_count: int
    failed_count: int
    executed_at: str
    invariants: List[Dict[str, Any]]
