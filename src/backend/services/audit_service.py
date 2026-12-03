"""Audit orchestration, reporting, and export services."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from src.backend.core.config import BASE_DIR, settings
from src.backend.core.logging import get_logger
from src.backend.database.db import AuditDatabase
from src.backend.engine.invariants import InvariantVerificationEngine
from src.backend.engine.verifier import SafetyVerificationEngine
from src.backend.models.schemas import (
    AnalyticsResponse,
    AuditHistoryResponse,
    AuditResult,
    BatchAuditResponse,
    InvariantSuiteResponse,
    TranscriptInput,
)


logger = get_logger(__name__)


class AuditService:
    """Coordinates transcript auditing, SQLite persistence, analytics, and exports."""

    def __init__(self, db_path: str | None = None) -> None:
        self.engine = SafetyVerificationEngine()
        self.invariant_runner = InvariantVerificationEngine()
        self.db = AuditDatabase(db_path or settings.database_path)

    def audit_single(self, transcript: TranscriptInput) -> AuditResult:
        """Audit one validated transcript and persist its result."""
        result = self.engine.audit_transcript(transcript)
        self.db.save_audit(result)
        logger.info(
            "Audited conversation=%s risk=%s score=%.2f findings=%d",
            result.conversation_id,
            result.risk_classification.value,
            result.risk_score,
            len(result.findings),
        )
        return result

    def audit_batch(self, raw_records: Sequence[Any]) -> BatchAuditResponse:
        """Audit a batch of transcripts and persist all valid audit results."""
        if len(raw_records) > settings.max_batch_size:
            raise ValueError(
                f"Batch size {len(raw_records)} exceeds max_batch_size={settings.max_batch_size}."
            )
        batch_response = self.engine.audit_batch(raw_records)
        if batch_response.results:
            self.db.save_batch_audits(batch_response.results)
        logger.info(
            "Batch %s completed: submitted=%d succeeded=%d failed=%d",
            batch_response.batch_id,
            batch_response.total_submitted,
            batch_response.succeeded,
            batch_response.failed,
        )
        return batch_response

    def parse_uploaded_json(self, raw_bytes: bytes) -> List[Any]:
        """Parse uploaded JSON bytes into a list of conversation objects."""
        if not raw_bytes:
            raise ValueError("Uploaded file is empty.")
        if len(raw_bytes) > settings.max_upload_bytes:
            raise ValueError(
                f"Uploaded file exceeds maximum allowed size of {settings.max_upload_bytes} bytes."
            )
        try:
            decoded = raw_bytes.decode("utf-8")
            payload = json.loads(decoded)
        except UnicodeDecodeError as exc:
            raise ValueError("Uploaded file must be UTF-8 encoded JSON.") from exc
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSON file: {exc.msg} at line {exc.lineno}.") from exc

        if isinstance(payload, list):
            if not payload:
                raise ValueError("Uploaded JSON array is empty.")
            return payload
        if isinstance(payload, dict):
            if "conversations" in payload:
                if not isinstance(payload["conversations"], list) or not payload["conversations"]:
                    raise ValueError("'conversations' field in uploaded JSON must be a non-empty list.")
                return payload["conversations"]
            return [payload]
        raise ValueError("Uploaded JSON must be a transcript object, an array of transcripts, or {'conversations': [...]}.")

    def get_history(
        self,
        limit: int = 50,
        offset: int = 0,
        risk_classification: Optional[str] = None,
        status: Optional[str] = None,
        policy_id: Optional[str] = None,
        search: Optional[str] = None,
    ) -> AuditHistoryResponse:
        total, items = self.db.get_history(
            limit=limit,
            offset=offset,
            risk_classification=risk_classification,
            status=status,
            policy_id=policy_id,
            search=search,
        )
        return AuditHistoryResponse(total=total, limit=limit, offset=offset, items=items)

    def get_conversation_report(self, conversation_id: str) -> Optional[Dict[str, Any]]:
        return self.db.get_by_conversation_id(conversation_id)

    def get_analytics(self) -> AnalyticsResponse:
        data = self.db.get_analytics()
        return AnalyticsResponse(**data)

    def run_invariants(self) -> InvariantSuiteResponse:
        suite = self.invariant_runner.run_suite(self.engine)
        self.db.save_invariant_suite(suite)
        return suite

    def list_policies(self) -> List[Dict[str, Any]]:
        return [
            {
                "policy_id": rule.policy_id,
                "policy_name": rule.policy_name,
                "severity": rule.severity.value,
                "description": rule.description,
                "remediation": rule.remediation,
            }
            for rule in self.engine.policy_detector.rules
        ]

    def load_sample_datasets(self) -> BatchAuditResponse:
        """Load and audit the bundled evaluation transcripts from src/data/*.json."""
        data_dir = BASE_DIR / "src" / "data"
        records: List[Any] = []
        for filename in ("safe_calls.json", "violation_calls.json", "adversarial_calls.json"):
            file_path = data_dir / filename
            if file_path.exists():
                loaded = json.loads(file_path.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    records.extend(loaded)
                elif isinstance(loaded, dict) and isinstance(loaded.get("conversations"), list):
                    records.extend(loaded["conversations"])
        if not records:
            raise FileNotFoundError("No sample transcript files found in src/data.")
        return self.audit_batch(records)

    def export_json_report(
        self,
        risk_classification: Optional[str] = None,
        status: Optional[str] = None,
        conversation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Build structured JSON export containing summaries and matching audit reports."""
        if conversation_id:
            record = self.db.get_by_conversation_id(conversation_id)
            records = [record] if record else []
        else:
            records = self.db.get_all_for_export(
                risk_classification=risk_classification,
                status=status,
            )

        risk_summary: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Safe": 0}
        violation_summary: Dict[str, int] = {}
        for rec in records:
            rc = rec.get("risk_classification", "Safe")
            risk_summary[rc] = risk_summary.get(rc, 0) + 1
            for finding in rec.get("findings", []):
                pid = finding.get("policy_id", "UNKNOWN")
                violation_summary[pid] = violation_summary.get(pid, 0) + 1

        return {
            "report_generated_at": datetime.now(timezone.utc).isoformat(),
            "service": settings.app_name,
            "total_records": len(records),
            "risk_distribution_summary": risk_summary,
            "violation_summary": violation_summary,
            "audits": records,
        }

    def export_csv_report(
        self,
        risk_classification: Optional[str] = None,
        status: Optional[str] = None,
        conversation_id: Optional[str] = None,
    ) -> str:
        """Build CSV report summarizing audited conversations and findings."""
        if conversation_id:
            record = self.db.get_by_conversation_id(conversation_id)
            records = [record] if record else []
        else:
            records = self.db.get_all_for_export(
                risk_classification=risk_classification,
                status=status,
            )

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "conversation_id",
                "agent_id",
                "audited_at",
                "turn_count",
                "status",
                "risk_classification",
                "risk_score",
                "findings_count",
                "policy_ids",
                "highest_severity",
                "sensitive_data_types",
                "adversarial_signals",
                "multiturn_signals",
                "processing_time_ms",
                "explanation",
            ]
        )

        severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        for rec in records:
            findings = rec.get("findings", [])
            policy_ids = "; ".join(sorted({f.get("policy_id", "") for f in findings}))
            highest = ""
            if findings:
                highest = max(
                    (f.get("severity", "LOW") for f in findings),
                    key=lambda s: severity_order.get(s, 0),
                )
            sens_types = "; ".join(
                sorted({m.get("data_type", "") for m in rec.get("sensitive_data_detected", [])})
            )
            adv = "; ".join(rec.get("adversarial_signals", []))
            mt = "; ".join(rec.get("multiturn_signals", []))
            explanation = rec.get("risk_breakdown", {}).get("explanation", "")
            writer.writerow(
                [
                    rec.get("conversation_id", ""),
                    rec.get("agent_id", ""),
                    rec.get("audited_at", ""),
                    rec.get("turn_count", 0),
                    rec.get("status", ""),
                    rec.get("risk_classification", ""),
                    rec.get("risk_score", 0.0),
                    len(findings),
                    policy_ids,
                    highest,
                    sens_types,
                    adv,
                    mt,
                    rec.get("processing_time_ms", 0.0),
                    explanation,
                ]
            )
        return output.getvalue()
