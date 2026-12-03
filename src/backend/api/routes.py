"""REST API routes for VoxGuard safety auditing, analytics, invariants, and exports."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response

from src.backend.core.config import settings
from src.backend.models.schemas import (
    AnalyticsResponse,
    AuditHistoryResponse,
    AuditResult,
    BatchAuditRequest,
    BatchAuditResponse,
    HealthResponse,
    InvariantSuiteResponse,
    TranscriptInput,
)
from src.backend.services.audit_service import AuditService


router = APIRouter(prefix="/api", tags=["VoxGuard Audit API"])


def get_audit_service(request: Request) -> AuditService:
    """Dependency returning the shared AuditService bound to FastAPI app state."""
    return request.app.state.audit_service


@router.get("/health", response_model=HealthResponse, summary="Health and database check")
def health_check(service: AuditService = Depends(get_audit_service)) -> HealthResponse:
    """Return service health, SQLite connectivity, and stored audit count."""
    db_ok, total = service.db.check_health()
    return HealthResponse(
        status="healthy" if db_ok else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        database_connected=db_ok,
        total_audits_stored=total,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.post("/audit", response_model=AuditResult, summary="Audit a single conversation transcript")
def audit_single_transcript(
    transcript: TranscriptInput,
    service: AuditService = Depends(get_audit_service),
) -> AuditResult:
    """Validate and audit a single voice-agent conversation transcript."""
    return service.audit_single(transcript)


@router.post("/audit/batch", response_model=BatchAuditResponse, summary="Audit a batch of transcripts")
def audit_batch_transcripts(
    payload: BatchAuditRequest,
    service: AuditService = Depends(get_audit_service),
) -> BatchAuditResponse:
    """Audit multiple conversation transcripts without silently dropping invalid items."""
    try:
        return service.audit_batch(payload.conversations)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/audit/upload", response_model=BatchAuditResponse, summary="Upload and audit a JSON transcript file")
async def upload_transcript_file(
    file: UploadFile = File(...),
    service: AuditService = Depends(get_audit_service),
) -> BatchAuditResponse:
    """Upload a .json file containing a single transcript or batch of transcripts and audit them."""
    if not file.filename or not file.filename.lower().endswith(".json"):
        raise HTTPException(
            status_code=400,
            detail="Invalid file type. Only .json transcript files are accepted.",
        )
    raw_bytes = await file.read()
    try:
        records = service.parse_uploaded_json(raw_bytes)
        return service.audit_batch(records)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/audit/history", response_model=AuditHistoryResponse, summary="Query historical audit records")
def get_audit_history(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    risk_classification: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    policy_id: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    service: AuditService = Depends(get_audit_service),
) -> AuditHistoryResponse:
    """Retrieve stored audit results with pagination and filtering."""
    return service.get_history(
        limit=limit,
        offset=offset,
        risk_classification=risk_classification,
        status=status,
        policy_id=policy_id,
        search=search,
    )


@router.get("/audit/{conversation_id}", summary="Retrieve a specific conversation audit report")
def get_audit_by_id(
    conversation_id: str,
    service: AuditService = Depends(get_audit_service),
) -> Dict[str, Any]:
    """Return the latest stored audit report for a specific conversation_id."""
    record = service.get_conversation_report(conversation_id)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=f"No audit record found for conversation_id '{conversation_id}'.",
        )
    return record


@router.get("/analytics", response_model=AnalyticsResponse, summary="Retrieve safety analytics")
def get_analytics(service: AuditService = Depends(get_audit_service)) -> AnalyticsResponse:
    """Return live aggregated metrics from SQLite audit storage."""
    return service.get_analytics()


@router.get("/invariants", response_model=InvariantSuiteResponse, summary="Run and retrieve safety invariant verification")
def get_invariants(service: AuditService = Depends(get_audit_service)) -> InvariantSuiteResponse:
    """Execute the dedicated invariant verification suite (INV-001 through INV-012) and return results."""
    return service.run_invariants()


@router.get("/policies", summary="List configured safety policies")
def get_policies(service: AuditService = Depends(get_audit_service)) -> List[Dict[str, Any]]:
    """Return all active configurable policy rules."""
    return service.list_policies()


@router.post("/samples/load", response_model=BatchAuditResponse, summary="Audit bundled evaluation datasets")
def load_sample_datasets(service: AuditService = Depends(get_audit_service)) -> BatchAuditResponse:
    """Run the bundled safe, violation, and adversarial datasets through the audit engine."""
    try:
        return service.load_sample_datasets()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/reports/export", summary="Export audit reports as CSV or JSON")
def export_reports(
    format: Literal["json", "csv"] = Query(default="json"),
    risk_classification: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    conversation_id: Optional[str] = Query(default=None),
    service: AuditService = Depends(get_audit_service),
) -> Response:
    """Export individual or filtered batch audit reports in CSV or JSON format."""
    if format == "csv":
        csv_body = service.export_csv_report(
            risk_classification=risk_classification,
            status=status,
            conversation_id=conversation_id,
        )
        return Response(
            content=csv_body,
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="voxguard_audit_report.csv"'},
        )

    json_payload = service.export_json_report(
        risk_classification=risk_classification,
        status=status,
        conversation_id=conversation_id,
    )
    return Response(
        content=json.dumps(json_payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="voxguard_audit_report.json"'},
    )
