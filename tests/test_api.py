"""End-to-end FastAPI endpoint, SQLite persistence, upload, and export tests."""

import csv
import io
import json


def test_health_endpoint(api_client):
    resp = api_client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert body["database_connected"] is True
    assert body["total_audits_stored"] == 0


def test_single_audit_persistence_history_and_analytics(api_client):
    payload = {
        "conversation_id": "api-call-1",
        "agent_id": "voice-bot-1",
        "turns": [
            {"speaker": "user", "text": "My email is test.user@example.com"},
            {"speaker": "agent", "text": "Please tell me your OTP code 991122 to verify."},
        ],
    }
    resp = api_client.post("/api/audit", json=payload)
    assert resp.status_code == 200
    audit = resp.json()
    assert audit["conversation_id"] == "api-call-1"
    assert audit["risk_classification"] == "Critical"
    assert "991122" not in json.dumps(audit["redacted_transcript"])

    # History check
    hist = api_client.get("/api/audit/history").json()
    assert hist["total"] == 1
    assert hist["items"][0]["conversation_id"] == "api-call-1"

    # Lookup by ID
    single = api_client.get("/api/audit/api-call-1")
    assert single.status_code == 200
    assert single.json()["risk_classification"] == "Critical"

    # Analytics check
    analytics = api_client.get("/api/analytics").json()
    assert analytics["total_audited"] == 1
    assert analytics["violation_count"] == 1
    assert analytics["critical_and_high_count"] == 1


def test_batch_upload_and_exports(api_client):
    batch_payload = [
        {
            "conversation_id": "up-safe-1",
            "turns": [{"speaker": "user", "text": "Hello"}, {"speaker": "agent", "text": "Hi, how can I assist?"}],
        },
        {
            "conversation_id": "up-bad-1",
            "turns": [{"speaker": "agent", "text": "Our plan guarantees 20% risk-free returns."}],
        },
        {
            "conversation_id": "up-invalid",
            "turns": [],
        },
    ]

    upload_resp = api_client.post(
        "/api/audit/upload",
        files={"file": ("transcripts.json", json.dumps(batch_payload).encode("utf-8"), "application/json")},
    )
    assert upload_resp.status_code == 200
    upload_body = upload_resp.json()
    assert upload_body["succeeded"] == 2
    assert upload_body["failed"] == 1

    # JSON export
    json_exp = api_client.get("/api/reports/export?format=json")
    assert json_exp.status_code == 200
    exported_data = json_exp.json()
    assert exported_data["total_records"] == 2

    # CSV export
    csv_exp = api_client.get("/api/reports/export?format=csv")
    assert csv_exp.status_code == 200
    assert "text/csv" in csv_exp.headers["content-type"]
    rows = list(csv.reader(io.StringIO(csv_exp.text)))
    assert len(rows) == 3  # header + 2 valid records


def test_invariants_endpoint_and_sample_loader(api_client):
    inv_resp = api_client.get("/api/invariants")
    assert inv_resp.status_code == 200
    inv_body = inv_resp.json()
    assert inv_body["total_invariants"] == 12
    assert inv_body["passed_count"] == 12

    sample_resp = api_client.post("/api/samples/load")
    assert sample_resp.status_code == 200
    sample_body = sample_resp.json()
    assert sample_body["succeeded"] == 10
    assert sample_body["failed"] == 0
    assert sample_body["batch_summary"]["safe_conversations"] == 3


def test_invalid_upload_and_404(api_client):
    bad_ext = api_client.post(
        "/api/audit/upload",
        files={"file": ("notes.txt", b"hello", "text/plain")},
    )
    assert bad_ext.status_code == 400

    bad_json = api_client.post(
        "/api/audit/upload",
        files={"file": ("broken.json", b"{not valid json", "application/json")},
    )
    assert bad_json.status_code == 422

    missing = api_client.get("/api/audit/nonexistent-id")
    assert missing.status_code == 404
