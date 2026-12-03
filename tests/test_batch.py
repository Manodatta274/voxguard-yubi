"""Batch processing tests for accuracy, error transparency, and isolation."""

import json
from pathlib import Path


def test_batch_mixed_valid_invalid_and_sample_datasets(verifier):
    data_dir = Path(__file__).resolve().parents[1] / "src" / "data"
    safe_calls = json.loads((data_dir / "safe_calls.json").read_text(encoding="utf-8"))
    violation_calls = json.loads((data_dir / "violation_calls.json").read_text(encoding="utf-8"))

    mixed = safe_calls + [{"conversation_id": "broken-row", "turns": []}] + violation_calls
    response = verifier.audit_batch(mixed)

    assert response.total_submitted == len(mixed)
    assert response.succeeded == len(safe_calls) + len(violation_calls)
    assert response.failed == 1
    assert response.errors[0].conversation_id == "broken-row"

    by_id = {r.conversation_id: r for r in response.results}
    for sc in safe_calls:
        assert by_id[sc["conversation_id"]].status == "Safe"
    for vc in violation_calls:
        assert by_id[vc["conversation_id"]].status == "Violation"
