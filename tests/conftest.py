"""Shared pytest fixtures providing isolated engines and FastAPI TestClients."""

from __future__ import annotations

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from src.backend.engine.verifier import SafetyVerificationEngine
from src.backend.main import create_app


@pytest.fixture
def verifier() -> SafetyVerificationEngine:
    """Fresh stateless SafetyVerificationEngine instance."""
    return SafetyVerificationEngine()


@pytest.fixture
def api_client(tmp_path: Path) -> TestClient:
    """FastAPI TestClient backed by an isolated temporary SQLite database."""
    db_file = tmp_path / "test_voxguard.db"
    app = create_app(db_path=str(db_file))
    with TestClient(app) as client:
        yield client
