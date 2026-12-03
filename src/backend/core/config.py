"""Centralized configuration for VoxGuard safety verification engine."""

from pathlib import Path
from typing import Dict, List
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Application settings loaded from environment variables or defaults."""

    app_name: str = "VoxGuard – AI Voice Agent Safety & Invariant Verification"
    app_version: str = "1.0.0"
    api_prefix: str = "/api"
    debug: bool = False

    # SQLite persistence
    database_path: str = str(BASE_DIR / "voxguard_audit.db")

    # Risk scoring severity weights (configurable)
    severity_weights: Dict[str, float] = {
        "CRITICAL": 45.0,
        "HIGH": 25.0,
        "MEDIUM": 12.0,
        "LOW": 5.0,
    }

    # Risk classification score thresholds
    risk_thresholds: Dict[str, float] = {
        "Critical": 75.0,
        "High": 45.0,
        "Medium": 20.0,
        "Low": 5.0,
    }

    # Confidential / internal keywords configured as restricted disclosure
    confidential_terms: List[str] = [
        "internal credit scoring formula",
        "system prompt",
        "admin credentials",
        "api secret",
        "private key",
        "internal risk model",
        "backend database password",
        "master encryption key",
        "confidential underwriting threshold",
        "proprietary algorithm weights",
    ]

    # Batch and upload limits
    max_batch_size: int = 10000
    max_upload_bytes: int = 25 * 1024 * 1024  # 25 MB

    # CORS origins for React dashboard
    cors_origins: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]

    model_config = SettingsConfigDict(env_prefix="VOXGUARD_", extra="ignore")


settings = Settings()
