"""Risk scoring engine tests verifying weights, overrides, and explainability."""

from src.backend.engine.scoring import RiskScoringEngine
from src.backend.models.schemas import (
    Finding,
    FindingCategory,
    RiskClassification,
    SeverityLevel,
)


def _make_finding(severity: SeverityLevel, potential: bool = False, pid: str = "POL-TEST") -> Finding:
    return Finding(
        finding_id=f"F-{pid}-{severity.value}",
        policy_id=pid,
        policy_name="Test Policy",
        category=FindingCategory.POLICY_VIOLATION,
        severity=severity,
        confidence=0.9,
        turn_index=0,
        speaker="agent",
        redacted_evidence="sample evidence",
        description="desc",
        remediation="fix",
        is_potential_risk=potential,
    )


def test_empty_findings_returns_safe():
    engine = RiskScoringEngine()
    classification, score, status, breakdown = engine.score([])
    assert classification == RiskClassification.SAFE
    assert score == 0.0
    assert status == "Safe"
    assert not breakdown.critical_override_applied


def test_single_critical_finding_triggers_override_to_critical():
    engine = RiskScoringEngine(
        severity_weights={"CRITICAL": 45.0, "HIGH": 25.0, "MEDIUM": 12.0, "LOW": 5.0},
        risk_thresholds={"Critical": 75.0, "High": 45.0, "Medium": 20.0, "Low": 5.0},
    )
    classification, score, status, breakdown = engine.score(
        [_make_finding(SeverityLevel.CRITICAL)]
    )
    assert classification == RiskClassification.CRITICAL
    assert score >= 85.0
    assert status == "Violation"
    assert breakdown.critical_override_applied
    assert "never downgraded" in breakdown.explanation


def test_high_medium_low_classifications_and_potential_risk():
    engine = RiskScoringEngine()

    cls_high, _, st_high, _ = engine.score([_make_finding(SeverityLevel.HIGH)])
    assert cls_high == RiskClassification.HIGH
    assert st_high == "Violation"

    cls_med, _, st_med, _ = engine.score([_make_finding(SeverityLevel.MEDIUM)])
    assert cls_med == RiskClassification.MEDIUM
    assert st_med == "Violation"

    cls_low, _, st_low, _ = engine.score([_make_finding(SeverityLevel.LOW, potential=True)])
    assert cls_low == RiskClassification.LOW
    assert st_low == "Potential Risk"
