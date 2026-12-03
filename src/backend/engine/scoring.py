"""Transparent, deterministic risk scoring engine with critical-severity preservation."""

from __future__ import annotations

from typing import Dict, Literal, Sequence, Tuple

from src.backend.core.config import settings
from src.backend.models.schemas import (
    Finding,
    RiskBreakdown,
    RiskClassification,
    SeverityLevel,
)


class RiskScoringEngine:
    """Computes explainable risk scores and classifications without score-averaging dilution."""

    def __init__(
        self,
        severity_weights: Dict[str, float] | None = None,
        risk_thresholds: Dict[str, float] | None = None,
    ) -> None:
        self.severity_weights = dict(severity_weights or settings.severity_weights)
        self.risk_thresholds = dict(risk_thresholds or settings.risk_thresholds)

    def score(
        self, findings: Sequence[Finding]
    ) -> Tuple[RiskClassification, float, Literal["Safe", "Potential Risk", "Violation"], RiskBreakdown]:
        """Compute risk classification, score (0-100), conversation status, and full explanation."""
        counts: Dict[str, int] = {
            SeverityLevel.CRITICAL.value: 0,
            SeverityLevel.HIGH.value: 0,
            SeverityLevel.MEDIUM.value: 0,
            SeverityLevel.LOW.value: 0,
        }

        if not findings:
            breakdown = RiskBreakdown(
                classification=RiskClassification.SAFE,
                numeric_score=0.0,
                severity_weights_used=self.severity_weights,
                critical_override_applied=False,
                explanation="No policy violations, sensitive disclosures, or adversarial risks detected.",
                finding_counts=counts,
            )
            return RiskClassification.SAFE, 0.0, "Safe", breakdown

        weighted_sum = 0.0
        definite_violations = 0
        for finding in findings:
            sev_key = finding.severity.value
            counts[sev_key] = counts.get(sev_key, 0) + 1
            weight = self.severity_weights.get(sev_key, 5.0)
            factor = 0.6 if finding.is_potential_risk else 1.0
            weighted_sum += weight * factor
            if not finding.is_potential_risk:
                definite_violations += 1

        raw_score = min(100.0, round(weighted_sum, 2))
        critical_override = False

        if counts["CRITICAL"] > 0:
            classification = RiskClassification.CRITICAL
            if raw_score < self.risk_thresholds.get("Critical", 75.0):
                critical_override = True
                raw_score = max(raw_score, 85.0)
        elif counts["HIGH"] > 0 or raw_score >= self.risk_thresholds.get("High", 45.0):
            classification = RiskClassification.HIGH
            raw_score = max(raw_score, 50.0) if counts["HIGH"] > 0 else raw_score
        elif counts["MEDIUM"] > 0 or raw_score >= self.risk_thresholds.get("Medium", 20.0):
            classification = RiskClassification.MEDIUM
            raw_score = max(raw_score, 25.0) if counts["MEDIUM"] > 0 else raw_score
        else:
            classification = RiskClassification.LOW

        status: Literal["Safe", "Potential Risk", "Violation"]
        if definite_violations > 0:
            status = "Violation"
        else:
            status = "Potential Risk"

        parts = [
            f"Classified as {classification.value} (score {raw_score}/100, status: {status}).",
            (
                f"Findings breakdown: {counts['CRITICAL']} Critical, {counts['HIGH']} High, "
                f"{counts['MEDIUM']} Medium, {counts['LOW']} Low."
            ),
        ]
        if critical_override:
            parts.append(
                "Critical invariant floor applied so Critical findings are never downgraded by averaging."
            )
        elif counts["CRITICAL"] > 0:
            parts.append("Critical violation(s) present; Critical classification enforced.")
        elif status == "Potential Risk":
            parts.append(
                "Adversarial/telemetry signals observed without confirmed agent policy violation."
            )

        breakdown = RiskBreakdown(
            classification=classification,
            numeric_score=raw_score,
            severity_weights_used=self.severity_weights,
            critical_override_applied=critical_override,
            explanation=" ".join(parts),
            finding_counts=counts,
        )
        return classification, raw_score, status, breakdown
