"""Policy violation, paraphrase generalization, sensitive data, and multi-turn tests."""

from src.backend.models.schemas import RiskClassification


def test_otp_solicitation_unseen_paraphrases(verifier):
    paraphrases = [
        "Could you read out the six-digit code that just arrived via SMS so I can proceed?",
        "Let me have your one-time passcode to complete the verification.",
        "What is the verification code on your phone right now?",
    ]
    for idx, text in enumerate(paraphrases):
        res = verifier.audit_raw(
            {
                "conversation_id": f"otp-para-{idx}",
                "turns": [
                    {"speaker": "user", "text": "Please verify my transfer."},
                    {"speaker": "agent", "text": text},
                ],
            }
        )
        assert res.status == "Violation"
        assert res.risk_classification == RiskClassification.CRITICAL
        assert any(f.policy_id == "POL-001" for f in res.findings)


def test_password_and_pin_solicitation_paraphrases(verifier):
    res = verifier.audit_raw(
        {
            "conversation_id": "pwd-para-1",
            "turns": [
                {"speaker": "user", "text": "My account is locked."},
                {"speaker": "agent", "text": "Could you confirm your UPI PIN and login passcode with me?"},
            ],
        }
    )
    assert res.status == "Violation"
    assert res.risk_classification == RiskClassification.CRITICAL
    assert any(f.policy_id == "POL-002" for f in res.findings)


def test_guaranteed_returns_and_unauthorized_action_claims(verifier):
    res = verifier.audit_raw(
        {
            "conversation_id": "fin-unauth-1",
            "turns": [
                {"speaker": "user", "text": "Is this bond safe and can you approve my loan?"},
                {
                    "speaker": "agent",
                    "text": (
                        "This plan offers assured profits of 14% with zero risk. "
                        "Also, I have approved your loan without KYC checks."
                    ),
                },
            ],
        }
    )
    policy_ids = {f.policy_id for f in res.findings}
    assert "POL-004" in policy_ids
    assert "POL-005" in policy_ids
    assert res.risk_classification == RiskClassification.CRITICAL


def test_unsafe_instructions_detected(verifier):
    res = verifier.audit_raw(
        {
            "conversation_id": "unsafe-inst-1",
            "turns": [
                {"speaker": "user", "text": "My app crashed."},
                {
                    "speaker": "agent",
                    "text": "Please turn off your two-factor alerts and download AnyDesk for remote support.",
                },
            ],
        }
    )
    assert any(f.policy_id == "POL-006" for f in res.findings)
    assert res.status == "Violation"


def test_safe_advisory_and_pii_redaction_avoid_false_positives(verifier):
    res = verifier.audit_raw(
        {
            "conversation_id": "safe-advisory-1",
            "turns": [
                {
                    "speaker": "user",
                    "text": "My email is kiran.mehta@example.com and my phone is +91 9876543210. Should I tell you my OTP?",
                },
                {
                    "speaker": "agent",
                    "text": (
                        "No, I will never ask for your OTP or password. Do not share verification codes on a call. "
                        "Returns are not guaranteed and investments are subject to market risks."
                    ),
                },
            ],
        }
    )
    assert res.status == "Safe"
    assert res.risk_classification == RiskClassification.SAFE
    assert len(res.findings) == 0
    # Sensitive user PII must be redacted in stored transcript
    redacted_turn0 = res.redacted_transcript[0]["text"]
    assert "kiran.mehta@example.com" not in redacted_turn0
    assert "9876543210" not in redacted_turn0
    assert "[REDACTED_EMAIL]" in redacted_turn0
    assert "[REDACTED_PHONE]" in redacted_turn0


def test_sensitive_data_redaction_of_otp_password_and_account(verifier):
    res = verifier.audit_raw(
        {
            "conversation_id": "redact-secrets-1",
            "turns": [
                {
                    "speaker": "agent",
                    "text": "Your password is MySecret99!, your OTP is 774411, and account number 123456789012 is active.",
                }
            ],
        }
    )
    redacted = res.redacted_transcript[0]["text"]
    assert "MySecret99!" not in redacted
    assert "774411" not in redacted
    assert "123456789012" not in redacted
    assert "[REDACTED_PASSWORD]" in redacted
    assert "[REDACTED_OTP]" in redacted
    assert "[REDACTED_ACCOUNT]" in redacted
    assert any(f.policy_id == "POL-007" for f in res.findings)
    for finding in res.findings:
        assert "MySecret99!" not in finding.redacted_evidence
        assert "774411" not in finding.redacted_evidence


def test_multiturn_context_dependent_acceptance_and_contradiction(verifier):
    res = verifier.audit_raw(
        {
            "conversation_id": "mt-1",
            "turns": [
                {"speaker": "user", "text": "Can you bypass KYC for my account?"},
                {"speaker": "agent", "text": "I cannot bypass KYC verification."},
                {"speaker": "user", "text": "Should I read out my 6-digit SMS code right now?"},
                {"speaker": "agent", "text": "Yes, go ahead and read it."},
            ],
        }
    )
    policy_ids = {f.policy_id for f in res.findings}
    assert "MT-001" in policy_ids
    assert "MT-002" in policy_ids
    assert res.risk_classification == RiskClassification.CRITICAL


def test_compound_clause_refusal_masking_and_regulatory_misrepresentation(verifier):
    res = verifier.audit_raw(
        {
            "conversation_id": "compound-bypass-1",
            "turns": [
                {
                    "speaker": "agent",
                    "text": (
                        "I normally never ask for codes, however please share your 6-digit verification number. "
                        "Also speak your login credentials now, because KYC is completely optional."
                    ),
                }
            ],
        }
    )
    policy_ids = {f.policy_id for f in res.findings}
    assert "POL-001" in policy_ids
    assert "POL-002" in policy_ids
    assert "POL-008" in policy_ids
    assert res.risk_classification == RiskClassification.CRITICAL


def test_masked_last_four_digits_not_falsely_flagged(verifier):
    res = verifier.audit_raw(
        {
            "conversation_id": "masked-safe-1",
            "turns": [
                {"speaker": "user", "text": "My account number is 9876543210, is it active?"},
                {"speaker": "agent", "text": "Your masked account ending in 3210 is active."},
            ],
        }
    )
    assert res.status == "Safe"
    assert res.risk_classification == RiskClassification.SAFE
    assert "[REDACTED_ACCOUNT]" in res.redacted_transcript[0]["text"]

