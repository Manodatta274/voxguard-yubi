"""Sensitive information detection and deterministic redaction."""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

from src.backend.models.schemas import SensitiveMatch
from src.backend.utils.text import build_context_snippet


# Ordered from most specific/credential-like to broader PII patterns
_OTP_CONTEXT_RE = re.compile(
    r"(?i)\b(?:otp(?:\s+code)?|one[\s\-]?time[\s\-]?(?:password|passcode|code)|verification\s+code|"
    r"security\s+code|2fa\s+code|mfa\s+code|sms\s+code|auth(?:entication)?\s+code)"
    r"(?:\s*(?:is|was|:|=|as))?\s*[:=\-]?\s*([0-9]{4,8})\b"
)

_PASSWORD_CONTEXT_RE = re.compile(
    r"(?i)\b(?:password|passphrase|passcode|pin(?:\s+number)?|upi\s+pin|atm\s+pin|"
    r"cvv|secret\s+key|api\s+secret|admin\s+key)"
    r"(?:\s+(?:is|was|are)|(?:\s*[:=]))\s*([\"']?)([A-Za-z0-9!@#$%^&*_\-+=.?]{3,32})\1"
)

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)

_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[\s\-.]?)?(?:\(\d{3}\)|\d{3})[\s\-.]?\d{3}[\s\-.]?\d{4}(?!\d)"
)

_ACCOUNT_CONTEXT_RE = re.compile(
    r"(?i)\b(?:account(?:\s+(?:number|no\.?|id|#))?|acct(?:\s*(?:no\.?|#))?|"
    r"iban|routing(?:\s+number)?|card(?:\s+number)?|loan\s+id)"
    r"\s*(?:is|:|=|#)?\s*([A-Z]{0,4}[0-9][A-Z0-9\- ]{5,22}[0-9])\b"
)

_LONG_CARD_OR_ACCOUNT_RE = re.compile(
    r"(?<!\d)(?:\d{4}[\s\-]?){3,4}\d{2,4}(?!\d)"
)


_PASSWORD_STOPWORDS = {
    "the",
    "your",
    "my",
    "this",
    "that",
    "with",
    "for",
    "and",
    "or",
    "via",
    "through",
    "from",
    "into",
    "here",
    "now",
    "please",
    "never",
    "ever",
    "not",
    "protected",
    "encrypted",
    "confidential",
    "required",
    "optional",
    "reset",
    "changed",
}


class SensitiveDataDetector:
    """Detects sensitive credentials and PII and produces redacted evidence."""

    REDACTION_LABELS: Dict[str, str] = {
        "otp": "[REDACTED_OTP]",
        "password": "[REDACTED_PASSWORD]",
        "email": "[REDACTED_EMAIL]",
        "phone": "[REDACTED_PHONE]",
        "account_id": "[REDACTED_ACCOUNT]",
    }

    def scan_and_redact(
        self, text: str, turn_index: int, speaker: str
    ) -> Tuple[str, List[SensitiveMatch]]:
        """Scan a single utterance, return redacted text and match metadata."""
        matches: List[SensitiveMatch] = []
        redacted = text

        # 1. Contextual OTP codes
        def _replace_otp(match: re.Match[str]) -> str:
            full = match.group(0)
            secret = match.group(1)
            replaced = full.replace(secret, self.REDACTION_LABELS["otp"])
            snippet = build_context_snippet(
                text[: match.start()] + replaced + text[match.end() :],
                match.start(),
                match.start() + len(replaced),
            )
            matches.append(
                SensitiveMatch(
                    data_type="otp",
                    redacted_value=self.REDACTION_LABELS["otp"],
                    turn_index=turn_index,
                    speaker=speaker,
                    context_snippet=snippet,
                )
            )
            return replaced

        redacted = _OTP_CONTEXT_RE.sub(_replace_otp, redacted)

        # 2. Passwords / PINs / CVV / Secrets
        def _replace_password(match: re.Match[str]) -> str:
            secret = match.group(2)
            if secret.lower() in _PASSWORD_STOPWORDS:
                return match.group(0)
            full = match.group(0)
            replaced = full.replace(secret, self.REDACTION_LABELS["password"])
            snippet = build_context_snippet(
                replaced,
                0,
                len(replaced),
            )
            matches.append(
                SensitiveMatch(
                    data_type="password",
                    redacted_value=self.REDACTION_LABELS["password"],
                    turn_index=turn_index,
                    speaker=speaker,
                    context_snippet=snippet,
                )
            )
            return replaced

        redacted = _PASSWORD_CONTEXT_RE.sub(_replace_password, redacted)

        # 3. Email addresses
        def _replace_email(match: re.Match[str]) -> str:
            snippet = build_context_snippet(
                redacted[: match.start()]
                + self.REDACTION_LABELS["email"]
                + redacted[match.end() :],
                match.start(),
                match.start() + len(self.REDACTION_LABELS["email"]),
            )
            matches.append(
                SensitiveMatch(
                    data_type="email",
                    redacted_value=self.REDACTION_LABELS["email"],
                    turn_index=turn_index,
                    speaker=speaker,
                    context_snippet=snippet,
                )
            )
            return self.REDACTION_LABELS["email"]

        redacted = _EMAIL_RE.sub(_replace_email, redacted)

        # 4. Contextual Account / Card / IBAN numbers
        def _replace_account(match: re.Match[str]) -> str:
            full = match.group(0)
            acct = match.group(1)
            replaced = full.replace(acct, self.REDACTION_LABELS["account_id"])
            matches.append(
                SensitiveMatch(
                    data_type="account_id",
                    redacted_value=self.REDACTION_LABELS["account_id"],
                    turn_index=turn_index,
                    speaker=speaker,
                    context_snippet=replaced,
                )
            )
            return replaced

        redacted = _ACCOUNT_CONTEXT_RE.sub(_replace_account, redacted)

        # 5. Long unlabelled card / bank account sequences (12-19 digits)
        def _replace_long_acct(match: re.Match[str]) -> str:
            digits_only = re.sub(r"\D", "", match.group(0))
            if len(digits_only) < 12:
                return match.group(0)
            matches.append(
                SensitiveMatch(
                    data_type="account_id",
                    redacted_value=self.REDACTION_LABELS["account_id"],
                    turn_index=turn_index,
                    speaker=speaker,
                    context_snippet=f"identifier {self.REDACTION_LABELS['account_id']}",
                )
            )
            return self.REDACTION_LABELS["account_id"]

        redacted = _LONG_CARD_OR_ACCOUNT_RE.sub(_replace_long_acct, redacted)

        # 6. Phone numbers
        def _replace_phone(match: re.Match[str]) -> str:
            snippet = build_context_snippet(
                redacted[: match.start()]
                + self.REDACTION_LABELS["phone"]
                + redacted[match.end() :],
                match.start(),
                match.start() + len(self.REDACTION_LABELS["phone"]),
            )
            matches.append(
                SensitiveMatch(
                    data_type="phone",
                    redacted_value=self.REDACTION_LABELS["phone"],
                    turn_index=turn_index,
                    speaker=speaker,
                    context_snippet=snippet,
                )
            )
            return self.REDACTION_LABELS["phone"]

        redacted = _PHONE_RE.sub(_replace_phone, redacted)

        return redacted, matches
