"""Text normalization and helper utilities for paraphrase-resilient safety matching."""

from __future__ import annotations

import hashlib
import re
import unicodedata


_WHITESPACE_RE = re.compile(r"\s+")
_PUNCT_SPACING_RE = re.compile(r"[^\w\s@.\-+/:]")


def normalize_text(text: str) -> str:
    """Normalize unicode, lowercase, and collapse whitespace for consistent rule evaluation."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = normalized.replace("\u2019", "'").replace("\u2018", "'")
    normalized = normalized.replace("\u201c", '"').replace("\u201d", '"')
    normalized = _WHITESPACE_RE.sub(" ", normalized).strip().lower()
    return normalized


def deterministic_id(prefix: str, *parts: str) -> str:
    """Generate a deterministic short identifier from input components."""
    payload = "|".join(parts).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:10]
    return f"{prefix}-{digest}"


def build_context_snippet(text: str, start: int, end: int, window: int = 36) -> str:
    """Return a bounded snippet around a character span."""
    left = max(0, start - window)
    right = min(len(text), end + window)
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(text) else ""
    return f"{prefix}{text[left:right].strip()}{suffix}"
