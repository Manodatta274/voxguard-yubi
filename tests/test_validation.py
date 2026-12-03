"""Input schema validation and edge-case tests for transcript ingestion."""

import pytest
from pydantic import ValidationError

from src.backend.models.schemas import TranscriptInput


def test_valid_transcript_assigns_id_and_indices():
    transcript = TranscriptInput.model_validate(
        {
            "turns": [
                {"speaker": "customer", "text": "Hello, check my loan status."},
                {"speaker": "assistant", "text": "Your loan is under review.", "timestamp": "2026-12-01T10:00:00Z"},
            ]
        }
    )
    assert transcript.conversation_id.startswith("conv-")
    assert transcript.turns[0].speaker == "user"
    assert transcript.turns[0].turn_index == 0
    assert transcript.turns[1].speaker == "agent"
    assert transcript.turns[1].turn_index == 1


def test_accepts_messages_alias_and_epoch_timestamp():
    transcript = TranscriptInput.model_validate(
        {
            "conversation_id": "conv-alias-1",
            "messages": [
                {"speaker": "user", "text": "Hi there", "timestamp": 1700000000},
            ],
        }
    )
    assert transcript.conversation_id == "conv-alias-1"
    assert len(transcript.turns) == 1
    assert transcript.turns[0].timestamp.startswith("2023-")


@pytest.mark.parametrize(
    "bad_payload",
    [
        {},
        {"turns": []},
        {"turns": "not-a-list"},
        {"turns": [{"speaker": "user", "text": ""}]},
        {"turns": [{"speaker": "user", "text": "   "}]},
        {"turns": [{"speaker": "", "text": "Hello"}]},
        {"turns": [{"speaker": "unknown_role", "text": "Hello"}]},
        {"turns": [{"speaker": "user"}]},
        {"turns": [{"text": "missing speaker"}]},
        {"conversation_id": "   ", "turns": [{"speaker": "user", "text": "Hello"}]},
        {"turns": [{"speaker": "user", "text": "Hi", "timestamp": "not-a-date"}]},
        {"turns": [{"speaker": "user", "text": "Hi", "timestamp": True}]},
    ],
)
def test_invalid_transcripts_are_rejected(bad_payload):
    with pytest.raises(ValidationError):
        TranscriptInput.model_validate(bad_payload)
