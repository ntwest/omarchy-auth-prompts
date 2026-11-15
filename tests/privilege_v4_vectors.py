"""Typed reader for the record vectors in privilege/protocol-v4.json."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import TypeGuard

_SCHEMA = Path(__file__).resolve().parents[1] / "privilege" / "protocol-v4.json"


@dataclass(frozen=True, slots=True)
class RecordVectors:
    """One record section: its golden frame, label list and refused frames."""

    golden: bytes
    allowed_key_labels: tuple[bytes, ...]
    key_fingerprint: bytes
    key_fingerprint_inputs: tuple[bytes, ...]
    negatives: tuple[tuple[str, bytes], ...]


@dataclass(frozen=True, slots=True)
class KeyLabelVectors:
    """The shared card label rule's accepted and refused examples."""

    valid: tuple[bytes, ...]
    invalid: tuple[bytes, ...]


def _is_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _document() -> dict[str, object]:
    decoded: object = json.loads(_SCHEMA.read_text(encoding="utf-8"))
    if not _is_object(decoded):
        raise TypeError("protocol-v4.json must be an object")
    return decoded


def _strings(value: object) -> list[str]:
    if not _is_list(value):
        raise TypeError("expected a JSON list")
    strings = [item for item in value if isinstance(item, str)]
    if len(strings) != len(value):
        raise TypeError("expected a list of strings")
    return strings


def _object(value: object) -> dict[str, object]:
    if not _is_object(value):
        raise TypeError("expected a JSON object")
    return value


def _apply(golden: bytes, vector: dict[str, object]) -> bytes:
    """Apply one negative vector; replace uses Python slice semantics."""
    operation = vector["operation"]
    offset = vector.get("offset", 0)
    if not isinstance(offset, int):
        raise TypeError("offset must be an integer")
    value = bytes.fromhex(str(vector.get("value_hex", "")))
    if operation == "replace":
        return golden[:offset] + value + golden[offset + len(value) :]
    if operation == "append":
        return golden + value
    if operation == "truncate":
        return golden[: len(golden) - offset]
    raise ValueError(f"unknown operation {operation!r}")


def record_vectors(section: str) -> RecordVectors:
    """Load `card_record_v2` or `verifier_context_v2`."""
    body = _object(_document()[section])
    golden = bytes.fromhex(str(body["golden_vector_hex"]))
    negatives_raw = body["negative_vectors"]
    if not _is_list(negatives_raw):
        raise TypeError("negative_vectors must be a list")
    negatives = tuple(
        (str(vector["name"]), _apply(golden, vector))
        for vector in (_object(item) for item in negatives_raw)
    )
    return RecordVectors(
        golden=golden,
        allowed_key_labels=tuple(
            label.encode("ascii") for label in _strings(body["allowed_key_labels"])
        ),
        key_fingerprint=str(body["key_fingerprint"]).encode("ascii"),
        key_fingerprint_inputs=tuple(
            key.encode("ascii") for key in _strings(body["key_fingerprint_inputs"])
        ),
        negatives=negatives,
    )


def key_label_vectors() -> KeyLabelVectors:
    """Load the `key_labels` valid and invalid examples."""
    body = _object(_document()["key_labels"])
    return KeyLabelVectors(
        valid=tuple(bytes.fromhex(item) for item in _strings(body["valid_hex"])),
        invalid=tuple(bytes.fromhex(item) for item in _strings(body["invalid_hex"])),
    )
