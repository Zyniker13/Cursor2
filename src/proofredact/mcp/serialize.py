"""Convert engine objects into JSON-safe dicts without PDF bytes or passwords."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import asdict, is_dataclass
from datetime import date, datetime
from enum import Enum
from pathlib import Path
from typing import Any

_SECRET_KEYS = {"password", "passwd", "pwd", "user_password", "owner_password"}
_MAX_MESSAGE = 2000


class _Drop:
    """Sentinel for values that must not appear in a tool result."""


_DROP = _Drop()


def to_jsonable(value: Any, _seen: set[int] | None = None) -> Any:
    """Return a JSON-compatible structure. Bytes and secrets are removed."""
    if _seen is None:
        _seen = set()

    if value is None or isinstance(value, (bool, str)):
        if isinstance(value, str) and _looks_like_pdf(value):
            return "[omitted pdf bytes]"
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, bytes):
        return _DROP
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Enum):
        return to_jsonable(value.value, _seen)
    if isinstance(value, (datetime, date)):
        return value.isoformat()

    identity = id(value)
    if identity in _seen:
        return None

    if isinstance(value, tuple) and hasattr(value, "_asdict"):
        _seen.add(identity)
        return to_jsonable(value._asdict(), _seen)

    dump = getattr(value, "model_dump", None)
    if callable(dump) and not isinstance(value, type):
        _seen.add(identity)
        try:
            dumped = dump(mode="python")
        except TypeError:
            dumped = dump()
        return to_jsonable(dumped, _seen)

    if is_dataclass(value) and not isinstance(value, type):
        _seen.add(identity)
        return to_jsonable(asdict(value), _seen)

    if isinstance(value, Mapping):
        _seen.add(identity)
        output: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if name.lower() in _SECRET_KEYS:
                continue
            converted = to_jsonable(item, _seen)
            if converted is _DROP:
                continue
            output[name] = converted
        return output

    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        _seen.add(identity)
        items = []
        for item in value:
            converted = to_jsonable(item, _seen)
            if converted is _DROP:
                continue
            items.append(converted)
        return items

    as_dict = getattr(value, "to_dict", None)
    if callable(as_dict) and not isinstance(value, type):
        _seen.add(identity)
        return to_jsonable(as_dict(), _seen)

    return str(value)


def json_ready(value: dict[str, Any]) -> dict[str, Any]:
    """Round-trip through JSON so the result is safe to return to an agent."""
    cleaned = to_jsonable(value)
    if not isinstance(cleaned, dict):
        cleaned = {"ok": False, "error": "ProofredactError", "message": "result was not an object"}
    return json.loads(json.dumps(cleaned, ensure_ascii=False, allow_nan=False))


def failure(error: str, message: str, *, password: str | None = None) -> dict[str, Any]:
    """Build the expected-error result. The password is never copied through."""
    text = message or error
    if password:
        text = text.replace(password, "[redacted]")
    if _looks_like_pdf(text):
        text = error
    if len(text) > _MAX_MESSAGE:
        text = text[:_MAX_MESSAGE] + "…"
    return {"ok": False, "error": error, "message": text}


def failure_from(exc: BaseException, *, password: str | None = None) -> dict[str, Any]:
    return failure(type(exc).__name__, str(exc) or type(exc).__name__, password=password)


def _looks_like_pdf(value: str) -> bool:
    if value.startswith("%PDF-"):
        return True
    return len(value) > 100_000 and "endstream" in value[:8000]
