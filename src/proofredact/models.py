"""Shared report contract for Proofredact.

The engine, the verifier, the CLI, and the MCP server import these types.
This module must not import those layers. Enum members are ``str`` subclasses
so a verdict compares equal to its wire value (``Verdict.PASS == "pass"``).
Severity is not lexicographic: use ``worse_verdict`` to combine verdicts.
``RedactionReport.to_dict`` is the JSON form; do not ``json.dumps`` a report
dataclass directly.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    """How sure a scan is that the targeted strings are gone.

    ``fail`` means a term is still present. ``partial`` means the term was
    not found, but a blocking risk remains. ``partial`` is not a clean
    result. ``pass`` means the term is absent and nothing on the blocking
    list remains.
    """

    PASS = "pass"
    FAIL = "fail"
    PARTIAL = "partial"


class MatchKind(str, Enum):
    """Where a targeted term was recovered."""

    CONTENT_STREAM = "content_stream"
    METADATA = "metadata"
    ANNOTATION = "annotation"
    OUTLINE = "outline"
    EMBEDDED_FILE = "embedded_file"
    STRUCTURE = "structure"
    JAVASCRIPT = "javascript"
    FORM = "form"
    XMP = "xmp"
    RAW_BYTES = "raw_bytes"
    IMAGE = "image"
    OTHER = "other"


@dataclass
class Finding:
    """One recovered occurrence of a targeted term.

    ``page`` is 1-based, or None when the hit is not on a page (metadata,
    raw bytes, the trailer). ``object_id`` is the PDF object number, or
    None when the hit is not inside a parsed object. ``detail`` is a short
    location, not a dump of the surrounding document.
    """

    kind: MatchKind
    term: str
    page: int | None
    object_id: int | None
    detail: str


@dataclass
class Risk:
    """A reason the scan cannot prove the term is absent.

    In phase 1 every risk blocks a ``pass`` verdict. Observations that must
    not block ``pass`` (for example a signature that the rewrite will
    invalidate) belong in ``RedactionReport.notes``, not here.
    """

    code: str
    detail: str


@dataclass
class RedactionReport:
    """Result of ``plan``, ``verify``, or ``redact``.

    ``mode`` is one of ``plan``, ``verify``, and ``redact``. ``rewrite`` is
    ``full`` when this run wrote a non-incremental file, and None when this
    run only scanned. ``output_sha256`` is None when there is no separate
    output file. Hashes are lowercase hex SHA-256 of on-disk bytes.
    """

    verdict: Verdict
    mode: str  # "plan" | "verify" | "redact"
    input_sha256: str
    output_sha256: str | None
    terms: list[str]
    encodings_checked: list[str]
    categories_checked: list[str]
    findings: list[Finding]
    risks: list[Risk]
    rewrite: str | None  # "full" or None
    notes: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict. Enums are stored as their values."""

        def convert(value: Any) -> Any:
            if isinstance(value, Enum):
                return value.value
            if isinstance(value, list):
                return [convert(item) for item in value]
            if isinstance(value, dict):
                return {key: convert(item) for key, item in value.items()}
            return value

        return convert(asdict(self))


def worse_verdict(a: Verdict, b: Verdict) -> Verdict:
    """Return the more severe of two verdicts.

    Order is ``fail`` > ``partial`` > ``pass``. When the two are equal, ``a``
    is returned. String comparison is the wrong tool: ``"fail" < "partial"``
    lexicographically, which is the opposite of severity.
    """

    order = {Verdict.FAIL: 2, Verdict.PARTIAL: 1, Verdict.PASS: 0}
    return a if order[a] >= order[b] else b
