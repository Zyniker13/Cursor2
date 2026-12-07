"""JSON Schema for the redaction report returned by Proofredact tools."""

from __future__ import annotations

import json
from typing import Any

from proofredact.mcp.policy import BLOCKING_RISK_CODES, VERDICTS

_BLOCKING = ", ".join(BLOCKING_RISK_CODES)

# Canonical RedactionReport.to_dict() schema, plus the tool envelope fields
# ok, agent_summary, output_path, error, and message. Those envelope fields are
# not required, so a bare report still validates. additionalProperties stays
# false so a PDF byte blob cannot hide in an unknown field.
REPORT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "proofredact://schema/report",
    "title": "RedactionReport",
    "description": (
        "RedactionReport from plan_redaction, redact_pdf, or verify_pdf. "
        "ok true means the tool ran; it does not mean the strings are gone. "
        "Only a verify-mode pass may be described as proven. "
        "fail means the terms are still recoverable and the file must not be "
        "delivered as redacted. partial means the terms were not found as text "
        "but the file is not clean. Blocking risk codes: "
        f"{_BLOCKING}. A black rectangle is not redaction. "
        "Hashes are input_sha256 and output_sha256 (lowercase hex), not PDF bytes. "
        "UnsafePathError is raised and is not a report. Other expected failures "
        'are {"ok": false, "error": "<type>", "message": "..."}.'
    ),
    "type": "object",
    "additionalProperties": False,
    "required": [
        "verdict",
        "mode",
        "input_sha256",
        "output_sha256",
        "terms",
        "encodings_checked",
        "categories_checked",
        "findings",
        "risks",
        "rewrite",
        "notes",
    ],
    "properties": {
        "verdict": {
            "enum": list(VERDICTS),
            "description": (
                "pass: terms absent and no blocking risks. Proof only when mode is verify. "
                "fail: a term is still present. "
                "partial: the term was not found as text, but the file is not clean."
            ),
        },
        "mode": {"enum": ["plan", "verify", "redact"]},
        "input_sha256": {
            "type": "string",
            "pattern": "^[0-9a-f]{64}$",
            "description": "Lowercase SHA-256 of the input file on disk.",
        },
        "output_sha256": {
            "description": "Lowercase SHA-256 of a written file, or null when the tool only scanned.",
            "anyOf": [
                {"type": "null"},
                {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            ],
        },
        "terms": {
            "type": "array",
            "items": {"type": "string"},
            "minItems": 1,
            "description": "Caller terms, in order, unchanged.",
        },
        "encodings_checked": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Encodings actually scanned: literal, hex, pdfdocencoding, utf-8, utf-16be, utf-16le.",
        },
        "categories_checked": {
            "type": "array",
            "items": {"type": "string"},
            "description": "MatchKind values the scan covered.",
        },
        "findings": {
            "type": "array",
            "description": "Recovered occurrences. A non-empty list is not a successful redaction.",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["kind", "term", "page", "object_id", "detail"],
                "properties": {
                    "kind": {
                        "enum": [
                            "content_stream",
                            "metadata",
                            "annotation",
                            "outline",
                            "embedded_file",
                            "structure",
                            "javascript",
                            "form",
                            "xmp",
                            "raw_bytes",
                            "image",
                            "other",
                        ]
                    },
                    "term": {"type": "string"},
                    "page": {
                        "description": "1-based page number, or null when the hit is not on a page.",
                        "anyOf": [{"type": "null"}, {"type": "integer", "minimum": 1}],
                    },
                    "object_id": {
                        "description": "PDF object number, or null when the hit is not inside a parsed object.",
                        "anyOf": [{"type": "null"}, {"type": "integer"}],
                    },
                    "detail": {"type": "string"},
                },
            },
        },
        "risks": {
            "type": "array",
            "description": f"Reasons a pass is blocked. Blocking codes: {_BLOCKING}.",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["code", "detail"],
                "properties": {
                    "code": {
                        "type": "string",
                        "minLength": 1,
                        "description": f"Risk code. Blocking codes: {_BLOCKING}.",
                    },
                    "detail": {"type": "string"},
                },
            },
        },
        "rewrite": {
            "description": '"full" after a non-incremental save performed by this run, otherwise null. A black rectangle is not a rewrite.',
            "anyOf": [{"type": "null"}, {"const": "full"}],
        },
        "notes": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Non-blocking observations. Not a copy of the PDF.",
        },
        "ok": {
            "type": "boolean",
            "description": (
                "True when the tool produced a report. False for an encrypted file, "
                "a same-path write, invalid terms, a missing file, or a PDF over 100MB. "
                "A fail or partial verdict still has ok true. Paths outside the jail "
                "raise UnsafePathError instead of returning a report."
            ),
        },
        "agent_summary": {
            "type": "string",
            "description": (
                "One sentence for the calling agent. A verify pass is the only "
                "summary that says the strings are proven gone. Fail means the "
                "terms are still in the file. Partial means the file is not clean."
            ),
        },
        "output_path": {
            "type": "string",
            "description": "Redacted file written by redact_pdf. Always a different file from the source.",
        },
        "error": {
            "type": "string",
            "description": "Exception type name when ok is false, such as SamePathError, EncryptedPdfError, InvalidTermsError, or FileTooLargeError.",
        },
        "message": {
            "type": "string",
            "description": "Why ok is false. Does not contain the password or PDF bytes.",
        },
    },
}

REPORT_SCHEMA_JSON = json.dumps(REPORT_SCHEMA, indent=2)


def report_schema() -> str:
    """JSON Schema for a Proofredact report.

    Read this before interpreting plan_redaction, redact_pdf, or verify_pdf.
    verdict is pass, fail, or partial. ok true only means the tool ran.
    Only a verify-mode pass proves the targeted strings are gone. fail means
    the strings are still recoverable. partial means the terms were not found
    as text but blocking risks remain (images_not_ocr, type3_font,
    unknown_stream_filter, incremental_revisions, parse_error), so the file
    is not clean. A black rectangle is not redaction. The schema does not
    include PDF bytes or the password.
    """
    return REPORT_SCHEMA_JSON
