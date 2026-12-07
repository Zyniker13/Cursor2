"""Safety policy shared by Proofredact MCP tools.

Verdicts are facts about a file, not a suggestion to deliver it.
Only a verify-mode ``pass`` may be described as proof that the targeted
strings are gone.
"""

from __future__ import annotations

# "Over 100MB" — a file of exactly this size is still accepted.
MAX_PDF_BYTES = 100 * 1024 * 1024

# Risks that keep a file out of the clean "pass" state even when the
# targeted strings are not found as text.
BLOCKING_RISK_CODES: tuple[str, ...] = (
    "images_not_ocr",
    "type3_font",
    "unknown_stream_filter",
    "incremental_revisions",
    "parse_error",
)

VERDICTS: tuple[str, ...] = ("pass", "fail", "partial")

# One sentence each. Wording is the contract agents must follow.
PLAN_SUMMARIES: dict[str, str] = {
    "fail": "Terms are still present and redaction is required.",
    "pass": "Terms were not found and there are no blocking risks.",
    "partial": "Terms were not found as text, but the file is not clean.",
}

VERIFY_SUMMARIES: dict[str, str] = {
    "pass": (
        "Pass is the only result that may be described as proven: "
        "the targeted strings are gone."
    ),
    "fail": (
        "Terms are still in the file; do not tell the user the document "
        "is redacted, and do not deliver the file as redacted."
    ),
    "partial": (
        "Terms were not found as text, but images, Type3 fonts, unknown "
        "filters, incremental revisions, or parse gaps remain, so the file "
        "is not clean."
    ),
}

REDACT_SUMMARIES: dict[str, str] = {
    "pass": (
        "Redaction wrote a new file and reported pass, but only a later "
        "verify_pdf pass proves the strings are gone; a black rectangle "
        "is not redaction."
    ),
    "fail": (
        "Terms are still in the file, so this output must not be delivered "
        "as redacted; a black rectangle is not redaction."
    ),
    "partial": (
        "Terms were not found as text, but the file is not clean, so this "
        "redact result is incomplete; a black rectangle is not redaction."
    ),
}

UNPROVEN_SUMMARY = (
    "This result is not a verify pass, so the targeted strings are not "
    "proven gone and the file must not be delivered as redacted."
)
