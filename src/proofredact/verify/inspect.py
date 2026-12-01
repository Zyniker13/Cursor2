"""Summarise a PDF without judging a term list.

``inspect_pdf`` uses the same walk as ``verify_pdf``. It reports structure,
recoverable page text, and the blocking risks (images, Type3 fonts, unknown
filters, extra ``%%EOF`` markers, parse errors). It does not decide a verdict.
"""

from __future__ import annotations

from pathlib import Path

from proofredact.verify.survey import analyze_path


def inspect_pdf(path: Path, *, password: str | None = None) -> dict:
    """Return a JSON-ready summary of ``path``.

    ``page_text`` entries are 1-based. Each page's text is capped at 20,000
    characters. ``risks`` uses the same codes as a verification report.
    Encrypted files without a usable password raise ``EncryptedPdfError``.
    """

    survey = analyze_path(path, password)
    return {
        "sha256": survey.sha256,
        "pages": survey.pages,
        "encrypted": survey.encrypted,
        "incremental_eof_count": survey.eof_count,
        "images": survey.images,
        "annotations": survey.annotations,
        "outlines": survey.outlines,
        "embedded_files": survey.embedded_files,
        "has_javascript": survey.has_javascript,
        "metadata_keys": list(survey.metadata_keys),
        "page_text": survey.page_text,
        "risks": [{"code": risk.code, "detail": risk.detail} for risk in survey.risks],
    }
