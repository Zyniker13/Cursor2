"""Prove whether terms are still recoverable from a PDF.

``verify_pdf`` does not import or call the redaction engine. It only reports
what a reader can still extract. A term that survives inside a content
stream, a metadata field, or an old uncompressed revision is a failure.
"""

from __future__ import annotations

from pathlib import Path

from proofredact.errors import InvalidTermsError
from proofredact.models import (
    Finding,
    MatchKind,
    RedactionReport,
    Verdict,
    worse_verdict,
)
from proofredact.verify.const import (
    CATEGORIES_CHECKED,
    ENCODINGS_CHECKED,
    MAX_DETAIL,
    MAX_FINDINGS,
)
from proofredact.verify.decode import find_in_bytes, snippet, text_contains
from proofredact.verify.survey import Survey, analyze_path

_KIND_RANK = {kind: index for index, kind in enumerate(MatchKind)}


def verify_pdf(
    path: Path,
    terms: list[str],
    *,
    case_insensitive: bool = False,
    password: str | None = None,
    input_sha256: str | None = None,
    mode: str = "verify",
) -> RedactionReport:
    """Return a report for ``terms`` against the PDF at ``path``.

    An empty term list, a bare string, or a list containing an empty string
    raises ``InvalidTermsError``. Encrypted files without a usable password
    raise ``EncryptedPdfError``. Files larger than 100MB raise
    ``ProofredactError``.

    When ``input_sha256`` is omitted, it is the hash of the scanned file and
    ``output_sha256`` is None. When the caller supplies ``input_sha256``, that
    value is stored and the scanned file's hash is stored as
    ``output_sha256``. ``rewrite`` is always None: this function does not
    write a PDF.
    """

    checked = _validate_terms(terms)
    survey = analyze_path(path, password)
    findings, truncated = _findings(survey, checked, case_insensitive=case_insensitive)
    notes = list(survey.notes)
    if truncated:
        notes.append(f"findings truncated at {MAX_FINDINGS}")
    verdict = Verdict.PASS
    if findings:
        verdict = worse_verdict(verdict, Verdict.FAIL)
    if survey.risks:
        verdict = worse_verdict(verdict, Verdict.PARTIAL)
    file_hash = survey.sha256
    if input_sha256 is None:
        reported_input, reported_output = file_hash, None
    else:
        reported_input, reported_output = input_sha256, file_hash
    return RedactionReport(
        verdict=verdict,
        mode=mode,
        input_sha256=reported_input,
        output_sha256=reported_output,
        terms=list(checked),
        encodings_checked=list(ENCODINGS_CHECKED),
        categories_checked=list(CATEGORIES_CHECKED),
        findings=findings,
        risks=list(survey.risks),
        rewrite=None,
        notes=notes,
    )


def _validate_terms(terms: object) -> list[str]:
    if isinstance(terms, str) or not isinstance(terms, list):
        raise InvalidTermsError("terms must be a list of strings")
    if not terms:
        raise InvalidTermsError("terms must not be empty")
    for term in terms:
        if not isinstance(term, str) or term == "":
            raise InvalidTermsError("terms must be non-empty strings")
    return terms


def _findings(
    survey: Survey, terms: list[str], *, case_insensitive: bool
) -> tuple[list[Finding], bool]:
    """Match every term. Keep the most specific hit per place, then cap."""

    best: dict[tuple, tuple[int, int, Finding]] = {}
    term_order = {term: index for index, term in enumerate(terms)}

    def consider(
        priority: int,
        kind: MatchKind,
        term: str,
        page: int | None,
        object_id: int | None,
        location: str,
        encoding: str,
        text: str,
    ) -> None:
        key = (kind, term, page, object_id)
        detail = _detail(location, encoding, snippet(text, term, case_insensitive=case_insensitive))
        finding = Finding(
            kind=kind, term=term, page=page, object_id=object_id, detail=detail
        )
        rank = (priority, -term_order.get(term, 0))
        current = best.get(key)
        if current is None or rank > (current[0], current[1]):
            best[key] = (priority, -term_order.get(term, 0), finding)

    for term in terms:
        for hit in survey.texts:
            if text_contains(hit.text, term, case_insensitive=case_insensitive):
                consider(
                    hit.priority,
                    hit.kind,
                    term,
                    hit.page,
                    hit.object_id,
                    hit.location,
                    hit.encoding,
                    hit.text,
                )
        for blob in survey.blobs:
            found = find_in_bytes(blob.data, term, case_insensitive=case_insensitive)
            if found is None:
                continue
            encoding, window = found
            consider(
                blob.priority,
                blob.kind,
                term,
                blob.page,
                blob.object_id,
                blob.location,
                encoding,
                window,
            )
        for text, encoding in survey.raw_strings:
            if text_contains(text, term, case_insensitive=case_insensitive):
                consider(
                    25,
                    MatchKind.RAW_BYTES,
                    term,
                    None,
                    None,
                    "uncompressed PDF string",
                    encoding,
                    text,
                )
        for start, end in survey.ranges:
            chunk = survey.raw[start:end]
            found = find_in_bytes(chunk, term, case_insensitive=case_insensitive)
            if found is None:
                continue
            encoding, window = found
            consider(
                20,
                MatchKind.RAW_BYTES,
                term,
                None,
                None,
                "uncompressed file bytes",
                encoding,
                window,
            )
            break

    findings = [item[2] for item in best.values()]
    findings.sort(
        key=lambda finding: (
            term_order.get(finding.term, 0),
            _KIND_RANK.get(finding.kind, 99),
            finding.page if finding.page is not None else 10**9,
            finding.object_id if finding.object_id is not None else 10**9,
        )
    )
    truncated = len(findings) > MAX_FINDINGS
    if truncated:
        findings = findings[:MAX_FINDINGS]
    return findings, truncated


def _detail(location: str, encoding: str, text: str) -> str:
    location = " ".join(location.split())
    prefix = f"{location} [{encoding}]"
    if not text:
        detail = prefix
    else:
        detail = f"{prefix} {text}"
    if len(detail) > MAX_DETAIL:
        detail = detail[:MAX_DETAIL]
    return detail
