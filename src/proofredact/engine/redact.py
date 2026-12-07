"""Redact PDF text and prove the output was fully rewritten.

``redact_pdf`` removes targeted strings from content streams and from the
other places PDF files hide text. It does not paint over glyphs. When the
independent verifier still finds a term, a short fallback blanks contiguous
leftovers. A file that still fails is deleted so it cannot be shipped.
"""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pikepdf

from proofredact.engine.content import redact_content_streams, wipe_content_bytes
from proofredact.engine.report import (
    MAX_INPUT_BYTES,
    RiskLog,
    merge_verification,
    sha256_file,
)
from proofredact.engine.scrub import (
    collect_object_findings,
    remove_attachments,
    scrub_objects,
    scrub_xmp,
)
from proofredact.errors import (
    EncryptedPdfError,
    InvalidTermsError,
    ProofredactError,
    SamePathError,
)
from proofredact.models import RedactionReport, Verdict

_FALLBACK_ATTEMPTS = 3


def redact_pdf(
    input_path: Path,
    output_path: Path,
    terms: list[str],
    *,
    case_insensitive: bool = False,
    password: str | None = None,
) -> RedactionReport:
    """Rewrite ``input_path`` without ``terms`` into a new file.

    The input is never overwritten, including when the two paths are
    different strings for one inode. Encrypted files require a password.
    Files larger than 100MB are refused. The returned report's verdict is
    ``fail`` when a term survives, ``partial`` when a blocking risk remains,
    and ``pass`` only when neither is true.
    """

    checked_terms = _validate_terms(terms)
    if password is not None and not isinstance(password, str):
        raise ProofredactError("password must be a string")
    if not isinstance(case_insensitive, bool):
        raise ProofredactError("case_insensitive must be a boolean")

    source = Path(input_path).expanduser().resolve()
    destination = Path(output_path).expanduser().resolve()
    _ensure_distinct(source, destination)
    _ensure_size(source)
    input_hash = sha256_file(source)

    risks = RiskLog()
    notes: list[str] = []
    pdf = _open_input(source, password)
    try:
        _redact_in_memory(pdf, checked_terms, case_insensitive, risks)
        _atomic_save(pdf, destination)
    finally:
        pdf.close()
    _ensure_input_unchanged(source, input_hash, destination)

    report = _assess(
        destination,
        checked_terms,
        case_insensitive,
        input_hash,
        risks,
        notes,
    )
    for attempt in range(1, _FALLBACK_ATTEMPTS + 1):
        if report.verdict != Verdict.FAIL:
            break
        notes.append(f"aggressive fallback attempt {attempt} of {_FALLBACK_ATTEMPTS}")
        try:
            fallback = pikepdf.open(destination, conversion_mode="explicit")
        except pikepdf.PasswordError:
            notes.append("fallback stopped because the output is encrypted")
            break
        except pikepdf.PdfError:
            notes.append("fallback could not reopen the output")
            break
        try:
            _redact_in_memory(fallback, checked_terms, case_insensitive, risks)
            wipe_content_bytes(fallback, checked_terms, case_insensitive, risks)
            _atomic_save(fallback, destination)
        finally:
            fallback.close()
        _ensure_input_unchanged(source, input_hash, destination)
        report = _assess(
            destination,
            checked_terms,
            case_insensitive,
            input_hash,
            risks,
            notes,
        )
    if report.verdict == Verdict.FAIL and destination.exists():
        discarded = sha256_file(destination)
        try:
            destination.unlink()
        except OSError as exc:
            notes.append(
                f"failed to remove the output after a failed redaction ({exc.strerror})"
            )
        else:
            notes.append(
                "output removed after failed redaction so it cannot be shipped; "
                f"discarded sha256={discarded}"
            )
        report = replace(report, notes=list(notes), output_sha256=discarded)
    return report


def _validate_terms(terms: object) -> list[str]:
    if isinstance(terms, str) or not isinstance(terms, list) or len(terms) == 0:
        raise InvalidTermsError("terms must be a non-empty list of non-empty strings")
    checked: list[str] = []
    for term in terms:
        if not isinstance(term, str) or term == "":
            raise InvalidTermsError(
                "terms must be a non-empty list of non-empty strings"
            )
        checked.append(term)
    return checked


def _ensure_distinct(source: Path, destination: Path) -> None:
    if source == destination:
        raise SamePathError("output path is the same file as the input path")
    if source.exists() and destination.exists():
        try:
            same = source.samefile(destination)
        except OSError as exc:
            raise ProofredactError("could not compare input and output paths") from exc
        if same:
            raise SamePathError("output path is the same file as the input path")


def _ensure_size(source: Path) -> None:
    try:
        size = source.stat().st_size
    except OSError as exc:
        raise ProofredactError("could not read the input PDF") from exc
    if size > MAX_INPUT_BYTES:
        raise ProofredactError("input PDF exceeds the 100MB limit")


def _open_input(source: Path, password: str | None) -> pikepdf.Pdf:
    kwargs: dict[str, object] = {"conversion_mode": "explicit"}
    if password is not None:
        kwargs["password"] = password
    try:
        pdf = pikepdf.open(source, **kwargs)
    except pikepdf.PasswordError:
        raise EncryptedPdfError(
            "PDF is encrypted and the password was missing or rejected"
        ) from None
    if password is None and pdf.is_encrypted:
        pdf.close()
        raise EncryptedPdfError(
            "PDF is encrypted and the password was missing or rejected"
        )
    return pdf


def _redact_in_memory(
    pdf: pikepdf.Pdf,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> None:
    redact_content_streams(pdf, terms, case_insensitive, risks)
    remove_attachments(pdf, terms, case_insensitive, risks)
    scrub_xmp(pdf, terms, case_insensitive, risks)
    scrub_objects(pdf, terms, case_insensitive, risks)


def _atomic_save(pdf: pikepdf.Pdf, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(
        f".{destination.name}.{os.getpid()}.proofredact.tmp"
    )
    try:
        pdf.save(
            temporary,
            compress_streams=True,
            recompress_flate=True,
            object_stream_mode=pikepdf.ObjectStreamMode.generate,
            normalize_content=False,
            linearize=False,
            encryption=False,
            fix_metadata_version=False,
        )
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()


def _ensure_input_unchanged(source: Path, input_hash: str, destination: Path) -> None:
    if sha256_file(source) == input_hash:
        return
    destination.unlink(missing_ok=True)
    raise ProofredactError("input file changed during redaction")


def _assess(
    destination: Path,
    terms: list[str],
    case_insensitive: bool,
    input_hash: str,
    risks: RiskLog,
    notes: list[str],
) -> RedactionReport:
    from proofredact.engine.content import content_findings

    scan_risks = risks.copy()
    own_findings = []
    try:
        scanned = pikepdf.open(destination, conversion_mode="explicit")
    except pikepdf.PdfError:
        notes.append("output could not be reopened for the engine scan")
        scanned = None
    if scanned is not None:
        try:
            own_findings.extend(
                content_findings(scanned, terms, case_insensitive, scan_risks)
            )
            own_findings.extend(
                collect_object_findings(scanned, terms, case_insensitive, scan_risks)
            )
        finally:
            scanned.close()
    return merge_verification(
        path=destination,
        terms=terms,
        case_insensitive=case_insensitive,
        input_sha256=input_hash,
        structural=scan_risks,
        own_findings=own_findings,
        notes=notes,
    )
