"""Report assembly for a redaction run.

The engine records structural risks while it rewrites the file, then merges
them with whatever ``verify_pdf`` returns. A risk never upgrades a verdict
toward pass. ``fail`` stays above ``partial``, and ``partial`` stays above
``pass``.
"""

from __future__ import annotations

import hashlib
import inspect
from pathlib import Path

import pikepdf

from proofredact.models import (
    Finding,
    MatchKind,
    RedactionReport,
    Risk,
    Verdict,
    worse_verdict,
)

MAX_INPUT_BYTES = 100 * 1024 * 1024
MAX_FINDINGS = 100

ENCODINGS_CHECKED = [
    "pdf-literal",
    "pdf-hex",
    "pdfdoc",
    "utf-16be",
    "utf-8",
]

CATEGORIES_CHECKED = [
    MatchKind.CONTENT_STREAM.value,
    MatchKind.METADATA.value,
    MatchKind.ANNOTATION.value,
    MatchKind.OUTLINE.value,
    MatchKind.EMBEDDED_FILE.value,
    MatchKind.STRUCTURE.value,
    MatchKind.JAVASCRIPT.value,
    MatchKind.FORM.value,
    MatchKind.XMP.value,
    MatchKind.RAW_BYTES.value,
    MatchKind.IMAGE.value,
]

_PENDING_VERIFIER = "verify_pdf integration pending; engine scan used"


class RiskLog:
    """Collect risk codes without duplicating the same detail."""

    def __init__(self) -> None:
        self._items: dict[str, list[str]] = {}

    def add(self, code: str, detail: str) -> None:
        text = " ".join(detail.split())
        if len(text) > 180:
            text = text[:177] + "..."
        bucket = self._items.setdefault(code, [])
        if text not in bucket:
            bucket.append(text)

    def extend(self, risks: list[Risk]) -> None:
        for risk in risks:
            self.add(risk.code, risk.detail)

    def copy(self) -> RiskLog:
        clone = RiskLog()
        for code, details in self._items.items():
            clone._items[code] = list(details)
        return clone

    def risks(self) -> list[Risk]:
        emitted: list[Risk] = []
        for code, details in self._items.items():
            if not details:
                continue
            if len(details) == 1:
                detail = details[0]
            else:
                shown = details[:6]
                detail = "; ".join(shown)
                extra = len(details) - len(shown)
                if extra:
                    detail = f"{detail}; +{extra} more"
            emitted.append(Risk(code=code, detail=detail))
        return emitted

    def __bool__(self) -> bool:
        return bool(self._items)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def eof_count(path: Path) -> int:
    with path.open("rb") as handle:
        return handle.read().count(b"%%EOF")


def note_eof(path: Path, risks: RiskLog) -> None:
    count = eof_count(path)
    if count > 1:
        risks.add(
            "incremental_revisions",
            f"output contains {count} %%EOF markers",
        )
    elif count == 0:
        risks.add("parse_error", "output does not contain %%EOF")


def verdict_for(findings: list[Finding], risks: list[Risk]) -> Verdict:
    if findings:
        return Verdict.FAIL
    if risks:
        return Verdict.PARTIAL
    return Verdict.PASS


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[object, ...]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (
            finding.kind,
            finding.term,
            finding.page,
            finding.object_id,
            finding.detail,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def union_lists(left: list[str], right: list[str]) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for item in left + right:
        if item not in seen:
            seen.add(item)
            merged.append(item)
    return merged


def _coerce_verdict(value: object) -> Verdict | None:
    if isinstance(value, Verdict):
        return value
    if isinstance(value, str):
        try:
            return Verdict(value)
        except ValueError:
            return None
    enum_value = getattr(value, "value", None)
    if isinstance(enum_value, str):
        try:
            return Verdict(enum_value)
        except ValueError:
            return None
    return None


def _coerce_finding(item: object) -> Finding | None:
    if isinstance(item, Finding):
        return item
    kind = getattr(item, "kind", None)
    term = getattr(item, "term", None)
    page = getattr(item, "page", None)
    object_id = getattr(item, "object_id", None)
    detail = getattr(item, "detail", None)
    if isinstance(item, dict):
        kind = item.get("kind", kind)
        term = item.get("term", term)
        page = item.get("page", page)
        object_id = item.get("object_id", object_id)
        detail = item.get("detail", detail)
    if isinstance(kind, str):
        try:
            kind = MatchKind(kind)
        except ValueError:
            kind = MatchKind.OTHER
    if not isinstance(kind, MatchKind) or not isinstance(term, str):
        return None
    if page is not None and not isinstance(page, int):
        page = None
    if object_id is not None and not isinstance(object_id, int):
        object_id = None
    return Finding(
        kind=kind,
        term=term,
        page=page,
        object_id=object_id,
        detail=str(detail or ""),
    )


def _coerce_risk(item: object) -> Risk | None:
    if isinstance(item, Risk):
        return item
    code = getattr(item, "code", None)
    detail = getattr(item, "detail", "")
    if isinstance(item, dict):
        code = item.get("code", code)
        detail = item.get("detail", detail)
    if not isinstance(code, str) or not code:
        return None
    return Risk(code=code, detail=str(detail or ""))


def call_verifier(path: Path, terms: list[str], case_insensitive: bool) -> object | None:
    """Return the verifier report, or None when verify_pdf cannot be called."""

    try:
        from proofredact.verify.scan import verify_pdf
    except ImportError:
        return None
    signature = inspect.signature(verify_pdf)
    parameters = signature.parameters
    kwargs: dict[str, object] = {}
    if "case_insensitive" in parameters:
        kwargs["case_insensitive"] = case_insensitive
    elif "ignore_case" in parameters:
        kwargs["ignore_case"] = case_insensitive
    elif "casefold" in parameters:
        kwargs["casefold"] = case_insensitive
    if "mode" in parameters:
        kwargs["mode"] = "verify"
    try:
        return verify_pdf(path, terms, **kwargs)
    except TypeError:
        if not kwargs:
            raise
        return verify_pdf(path, terms)


def build_report(
    *,
    verdict: Verdict,
    input_sha256: str,
    output_sha256: str | None,
    terms: list[str],
    findings: list[Finding],
    risks: list[Risk],
    notes: list[str],
    encodings: list[str] | None = None,
    categories: list[str] | None = None,
) -> RedactionReport:
    capped = findings[:MAX_FINDINGS]
    report_notes = list(notes)
    if len(findings) > MAX_FINDINGS:
        report_notes.append(
            f"findings truncated from {len(findings)} to {MAX_FINDINGS}"
        )
    return RedactionReport(
        verdict=verdict,
        mode="redact",
        input_sha256=input_sha256,
        output_sha256=output_sha256,
        terms=list(terms),
        encodings_checked=list(encodings or ENCODINGS_CHECKED),
        categories_checked=list(categories or CATEGORIES_CHECKED),
        findings=capped,
        risks=list(risks),
        rewrite="full",
        notes=report_notes,
    )


def merge_verification(
    *,
    path: Path,
    terms: list[str],
    case_insensitive: bool,
    input_sha256: str,
    structural: RiskLog,
    own_findings: list[Finding],
    notes: list[str],
) -> RedactionReport:
    """Combine the engine scan with the independent verifier."""

    risks = structural.copy()
    note_eof(path, risks)
    findings = dedupe_findings(own_findings)
    encodings = list(ENCODINGS_CHECKED)
    categories = list(CATEGORIES_CHECKED)
    own_verdict = verdict_for(findings, risks.risks())
    verifier_used = False
    try:
        verified = call_verifier(path, terms, case_insensitive)
    except (TypeError, pikepdf.PdfError, ValueError, RuntimeError) as exc:
        notes.append(f"verify_pdf failed ({type(exc).__name__}); engine scan used")
        verified = None
    if verified is None:
        if _PENDING_VERIFIER not in notes and not any(
            note.startswith("verify_pdf failed") for note in notes
        ):
            notes.append(_PENDING_VERIFIER)
    else:
        verifier_used = True
        remote_findings = []
        for item in list(getattr(verified, "findings", []) or []):
            coerced = _coerce_finding(item)
            if coerced is not None:
                remote_findings.append(coerced)
        findings = dedupe_findings(findings + remote_findings)
        remote_risks = []
        for item in list(getattr(verified, "risks", []) or []):
            coerced_risk = _coerce_risk(item)
            if coerced_risk is not None:
                remote_risks.append(coerced_risk)
        risks.extend(remote_risks)
        encodings = union_lists(
            encodings, list(getattr(verified, "encodings_checked", []) or [])
        )
        categories = union_lists(
            categories, list(getattr(verified, "categories_checked", []) or [])
        )
        for note in list(getattr(verified, "notes", []) or []):
            text = str(note)
            if text and text not in notes:
                notes.append(text)
        remote_verdict = _coerce_verdict(getattr(verified, "verdict", None))
        if remote_verdict is not None:
            own_verdict = worse_verdict(own_verdict, remote_verdict)
    # Every recorded risk blocks pass, including risks the verifier added
    # after the engine's own verdict was computed.
    if findings:
        own_verdict = worse_verdict(own_verdict, Verdict.FAIL)
    elif risks:
        own_verdict = worse_verdict(own_verdict, Verdict.PARTIAL)
    if not verifier_used and _PENDING_VERIFIER not in notes and not any(
        note.startswith("verify_pdf failed") for note in notes
    ):
        notes.append(_PENDING_VERIFIER)
    return build_report(
        verdict=own_verdict,
        input_sha256=input_sha256,
        output_sha256=sha256_file(path),
        terms=terms,
        findings=findings,
        risks=risks.risks(),
        notes=notes,
        encodings=encodings,
        categories=categories,
    )
