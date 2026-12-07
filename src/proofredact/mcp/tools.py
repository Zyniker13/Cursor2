"""Plain Proofredact tool functions.

Tests and the MCP server call these directly. They do not start stdio.
Engine and verifier imports happen at call time so this module can load
before those packages exist.

Every path is jailed to ``root`` (the working directory when ``root`` is
omitted). Expected failures return ``{"ok": false, "error": "<type>",
"message": "..."}``. A verdict of fail or partial is still ``ok`` true:
the tool ran, and the file is not proven clean.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from proofredact.mcp.engine_api import inspect_document, redact_document, verify_document
from proofredact.mcp.files import (
    FileTooLargeError,
    OutputMissingError,
    SourceModifiedError,
    begins_with,
    fingerprint,
    prepare_pdf,
)
from proofredact.mcp.paths import resolve_under_root, same_file
from proofredact.mcp.policy import (
    PLAN_SUMMARIES,
    REDACT_SUMMARIES,
    UNPROVEN_SUMMARY,
    VERIFY_SUMMARIES,
)
from proofredact.mcp.serialize import failure, failure_from, json_ready, to_jsonable

_PATH = Annotated[
    str,
    Field(
        description=(
            "PDF path. Relative paths are resolved under root. Absolute paths "
            "must still land inside root after Path.resolve() follows symlinks. "
            ".. escapes are rejected with UnsafePathError."
        )
    ),
]
_ROOT = Annotated[
    str | None,
    Field(
        description=(
            "Jail directory. Defaults to the process working directory. "
            "Every path argument is confined to this directory."
        )
    ),
]
_PASSWORD = Annotated[
    str | None,
    Field(
        description=(
            "Password for an encrypted PDF. Used only to open the file. "
            "It is never copied into the result."
        )
    ),
]
_CASE = Annotated[
    bool,
    Field(description="When true, term matching ignores case."),
]
_TERMS = Annotated[
    list[str],
    Field(
        description=(
            "Targeted strings. Each entry must be a non-empty string. "
            "The verifier looks for these bytes in the PDF, not for a black rectangle."
        )
    ),
]

_PAGE_KEYS = (
    "page_count",
    "pages",
    "pagecount",
    "num_pages",
    "n_pages",
    "page_counts",
)
_EOF_KEYS = (
    "incremental_eof_count",
    "eof_count",
    "eof_counts",
    "eofs",
    "eof",
    "startxref_count",
    "trailer_count",
)


def inspect_pdf(
    path: _PATH,
    root: _ROOT = None,
    password: _PASSWORD = None,
) -> dict[str, Any]:
    """Inspect one local PDF and return its structure summary.

    Read-only. Does not redact, does not write, and does not decide that a
    document is safe to share. Use the returned page count, EOF count, filters,
    fonts, and images to plan a redaction. Blocking risks you may see later
    are images_not_ocr, type3_font, unknown_stream_filter,
    incremental_revisions, and parse_error.

    path is confined to root (the path jail). root defaults to the working
    directory. Relative paths join to root. Absolute paths must still be
    inside root after symlinks are resolved. .. escapes raise UnsafePathError.

    On success the result is the inspect dict plus ok true. A path that leaves
    the jail raises UnsafePathError. A missing file, an encrypted PDF, or a
    file over 100MB returns {"ok": false, "error": "<type>", "message": "..."}
    and is not a verdict. The password and the PDF bytes are never included.
    """
    return _guard(password, lambda: _inspect(path, root, password))


def plan_redaction(
    path: _PATH,
    terms: _TERMS,
    root: _ROOT = None,
    password: _PASSWORD = None,
    case_insensitive: _CASE = False,
) -> dict[str, Any]:
    """Plan a redaction by scanning the source PDF. Does not write a file.

    Calls the verifier in plan mode. fail means the terms are still present
    and redaction is required. pass means the terms were not found and there
    are no blocking risks. partial means the terms were not found as text but
    the file is NOT clean. Blocking risk codes: images_not_ocr, type3_font,
    unknown_stream_filter, incremental_revisions, parse_error.

    A plan pass is not a verify pass. Only a later verify_pdf verdict of pass
    may be described as proof that the strings are gone. A black rectangle is
    not redaction and is not something this tool draws.

    path is confined to root (the path jail). root defaults to the working
    directory. The source bytes must be unchanged when this returns. Files
    over 100MB are refused. The result is the report dict plus ok true and
    a one-sentence agent_summary. Expected errors return ok false and do not
    include the password or PDF bytes.
    """
    return _guard(
        password,
        lambda: _plan(path, terms, root, password, case_insensitive),
    )


def redact_pdf(
    path: _PATH,
    terms: _TERMS,
    output_path: Annotated[
        str,
        Field(
            description=(
                "Destination PDF. Must be a different file from path and must "
                "still be inside root. The source is never overwritten. "
                "Refusing an in-place write returns SamePathError with ok false."
            )
        ),
    ],
    root: _ROOT = None,
    password: _PASSWORD = None,
    case_insensitive: _CASE = False,
) -> dict[str, Any]:
    """Write a redacted copy to output_path. The source file is not the output.

    output_path must differ from path. The same path, a symlink to the source,
    or a hard link to the source returns {"ok": false, "error": "SamePathError"}
    and writes nothing. Both paths are confined to root (the path jail):
    relative paths join to root, absolute paths must remain inside root after
    symlink resolution, and .. escapes are rejected.

    This tool's own verdict is not proof. Call verify_pdf on output_path
    before telling anyone the strings are gone. Only that verify verdict of
    pass is proof. partial means the terms were not found as text but blocking
    risks remain (images_not_ocr, type3_font, unknown_stream_filter,
    incremental_revisions, parse_error) and the file is not clean. fail means
    the terms are still in the file. A black rectangle is not redaction.

    On success the result is the engine report plus output_path, ok true, and
    agent_summary. The source bytes are checked and must be unchanged. Files
    over 100MB are refused. Expected errors return ok false with no password
    and no PDF bytes.
    """
    return _guard(
        password,
        lambda: _redact(path, terms, output_path, root, password, case_insensitive),
    )


def verify_pdf(
    path: _PATH,
    terms: _TERMS,
    root: _ROOT = None,
    password: _PASSWORD = None,
    case_insensitive: _CASE = False,
) -> dict[str, Any]:
    """Verify whether the targeted strings are still recoverable in a PDF.

    Calls the verifier in verify mode. This is the only tool whose pass
    verdict may be described as proven. Do not treat a redact_pdf verdict as
    a substitute.

    pass: the only result that may be described as proven. The targeted
    strings are gone and no blocking risks remain.
    fail: the terms are still in the file. Do not tell the user the document
    is redacted, and do not deliver the file as redacted.
    partial: the terms were not found as text, but images, Type3 fonts,
    unknown filters, incremental revisions, or parse gaps remain. The file is
    not clean. Blocking risk codes: images_not_ocr, type3_font,
    unknown_stream_filter, incremental_revisions, parse_error.

    A black rectangle drawn over text is not redaction; if the text is still
    in the file this tool returns fail. path is confined to root (the path
    jail). The scan does not write. Files over 100MB are refused. On success
    the result is the report dict plus ok true and a one-sentence
    agent_summary. Expected errors return ok false with no password and no
    PDF bytes.
    """
    return _guard(
        password,
        lambda: _verify(path, terms, root, password, case_insensitive),
    )


def compare_pdf(
    before_path: Annotated[
        str,
        Field(
            description=(
                "PDF from before redaction, usually the untouched source. "
                "Confined to root. This file is only read."
            )
        ),
    ],
    after_path: Annotated[
        str,
        Field(
            description=(
                "PDF from after redaction. Confined to root. This file is "
                "the one whose verdict is reported. It is only read."
            )
        ),
    ],
    terms: _TERMS,
    root: _ROOT = None,
    password: _PASSWORD = None,
    case_insensitive: _CASE = False,
) -> dict[str, Any]:
    """Inspect both PDFs, verify the after file, and compare their bytes.

    Reports sha256 hashes, page counts, %%EOF counts, whether the two files
    are byte-identical (input_bytes_unchanged), and the after-file verdict
    from verify mode. The before file is not the thing being certified.

    Only an after-file verdict of pass may be described as proven. fail means
    the terms are still in the after file; do not deliver it as redacted.
    partial means the terms were not found as text but the after file is not
    clean. Blocking risk codes: images_not_ocr, type3_font,
    unknown_stream_filter, incremental_revisions, parse_error. A black
    rectangle is not redaction.

    input_bytes_unchanged is true only when before_path and after_path have
    the same bytes. Both paths are confined to root (the path jail). The
    same password is used if either file is encrypted. Files over 100MB are
    refused. Neither file is written. Expected errors return ok false with
    no password and no PDF bytes. ok true with verdict fail still means the
    strings were found.
    """
    return _guard(
        password,
        lambda: _compare(
            before_path,
            after_path,
            terms,
            root,
            password,
            case_insensitive,
        ),
    )


def _guard(password: str | None, body: Any) -> dict[str, Any]:
    """Return a JSON dict, or let ``UnsafePathError`` propagate.

    The path jail raises. Callers and the MCP host must see that exception
    rather than a normal tool result. Other expected failures become
    ``{"ok": false, "error": "<type>", "message": "..."}`` so they are not
    reported as a pass, fail, or partial verdict.
    """
    from proofredact.errors import UnsafePathError

    if password is not None and not isinstance(password, str):
        return failure("ProofredactError", "password must be a string or null.")
    try:
        result = body()
    except UnsafePathError:
        raise
    except _expected_errors() as exc:
        return json_ready(failure_from(exc, password=password))
    if not isinstance(result, dict):
        return failure("ProofredactError", "tool did not return an object.")
    return json_ready(result)


def _inspect(path: str, root: str | None, password: str | None) -> dict[str, Any]:
    resolved = resolve_under_root(path, root)
    prepare_pdf(resolved)
    before = fingerprint(resolved)
    raw = inspect_document(resolved, password)
    _ensure_unchanged(resolved, before)
    data = _as_dict(raw)
    if data.get("ok") is False and isinstance(data.get("error"), str):
        return data
    data["ok"] = True
    return data


def _plan(
    path: str,
    terms: list[str],
    root: str | None,
    password: str | None,
    case_insensitive: bool,
) -> dict[str, Any]:
    invalid = _require_flags(case_insensitive) or _invalid_terms(terms)
    if invalid is not None:
        return invalid
    resolved = resolve_under_root(path, root)
    prepare_pdf(resolved)
    before = fingerprint(resolved)
    raw = verify_document(resolved, terms, password, case_insensitive, "plan")
    _ensure_unchanged(resolved, before)
    return _finish_report(raw, mode="plan", summaries=PLAN_SUMMARIES)


def _redact(
    path: str,
    terms: list[str],
    output_path: str,
    root: str | None,
    password: str | None,
    case_insensitive: bool,
) -> dict[str, Any]:
    invalid = _require_flags(case_insensitive) or _invalid_terms(terms)
    if invalid is not None:
        return invalid
    source = resolve_under_root(path, root)
    destination = resolve_under_root(output_path, root)
    if source == destination or same_file(source, destination):
        from proofredact.errors import SamePathError

        raise SamePathError(
            "output_path must differ from path. Refusing to overwrite the source."
        )
    prepare_pdf(source)
    if destination.exists() and destination.is_dir():
        raise IsADirectoryError(f"output_path is a directory: {destination}")
    if destination.exists() and not destination.is_file():
        raise FileNotFoundError(f"output_path is not a writable file: {destination}")
    before = fingerprint(source)
    raw = redact_document(source, terms, destination, password, case_insensitive)
    _ensure_unchanged(source, before)
    report = _finish_report(raw, mode="redact", summaries=REDACT_SUMMARIES)
    report["output_path"] = str(destination)
    if destination.is_file():
        # Refuse to describe an oversized output as a finished redaction.
        prepare_pdf(destination)
        return report
    if report.get("verdict") == "fail":
        # A failed rewrite may be removed so it cannot be delivered.
        return report
    raise OutputMissingError(
        f"redact_pdf did not create {destination}. Nothing was certified."
    )


def _verify(
    path: str,
    terms: list[str],
    root: str | None,
    password: str | None,
    case_insensitive: bool,
) -> dict[str, Any]:
    invalid = _require_flags(case_insensitive) or _invalid_terms(terms)
    if invalid is not None:
        return invalid
    resolved = resolve_under_root(path, root)
    prepare_pdf(resolved)
    before = fingerprint(resolved)
    raw = verify_document(resolved, terms, password, case_insensitive, "verify")
    _ensure_unchanged(resolved, before)
    return _finish_report(raw, mode="verify", summaries=VERIFY_SUMMARIES)


def _compare(
    before_path: str,
    after_path: str,
    terms: list[str],
    root: str | None,
    password: str | None,
    case_insensitive: bool,
) -> dict[str, Any]:
    invalid = _require_flags(case_insensitive) or _invalid_terms(terms)
    if invalid is not None:
        return invalid
    before = resolve_under_root(before_path, root)
    after = resolve_under_root(after_path, root)
    if before == after or same_file(before, after):
        from proofredact.errors import SamePathError

        raise SamePathError(
            "before_path and after_path are the same file. Refusing to compare a file to itself."
        )
    prepare_pdf(before)
    prepare_pdf(after)
    before_facts = fingerprint(before)
    after_facts = fingerprint(after)
    before_inspect = _as_dict(inspect_document(before, password))
    after_inspect = _as_dict(inspect_document(after, password))
    _ensure_unchanged(before, before_facts)
    _ensure_unchanged(after, after_facts)
    raw_report = verify_document(after, terms, password, case_insensitive, "verify")
    _ensure_unchanged(after, after_facts)
    report = _finish_report(raw_report, mode="verify", summaries=VERIFY_SUMMARIES)
    verdict = str(report.get("verdict") or "")
    unchanged = before_facts["sha256"] == after_facts["sha256"]
    retained = unchanged or begins_with(before, after)
    page_before = _count(before_inspect, _PAGE_KEYS)
    page_after = _count(after_inspect, _PAGE_KEYS)
    eof_before = _count(before_inspect, _EOF_KEYS, fallback=before_facts["eof_count"])
    eof_after = _count(after_inspect, _EOF_KEYS, fallback=after_facts["eof_count"])
    summary = _compare_summary(
        verdict,
        unchanged=unchanged,
        retained=retained,
        eof_before=eof_before,
        eof_after=eof_after,
    )
    return {
        "ok": True,
        "before_path": str(before),
        "after_path": str(after),
        "input_sha256": before_facts["sha256"],
        "output_sha256": after_facts["sha256"],
        "identical_bytes": unchanged,
        "input_bytes_unchanged": unchanged,
        "input_eof_count": eof_before,
        "output_eof_count": eof_after,
        "hashes": {
            "before": before_facts["sha256"],
            "after": after_facts["sha256"],
            "algorithm": "sha256",
        },
        "page_counts": {"before": page_before, "after": page_after},
        "eof_counts": {"before": eof_before, "after": eof_after},
        "verdict": verdict,
        "agent_summary": summary,
        "before": before_inspect,
        "after": after_inspect,
        "output_report": report,
        "report": report,
    }


def _finish_report(
    raw: Any,
    *,
    mode: str,
    summaries: dict[str, str],
) -> dict[str, Any]:
    data = _as_dict(raw)
    # An engine error payload stays an error. A verdict of fail is not one:
    # that report has no error type, and ok becomes true below.
    if data.get("ok") is False and isinstance(data.get("error"), str) and data.get("error"):
        return data
    verdict = _normalize_verdict(data.get("verdict"))
    if verdict is None:
        verdict = _derive_verdict(data)
    data["verdict"] = verdict
    if not data.get("mode"):
        data["mode"] = mode
    data["ok"] = True
    data["agent_summary"] = summaries.get(verdict, UNPROVEN_SUMMARY)
    return data


def _compare_summary(
    verdict: str,
    *,
    unchanged: bool,
    retained: bool,
    eof_before: int | None,
    eof_after: int | None,
) -> str:
    base = VERIFY_SUMMARIES.get(verdict, UNPROVEN_SUMMARY)
    if unchanged:
        byte_note = "Input bytes are unchanged: the two files are byte-identical."
    elif retained:
        byte_note = (
            "The after file still starts with the before file's bytes, so the "
            "original document is still present."
        )
    else:
        byte_note = "Input bytes differ from the after file."
    extra = ""
    if (
        isinstance(eof_before, int)
        and isinstance(eof_after, int)
        and eof_after > eof_before
    ):
        extra = " The after file has more %%EOF markers than the before file."
    return f"After-file verdict is {verdict}. {base} {byte_note}{extra}"


def _as_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, tuple) and raw:
        # A (report, extra) pair still exposes the report. A bare tuple of
        # scalars is wrapped so the caller can see it.
        first = raw[0]
        converted = to_jsonable(first)
        if isinstance(converted, dict):
            return converted
    converted = to_jsonable(raw)
    if isinstance(converted, dict):
        return converted
    if converted is None:
        return {}
    return {"result": converted}


def _normalize_verdict(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, dict) and "value" in value:
        value = value["value"]
    text = str(value).strip().lower()
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    aliases = {
        "passed": "pass",
        "clean": "pass",
        "ok": "pass",
        "success": "pass",
        "failed": "fail",
        "found": "fail",
        "present": "fail",
        "hit": "fail",
        "incomplete": "partial",
        "uncertain": "partial",
        "unknown": "partial",
    }
    text = aliases.get(text, text)
    if text in {"pass", "fail", "partial"}:
        return text
    return None


def _derive_verdict(data: dict[str, Any]) -> str:
    """Conservative verdict when the engine did not name one.

    A pass is claimed only when the report explicitly lists no findings and
    no blocking risks. Anything incomplete stays partial so an agent cannot
    treat a missing field as proof.
    """
    if _has_term_findings(data):
        return "fail"
    if _has_blocking_risk(data):
        return "partial"
    findings = data.get("findings")
    risks = data.get("risks")
    if isinstance(findings, list) and len(findings) == 0 and isinstance(risks, list):
        if not _has_blocking_risk(data):
            return "pass"
    return "partial"


def _has_term_findings(data: dict[str, Any]) -> bool:
    findings = data.get("findings")
    return isinstance(findings, list) and len(findings) > 0


def _has_blocking_risk(data: dict[str, Any]) -> bool:
    risks = data.get("risks")
    if not isinstance(risks, list):
        return False
    for risk in risks:
        if not isinstance(risk, dict):
            continue
        code = str(risk.get("code") or risk.get("kind") or "").strip().lower()
        if code in {
            "images_not_ocr",
            "type3_font",
            "unknown_stream_filter",
            "incremental_revisions",
            "parse_error",
        }:
            return True
    return False


def _count(
    data: dict[str, Any],
    keys: tuple[str, ...],
    *,
    fallback: int | str | None = None,
) -> int | None:
    found = _find_count(data, keys)
    if isinstance(found, int):
        return found
    if isinstance(fallback, int):
        return fallback
    return None


def _find_count(data: dict[str, Any], keys: tuple[str, ...], depth: int = 0) -> int | None:
    for key in keys:
        if key in data:
            parsed = _as_count(data[key])
            if parsed is not None:
                return parsed
    if depth >= 2:
        return None
    for value in data.values():
        if isinstance(value, dict):
            parsed = _find_count(value, keys, depth + 1)
            if parsed is not None:
                return parsed
    return None


def _as_count(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, list):
        return len(value)
    if isinstance(value, dict):
        for key in ("count", "total", "pages"):
            if key in value:
                return _as_count(value[key])
    return None


def _ensure_unchanged(path: Path, before: dict[str, int | str]) -> None:
    after = fingerprint(path)
    if after["sha256"] != before["sha256"] or after["size"] != before["size"]:
        raise SourceModifiedError(
            f"{path} changed during an operation that must leave it untouched."
        )


def _invalid_terms(terms: object) -> dict[str, Any] | None:
    if (
        isinstance(terms, list)
        and terms
        and all(isinstance(term, str) and term != "" for term in terms)
    ):
        return None
    from proofredact.errors import InvalidTermsError

    raise InvalidTermsError(
        "terms must be a non-empty list of non-empty strings, not a bare string."
    )


def _require_flags(case_insensitive: object) -> dict[str, Any] | None:
    if isinstance(case_insensitive, bool):
        return None
    return failure("ProofredactError", "case_insensitive must be a boolean.")


def _expected_errors() -> tuple[type[BaseException], ...]:
    """Errors turned into ``ok: false`` results.

    ``UnsafePathError`` is intentionally absent. The path jail raises it so a
    caller cannot mistake an escaped path for a finished report.
    """
    from proofredact.errors import UnsafePathError

    types: list[type[BaseException]] = [
        FileNotFoundError,
        IsADirectoryError,
        PermissionError,
        FileTooLargeError,
        SourceModifiedError,
        OutputMissingError,
    ]
    try:
        import proofredact.errors as errors
    except ImportError:
        return tuple(types)
    for obj in vars(errors).values():
        if (
            isinstance(obj, type)
            and issubclass(obj, BaseException)
            and obj is not UnsafePathError
        ):
            types.append(obj)
    return tuple(dict.fromkeys(types))
