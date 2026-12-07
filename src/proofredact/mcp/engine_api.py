"""Call-time imports of the redaction engine and verifier.

The server module must import before those packages exist. Imports happen
inside these functions, and arguments are matched to the callable that is
actually installed (names differ across in-progress builds).
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from pathlib import Path
from typing import Any

_MISSING = object()

# Canonical tool arguments -> parameter names an engine function may use.
_ALIASES: dict[str, tuple[str, ...]] = {
    "path": (
        "path",
        "pdf",
        "pdf_path",
        "input_path",
        "source",
        "source_path",
        "filename",
        "file",
        "src",
    ),
    "output_path": (
        "output_path",
        "output",
        "dest",
        "destination",
        "destination_path",
        "out_path",
        "out",
        "target",
        "target_path",
    ),
    "terms": ("terms", "targets", "strings", "phrases", "needles"),
    "password": ("password", "pwd", "user_password"),
    "case_insensitive": ("case_insensitive", "ignore_case", "casefold"),
    "mode": ("mode",),
}

_PARAM_TO_CANONICAL = {
    alias: canonical for canonical, aliases in _ALIASES.items() for alias in aliases
}


def inspect_document(path: Path, password: str | None) -> Any:
    """Return whatever ``proofredact.verify.inspect.inspect_pdf`` returns."""
    from proofredact.verify.inspect import inspect_pdf

    return call_engine(inspect_pdf, path=path, password=password)


def verify_document(
    path: Path,
    terms: list[str],
    password: str | None,
    case_insensitive: bool,
    mode: str,
) -> Any:
    """Call ``proofredact.verify.scan.verify_pdf`` in ``plan`` or ``verify`` mode."""
    from proofredact.verify.scan import verify_pdf

    return call_engine(
        verify_pdf,
        path=path,
        terms=terms,
        password=password,
        case_insensitive=case_insensitive,
        mode=mode,
    )


def redact_document(
    path: Path,
    terms: list[str],
    output_path: Path,
    password: str | None,
    case_insensitive: bool,
) -> Any:
    """Call ``proofredact.engine.redact.redact_pdf``."""
    from proofredact.engine.redact import redact_pdf

    return call_engine(
        redact_pdf,
        path=path,
        terms=terms,
        output_path=output_path,
        password=password,
        case_insensitive=case_insensitive,
    )


def call_engine(fn: Callable[..., Any], /, **provided: Any) -> Any:
    """Call ``fn`` with the subset of ``provided`` that its signature accepts.

    Path values are passed as ``str`` when the parameter is annotated as
    ``str``, and as ``Path`` otherwise.
    """
    try:
        signature = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(**provided)

    parameters = list(signature.parameters.values())
    named = [
        param
        for param in parameters
        if param.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    ]
    if not named:
        return fn(**provided)

    positional: list[Any] = []
    keyword: dict[str, Any] = {}
    missing: list[str] = []
    for param in named:
        value = _lookup(param.name, provided)
        if value is _MISSING:
            if param.default is inspect.Parameter.empty:
                missing.append(param.name)
            continue
        if _is_path_param(param.name) and isinstance(value, Path):
            # Library paths accept str or PathLike. Strings match the CLI.
            value = value if _annotation_expects_path(param.annotation) else str(value)
        if param.kind is inspect.Parameter.POSITIONAL_ONLY:
            positional.append(value)
        else:
            keyword[param.name] = value
    if missing:
        readable = getattr(fn, "__qualname__", repr(fn))
        module = getattr(fn, "__module__", "")
        joined = ", ".join(missing)
        raise TypeError(
            f"{module}.{readable}() requires {joined}; "
            f"provided {sorted(provided)}"
        )
    return fn(*positional, **keyword)


def _lookup(param_name: str, provided: dict[str, Any]) -> Any:
    if param_name in provided:
        return provided[param_name]
    canonical = _PARAM_TO_CANONICAL.get(param_name)
    if canonical is not None and canonical in provided:
        return provided[canonical]
    return _MISSING


def _is_path_param(name: str) -> bool:
    return _PARAM_TO_CANONICAL.get(name) in {"path", "output_path"}


def _annotation_expects_path(annotation: Any) -> bool:
    if annotation in (Path, "Path", "pathlib.Path"):
        return True
    if isinstance(annotation, str) and "Path" in annotation and "str" not in annotation:
        return True
    return False
