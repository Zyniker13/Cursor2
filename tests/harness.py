"""Call library entry points and read reports without assuming parameter order."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

_PATH_PARAMS = {
    "path",
    "file",
    "filename",
    "pdf",
    "pdf_path",
    "src",
    "source",
    "source_path",
    "input",
    "input_path",
    "in_path",
    "input_pdf",
    "document",
    "document_path",
}
_OUTPUT_PARAMS = {
    "output",
    "dest",
    "destination",
    "output_path",
    "out",
    "out_path",
    "target",
    "destination_path",
    "output_pdf",
    "dest_path",
    "dst",
}
_TERMS_PARAMS = {"terms", "needles", "patterns", "queries", "texts", "phrases"}
_PASSWORD_PARAMS = {
    "password",
    "passwd",
    "user_password",
    "pdf_password",
    "owner_password",
}
_CASE_FOLD_PARAMS = {"case_insensitive", "ignore_case", "casefold", "fold_case"}
_ROOT_PARAMS = {
    "root",
    "root_dir",
    "root_path",
    "sandbox",
    "sandbox_root",
    "allowed_root",
    "base_dir",
    "base_path",
}


def invoke(fn, /, **provided):
    """Call ``fn`` with the subset of ``provided`` that its signature accepts."""

    signature = inspect.signature(fn)
    kwargs = {}
    missing = []
    for name, param in signature.parameters.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        value, include = _argument_for(name, provided)
        if include:
            kwargs[name] = _stringify(value)
        elif param.default is inspect.Parameter.empty:
            missing.append(name)
    if missing:
        raise TypeError(
            f"Cannot call {fn.__module__}.{fn.__name__}{signature}; "
            f"missing {missing}; provided {sorted(provided)}"
        )
    return fn(**kwargs)


def _stringify(value):
    if isinstance(value, Path):
        return str(value)
    return value


def _argument_for(name, provided):
    if name in _PATH_PARAMS and "path" in provided:
        return provided["path"], True
    if name in _OUTPUT_PARAMS and provided.get("output") is not None:
        return provided["output"], True
    if name in _TERMS_PARAMS and "terms" in provided:
        return provided["terms"], True
    if name == "term" and "terms" in provided:
        terms = provided["terms"]
        if isinstance(terms, (list, tuple)) and len(terms) == 1:
            return terms[0], True
        return terms, True
    if name in _PASSWORD_PARAMS and provided.get("password") is not None:
        return provided["password"], True
    if name in _CASE_FOLD_PARAMS and "case_insensitive" in provided:
        return bool(provided["case_insensitive"]), True
    if name == "case_sensitive" and "case_insensitive" in provided:
        return (not bool(provided["case_insensitive"])), True
    if name in _ROOT_PARAMS and provided.get("root") is not None:
        return provided["root"], True
    if name in provided:
        return provided[name], True
    return None, False


def error_type(name: str):
    modules = []
    try:
        import proofredact.errors as errors

        modules.append(errors)
    except ImportError:
        pass
    try:
        import proofredact.engine.redact as redact

        modules.append(redact)
    except ImportError:
        pass
    try:
        import proofredact.verify.scan as scan

        modules.append(scan)
    except ImportError:
        pass
    for module in modules:
        obj = getattr(module, name, None)
        if isinstance(obj, type) and issubclass(obj, BaseException):
            return obj
    return None


def as_dict(report) -> dict:
    if isinstance(report, dict):
        return report
    if hasattr(report, "to_dict") and callable(report.to_dict):
        return report.to_dict()
    raise AssertionError(f"report has no to_dict(): {report!r}")


def enum_value(value):
    if hasattr(value, "value"):
        return value.value
    return value


def verdict_of(report) -> str:
    if isinstance(report, dict):
        value = report.get("verdict")
    else:
        value = getattr(report, "verdict", None)
        if value is None:
            value = as_dict(report).get("verdict")
    value = enum_value(value)
    if not isinstance(value, str) or value not in {"pass", "fail", "partial"}:
        raise AssertionError(
            f"verdict must be the string pass, fail, or partial; got {value!r}\n"
            f"{json.dumps(as_dict(report), indent=2, default=str)}"
        )
    return value


def assert_verdict(report, expected: str) -> None:
    actual = verdict_of(report)
    if actual != expected:
        raise AssertionError(
            f"verdict {actual!r} != {expected!r}\n"
            f"{json.dumps(as_dict(report), indent=2, default=str)}"
        )


def _payloads(report, names: tuple[str, ...]) -> list:
    found = []
    for name in names:
        value = getattr(report, name, None)
        if value:
            found.append(value)
    if hasattr(report, "to_dict"):
        data = report.to_dict()
    elif isinstance(report, dict):
        data = report
    else:
        data = {}
    if isinstance(data, dict):
        for name in names:
            value = data.get(name)
            if value:
                found.append(value)
    return found


def _code_of(item):
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        value = item.get("kind", item.get("code", item.get("type", item.get("risk", item.get("id")))))
    else:
        value = getattr(item, "kind", None)
        if value is None:
            value = getattr(item, "code", None)
        if value is None:
            value = getattr(item, "type", None)
    value = enum_value(value)
    return value if isinstance(value, str) else None


def finding_kinds(report) -> set[str]:
    kinds: set[str] = set()
    for payload in _payloads(report, ("findings", "hits", "matches", "occurrences")):
        items = payload.values() if isinstance(payload, dict) else payload
        for item in items:
            code = _code_of(item)
            if code:
                kinds.add(code)
    return kinds


def risk_codes(report) -> set[str]:
    codes: set[str] = set()
    for payload in _payloads(report, ("risks", "warnings", "limitations", "caveats")):
        if isinstance(payload, dict):
            for key, value in payload.items():
                if isinstance(key, str):
                    codes.add(enum_value(key) if not isinstance(key, str) else key)
                code = _code_of(value)
                if code:
                    codes.add(code)
            continue
        for item in payload:
            code = _code_of(item)
            if code:
                codes.add(code)
    return codes


def assert_kind(report, kind: str) -> None:
    kinds = finding_kinds(report)
    if kind not in kinds:
        raise AssertionError(
            f"missing finding kind {kind!r}; saw {sorted(kinds)}\n"
            f"{json.dumps(as_dict(report), indent=2, default=str)}"
        )


def assert_risk(report, code: str) -> None:
    codes = risk_codes(report)
    blob = json.dumps(as_dict(report), default=str)
    if code not in codes and code not in blob:
        raise AssertionError(
            f"missing risk code {code!r}; saw {sorted(codes)}\n{blob}"
        )
