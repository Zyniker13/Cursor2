"""Proofredact command line.

``main(argv)`` accepts the argument vector without the program name and
returns a process status:

* 0 — inspect finished, or plan/redact/verify verdict is pass
* 1 — verdict is fail or partial
* 2 — usage error, missing file, encrypted PDF without a password,
  output path is the input path, or no usable term
"""

from __future__ import annotations

import argparse
import importlib
import inspect
import json
import sys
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


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        print(f"proofredact: error: {message}", file=sys.stderr)
        raise SystemExit(2)


def _parser() -> _Parser:
    parser = _Parser(
        prog="proofredact",
        description="Remove text from a PDF locally and prove the strings are gone.",
    )
    sub = parser.add_subparsers(dest="command", metavar="command")

    inspect_cmd = sub.add_parser("inspect", help="Describe a PDF as JSON")
    inspect_cmd.add_argument("file", metavar="FILE")
    inspect_cmd.add_argument("--password", default=None, help="Password for an encrypted PDF")
    inspect_cmd.add_argument(
        "--json",
        action="store_true",
        help="Print JSON (this command always prints JSON)",
    )

    def add_terms(cmd: _Parser, *, output: bool) -> None:
        cmd.add_argument("file", metavar="PDF")
        if output:
            cmd.add_argument("output_positional", nargs="?", metavar="OUTPUT")
        cmd.add_argument(
            "--term",
            action="append",
            default=None,
            help="Term to search for. Repeat for more than one term.",
        )
        if output:
            cmd.add_argument(
                "-o",
                "--output",
                dest="output_flag",
                default=None,
                help="Output PDF path. Required when OUTPUT is omitted.",
            )
        cmd.add_argument("--password", default=None, help="Password for an encrypted PDF")
        cmd.add_argument(
            "--case-insensitive",
            "--ignore-case",
            action="store_true",
            dest="case_insensitive",
            help="Match terms without regard to case",
        )
        cmd.add_argument(
            "--json",
            action="store_true",
            help="Print the JSON report (this is the default)",
        )

    add_terms(sub.add_parser("plan", help="Report where terms occur without writing"), output=False)
    add_terms(
        sub.add_parser("redact", help="Remove terms and write a new PDF"),
        output=True,
    )
    add_terms(sub.add_parser("verify", help="Prove whether terms are still present"), output=False)
    return parser


def _stringify(value: object) -> object:
    if isinstance(value, Path):
        return str(value)
    return value


def bind_call(fn: object, /, **provided: object) -> object:
    """Call ``fn`` using whichever parameter names that function declares."""

    if not callable(fn):
        raise TypeError(f"library entry point is not callable: {fn!r}")
    signature = inspect.signature(fn)
    kwargs: dict[str, object] = {}
    missing: list[str] = []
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
            f"Cannot call {getattr(fn, '__module__', '')}.{getattr(fn, '__name__', fn)}"
            f"{signature}; missing {missing}; provided {sorted(provided)}"
        )
    return fn(**kwargs)


def _argument_for(name: str, provided: dict[str, object]) -> tuple[object, bool]:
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
        return not bool(provided["case_insensitive"]), True
    if name in _ROOT_PARAMS and provided.get("root") is not None:
        return provided["root"], True
    if name in provided:
        return provided[name], True
    return None, False


def _find_plan():
    candidates = (
        ("proofredact.engine.plan", ("plan_pdf", "plan_redaction", "plan")),
        ("proofredact.engine.redact", ("plan_pdf", "plan_redaction", "plan")),
        ("proofredact.verify.scan", ("plan_pdf", "plan_redaction", "plan")),
    )
    for module_name, names in candidates:
        try:
            module = importlib.import_module(module_name)
        except ImportError:
            continue
        for name in names:
            fn = getattr(module, name, None)
            if callable(fn):
                return fn
    return None


def _library():
    from proofredact.engine.redact import redact_pdf
    from proofredact.verify.inspect import inspect_pdf
    from proofredact.verify.scan import verify_pdf

    return {
        "redact": redact_pdf,
        "verify": verify_pdf,
        "inspect": inspect_pdf,
        "plan": _find_plan() or verify_pdf,
    }


def _same_path(left: Path, right: Path) -> bool:
    left = left.expanduser()
    right = right.expanduser()
    try:
        if left.exists() and right.exists():
            return left.samefile(right)
    except OSError:
        pass
    return left.resolve() == right.resolve()


def _usage_error(exc: BaseException) -> bool:
    if isinstance(exc, (FileNotFoundError, IsADirectoryError, NotADirectoryError)):
        return True
    names = {type(exc).__name__.lower()}
    names.update(base.__name__.lower() for base in type(exc).__mro__)
    tokens = (
        "password",
        "encrypt",
        "samepath",
        "same_path",
        "invalidterm",
        "invalid_term",
        "emptyterm",
        "usage",
    )
    if any(token in name for name in names for token in tokens):
        return True
    try:
        import pikepdf
    except ImportError:
        pikepdf = None  # type: ignore[assignment]
    if pikepdf is not None and isinstance(exc, pikepdf.PasswordError):
        return True
    message = str(exc).lower()
    return any(
        phrase in message
        for phrase in (
            "password",
            "encrypted",
            "same path",
            "same-path",
            "empty term",
            "invalid term",
            "no term",
        )
    )


def _encryption_status(path: Path, password: str | None) -> str | None:
    """Return an error message when this password cannot open the file.

    An encrypted file whose user password is empty still counts as encrypted.
    pikepdf will open that file with no password, and ``is_encrypted`` stays true.
    """

    try:
        import pikepdf
    except ImportError:
        return None
    kwargs: dict[str, object] = {}
    if password is not None:
        kwargs["password"] = password
    try:
        pdf = pikepdf.open(path, **kwargs)
    except pikepdf.PasswordError:
        if password is None:
            return "encrypted PDF requires --password"
        return "incorrect password for encrypted PDF"
    else:
        try:
            if pdf.is_encrypted and password is None:
                return "encrypted PDF requires --password"
        finally:
            pdf.close()
    return None


def _signature_mismatch(exc: TypeError) -> bool:
    text = str(exc)
    return any(
        phrase in text
        for phrase in (
            "unexpected keyword",
            "positional argument",
            "required positional",
            "missing a required argument",
        )
    )


def _safe_message(exc: BaseException, password: str | None) -> str:
    text = str(exc) or type(exc).__name__
    if password:
        text = text.replace(password, "<password>")
    return text


def _verdict(report: object) -> str:
    if isinstance(report, dict):
        value = report.get("verdict")
    else:
        value = getattr(report, "verdict", None)
        if value is None and hasattr(report, "to_dict"):
            value = report.to_dict().get("verdict")
    if hasattr(value, "value"):
        value = value.value
    if not isinstance(value, str):
        raise RuntimeError(f"report verdict is not a string: {value!r}")
    return value.strip().lower()


def _json_ready(report: object) -> object:
    if isinstance(report, dict):
        return report
    if hasattr(report, "to_dict") and callable(report.to_dict):
        return report.to_dict()
    raise RuntimeError(f"expected a report dict or to_dict(), got {type(report).__name__}")


def _emit_json(payload: object) -> None:
    json.dump(payload, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def _redact_destination(args: argparse.Namespace) -> Path | None:
    flag = getattr(args, "output_flag", None)
    positional = getattr(args, "output_positional", None)
    if flag and positional:
        if not _same_path(Path(flag), Path(positional)) and Path(flag) != Path(positional):
            print(
                "proofredact: error: pass the output path once, either as OUTPUT or with -o",
                file=sys.stderr,
            )
            return None
    chosen = flag or positional
    if not chosen:
        print("proofredact: error: redact requires -o OUTPUT", file=sys.stderr)
        return None
    return Path(chosen)


def _terms_from(args: argparse.Namespace) -> list[str] | None:
    raw = list(args.term or [])
    if not raw or any(not str(term).strip() for term in raw):
        print(
            "proofredact: error: at least one non-empty --term is required",
            file=sys.stderr,
        )
        return None
    return [str(term) for term in raw]


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return int(code)

    if not args.command:
        print("proofredact: error: a command is required", file=sys.stderr)
        return 2

    path = Path(args.file)
    if not path.is_file():
        print(f"proofredact: error: file not found: {path}", file=sys.stderr)
        return 2

    password = getattr(args, "password", None)
    terms = None
    destination = None
    if args.command != "inspect":
        terms = _terms_from(args)
        if terms is None:
            return 2
        if args.command == "redact":
            destination = _redact_destination(args)
            if destination is None:
                return 2
            if _same_path(path, destination):
                print(
                    "proofredact: error: output path must not be the input file",
                    file=sys.stderr,
                )
                return 2
            if destination.exists() and destination.is_dir():
                print(
                    f"proofredact: error: output is a directory: {destination}",
                    file=sys.stderr,
                )
                return 2

    blocked = _encryption_status(path, password)
    if blocked:
        print(f"proofredact: error: {blocked}", file=sys.stderr)
        return 2

    try:
        api = _library()
    except ImportError as exc:
        print(f"proofredact: error: {exc}", file=sys.stderr)
        return 2

    case_insensitive = bool(getattr(args, "case_insensitive", False))
    try:
        if args.command == "inspect":
            info = api["inspect"](path, password=password)
            _emit_json(_json_ready(info))
            return 0
        if args.command == "redact":
            report = api["redact"](
                path,
                destination,
                terms,
                case_insensitive=case_insensitive,
                password=password,
            )
        else:
            report = api["verify"](
                path,
                terms,
                case_insensitive=case_insensitive,
                password=password,
                mode="plan" if args.command == "plan" else "verify",
            )
    except TypeError as exc:
        if not _signature_mismatch(exc):
            raise
        # In-progress engine builds sometimes use different parameter names.
        try:
            if args.command == "inspect":
                info = bind_call(api["inspect"], path=path, password=password)
                _emit_json(_json_ready(info))
                return 0
            report = bind_call(
                api[args.command if args.command != "plan" else "verify"],
                path=path,
                output=destination,
                terms=terms,
                password=password,
                case_insensitive=case_insensitive,
                mode="plan" if args.command == "plan" else "verify",
            )
        except Exception as exc:
            if _usage_error(exc):
                print(f"proofredact: error: {_safe_message(exc, password)}", file=sys.stderr)
                return 2
            raise
    except Exception as exc:
        if _usage_error(exc):
            print(f"proofredact: error: {_safe_message(exc, password)}", file=sys.stderr)
            return 2
        raise

    payload = _json_ready(report)
    _emit_json(payload)
    verdict = _verdict(report)
    print(f"{args.command}: {verdict}", file=sys.stderr)
    if verdict == "pass":
        return 0
    if verdict in {"fail", "partial"}:
        return 1
    print(f"proofredact: error: unknown verdict {verdict!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
