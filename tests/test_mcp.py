"""MCP tool functions.

Paths outside the tool root are rejected. A born-digital SECRET page plans
as fail, and redact then verify leaves a pass verdict without touching the
source bytes. An image-only file stays partial.
"""

from __future__ import annotations

import importlib
import json

import pytest

import pdfutil


def _tools():
    try:
        return importlib.import_module("proofredact.mcp.tools")
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        if missing == "proofredact.mcp" or missing.startswith("proofredact.mcp."):
            pytest.skip(
                f"proofredact.mcp.tools is not importable ({exc}). Skipping MCP tests."
            )
        raise


def _rejected(result_or_error) -> None:
    if isinstance(result_or_error, BaseException):
        name = type(result_or_error).__name__
        assert "Path" in name or "Unsafe" in name or "path" in str(result_or_error).lower()
        return
    assert isinstance(result_or_error, dict)
    assert result_or_error.get("ok") is False
    error = str(result_or_error.get("error", ""))
    message = str(result_or_error.get("message", ""))
    assert "UnsafePath" in error or "path" in message.lower() or "root" in message.lower()
    assert result_or_error.get("verdict") not in {"pass", "fail", "partial"}


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except Exception as exc:  # rejection may be raised or returned
        return exc


def test_path_outside_root_is_rejected(tmp_path):
    tools = _tools()
    root = tmp_path / "root"
    root.mkdir()
    outside = pdfutil.write_simple(tmp_path / "outside.pdf")

    _rejected(_call(tools.plan_redaction, str(outside), ["SECRET"], root=str(root)))
    _rejected(
        _call(tools.plan_redaction, "../outside.pdf", ["SECRET"], root=str(root))
    )
    escaped = root / ".." / outside.name
    _rejected(_call(tools.plan_redaction, str(escaped), ["SECRET"], root=str(root)))


def test_plan_fail_then_redact_and_verify_pass(tmp_path):
    tools = _tools()
    root = tmp_path / "root"
    root.mkdir()
    source = pdfutil.write_simple(root / "simple.pdf")
    output = root / "simple.redacted.pdf"
    before = source.read_bytes()

    planned = tools.plan_redaction(str(source), ["SECRET"], root=str(root))
    assert planned["ok"] is True
    assert planned["verdict"] == "fail"
    assert source.read_bytes() == before

    same = tools.redact_pdf(str(source), ["SECRET"], str(source), root=str(root))
    assert same["ok"] is False
    assert same["error"] == "SamePathError"
    assert source.read_bytes() == before

    redacted = tools.redact_pdf(str(source), ["SECRET"], str(output), root=str(root))
    assert source.read_bytes() == before
    assert output.is_file()
    assert redacted["ok"] is True
    assert redacted["verdict"] == "pass"
    checked = tools.verify_pdf(str(output), ["SECRET"], root=str(root))
    assert checked["ok"] is True
    assert checked["verdict"] == "pass"
    assert b"SECRET" not in output.read_bytes()
    assert source.read_bytes() == before


def test_image_only_is_partial(tmp_path):
    tools = _tools()
    root = tmp_path / "root"
    root.mkdir()
    source = pdfutil.write_image_only(root / "image.pdf")
    result = tools.verify_pdf(str(source), ["SECRET"], root=str(root))
    assert result["ok"] is True
    assert result["verdict"] == "partial"
    assert result["verdict"] != "pass"
    assert "images_not_ocr" in json.dumps(result)
