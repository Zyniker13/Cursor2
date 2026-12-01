"""CLI exit codes and JSON reports. Stdout is the report; a summary may go to stderr."""

from __future__ import annotations

import json

import pdfutil
from proofredact.cli.main import main

TERM = "SECRET"


def _json_stdout(capsys) -> tuple[dict, str]:
    captured = capsys.readouterr()
    text = captured.out.strip()
    assert text, f"expected JSON on stdout; stderr={captured.err!r}"
    assert text.startswith("{")
    assert "\n" in captured.out
    return json.loads(text), captured.err


def test_verify_hostile_overlay_exits_1(tmp_path, capsys):
    source = pdfutil.write_overlay(tmp_path / "overlay.pdf")
    code = main(["verify", str(source), "--term", TERM])
    payload, _err = _json_stdout(capsys)
    assert code == 1
    assert payload["verdict"] == "fail"


def test_redact_born_digital_exits_0(tmp_path, capsys):
    source = pdfutil.write_simple(tmp_path / "simple.pdf")
    output = tmp_path / "simple.redacted.pdf"
    before = pdfutil.digest(source)
    code = main(["redact", str(source), "--term", TERM, "-o", str(output), "--json"])
    payload, _err = _json_stdout(capsys)
    assert code == 0
    assert payload["verdict"] == "pass"
    assert pdfutil.digest(source) == before
    assert b"SECRET" not in output.read_bytes()
    assert pdfutil.count_eof(output) == 1

    code = main(["verify", str(output), "--term", TERM])
    verified, _err = _json_stdout(capsys)
    assert code == 0
    assert verified["verdict"] == "pass"


def test_plan_reports_fail_and_inspect_returns_json(tmp_path, capsys):
    source = pdfutil.write_simple(tmp_path / "simple.pdf")
    code = main(["plan", str(source), "--term", TERM, "--term", "other"])
    payload, err = _json_stdout(capsys)
    assert code == 1
    assert payload["verdict"] == "fail"
    assert payload["mode"] == "plan"
    assert "plan:" in err
    assert TERM not in err

    code = main(["inspect", str(source)])
    info, _err = _json_stdout(capsys)
    assert code == 0
    assert isinstance(info, dict)
    assert info["pages"] == 1
    assert info["encrypted"] is False
    assert len(info["sha256"]) == 64


def test_case_fold_flag_and_positional_output(tmp_path, capsys):
    source = pdfutil.write_simple(tmp_path / "simple.pdf")
    code = main(["verify", str(source), "--term", "secret"])
    payload, _err = _json_stdout(capsys)
    assert code == 0
    assert payload["verdict"] == "pass"

    code = main(["verify", "--ignore-case", "--term", "secret", str(source)])
    payload, err = _json_stdout(capsys)
    assert code == 1
    assert payload["verdict"] == "fail"
    assert "secret" not in err

    output = tmp_path / "positional.pdf"
    before = pdfutil.digest(source)
    code = main(["redact", "--term", TERM, str(source), str(output)])
    payload, _err = _json_stdout(capsys)
    assert code == 0
    assert payload["verdict"] == "pass"
    assert pdfutil.digest(source) == before
    assert b"SECRET" not in output.read_bytes()


def test_image_partial_exits_1(tmp_path, capsys):
    source = pdfutil.write_image_only(tmp_path / "image.pdf")
    code = main(["verify", str(source), "--term", TERM, "--case-insensitive"])
    payload, _err = _json_stdout(capsys)
    assert code == 1
    assert payload["verdict"] == "partial"


def test_usage_errors_exit_2_without_writing(tmp_path, capsys):
    source = pdfutil.write_simple(tmp_path / "simple.pdf")
    before = source.read_bytes()
    output = tmp_path / "out.pdf"
    missing = tmp_path / "missing.pdf"

    assert main([]) == 2
    assert main(["not-a-command"]) == 2
    assert main(["redact", str(source), "--term", TERM]) == 2
    assert main(["verify", str(missing), "--term", TERM]) == 2
    assert main(["redact", str(source), "--term", TERM, "-o", str(source)]) == 2
    assert main(["plan", str(source)]) == 2
    assert main(["verify", str(source), "--term", ""]) == 2
    assert not output.exists()
    assert source.read_bytes() == before
    capsys.readouterr()


def test_encrypted_without_password_exits_2(tmp_path, capsys):
    source = pdfutil.write_encrypted(tmp_path / "encrypted.pdf", password="correct-horse")
    before = source.read_bytes()
    output = tmp_path / "out.pdf"
    assert main(["inspect", str(source)]) == 2
    assert main(["plan", str(source), "--term", TERM]) == 2
    assert main(["verify", str(source), "--term", TERM]) == 2
    assert main(["redact", str(source), "--term", TERM, "-o", str(output)]) == 2
    assert not output.exists()
    assert source.read_bytes() == before

    code = main(["verify", str(source), "--term", TERM, "--password", "correct-horse"])
    payload, err = _json_stdout(capsys)
    assert code == 1
    assert payload["verdict"] == "fail"
    assert "correct-horse" not in payload and "correct-horse" not in err
    assert "correct-horse" not in json.dumps(payload)
    assert source.read_bytes() == before
