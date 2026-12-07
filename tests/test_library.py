"""Library guarantees for Proofredact.

A black rectangle is not redaction. ``pass`` means the targeted strings are
gone and no blocking risk remains. ``partial`` is not a clean result.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import pdfutil
from harness import assert_verdict, enum_value, verdict_of
from proofredact.cli.main import main
from proofredact.engine.redact import redact_pdf
from proofredact.errors import EncryptedPdfError, InvalidTermsError, SamePathError
from proofredact.verify.scan import verify_pdf

TERM = "SECRET"


def _kinds(report) -> set[str]:
    return {str(enum_value(finding.kind)) for finding in report.findings}


def _risks(report) -> set[str]:
    return {str(enum_value(risk.code)) for risk in report.risks}


def _assert_rewrite(source: Path, output: Path, report, before: str, *, verdict: str = "pass") -> None:
    assert pdfutil.digest(source) == before
    assert output.resolve() != source.resolve()
    assert report.input_sha256 == before
    assert report.output_sha256 == pdfutil.digest(output)
    assert enum_value(report.mode) == "redact"
    assert enum_value(report.rewrite) == "full"
    assert_verdict(report, verdict)
    assert pdfutil.count_eof(output) == 1
    assert output.read_bytes().rstrip().endswith(b"%%EOF")


def test_content_stream_literal_is_removed_by_full_rewrite(tmp_path):
    source = pdfutil.write_simple(tmp_path / "simple.pdf")
    raw = source.read_bytes()
    assert b"SECRET" in raw
    assert b"/Subtype /Image" not in raw
    assert not pdfutil.has_image(source)
    assert pdfutil.reconstruct_document(source) == "SECRET"
    before = pdfutil.digest(source)

    scanned = verify_pdf(source, [TERM])
    assert_verdict(scanned, "fail")
    assert "content_stream" in _kinds(scanned)
    assert any(finding.page == 1 for finding in scanned.findings)
    assert scanned.input_sha256 == before
    assert scanned.output_sha256 is None
    assert enum_value(scanned.mode) == "verify"
    assert scanned.rewrite is None
    assert pdfutil.digest(source) == before

    planned = verify_pdf(source, [TERM], mode="plan")
    assert_verdict(planned, "fail")
    assert enum_value(planned.mode) == "plan"

    output = tmp_path / "simple.redacted.pdf"
    report = redact_pdf(source, output, [TERM])
    _assert_rewrite(source, output, report, before)
    assert b"SECRET" not in output.read_bytes()
    assert "SECRET" not in pdfutil.reconstruct_document(output)
    pdfutil.assert_term_absent(output)
    assert_verdict(verify_pdf(output, [TERM]), "pass")


def test_split_tj_characters_are_reconstructed_and_removed(tmp_path):
    source = pdfutil.write_split_tj(tmp_path / "split.pdf")
    streams = pdfutil.content_stream_bytes(source)
    assert streams
    assert all(b"SECRET" not in stream for stream in streams)
    assert b"SECRET" not in source.read_bytes()
    assert pdfutil.reconstruct_document(source) == "SECRET"
    before = pdfutil.digest(source)

    assert_verdict(verify_pdf(source, [TERM]), "fail")
    assert pdfutil.digest(source) == before

    output = tmp_path / "split.redacted.pdf"
    report = redact_pdf(source, output, [TERM])
    _assert_rewrite(source, output, report, before)
    assert pdfutil.text_operands(output) == [] or set(pdfutil.text_operands(output)) <= {""}
    assert "SECRET" not in pdfutil.reconstruct_document(output)
    assert b"SECRET" not in output.read_bytes()
    pdfutil.assert_term_absent(output)
    assert_verdict(verify_pdf(output, [TERM]), "pass")


def test_split_tj_chunks_are_reconstructed_and_removed(tmp_path):
    source = pdfutil.write_split_tj_chunks(tmp_path / "chunks.pdf")
    stream = pdfutil.content_stream_bytes(source)[0]
    assert b"SECRET" not in stream
    assert pdfutil.text_operands(source) == ["SEC", "RET"]
    assert pdfutil.reconstruct_document(source) == "SECRET"
    before = pdfutil.digest(source)

    assert_verdict(verify_pdf(source, [TERM]), "fail")
    output = tmp_path / "chunks.redacted.pdf"
    report = redact_pdf(source, output, [TERM])
    _assert_rewrite(source, output, report, before)
    assert all(operand == "" for operand in pdfutil.text_operands(output))
    assert "SECRET" not in pdfutil.reconstruct_document(output)
    assert_verdict(verify_pdf(output, [TERM]), "pass")


def test_hex_string_operand_is_found_and_removed(tmp_path):
    source = pdfutil.write_hex_text(tmp_path / "hex.pdf")
    raw = source.read_bytes()
    assert b"SECRET" not in raw
    assert b"534543524554" in raw
    assert pdfutil.reconstruct_document(source) == "SECRET"
    before = pdfutil.digest(source)

    assert_verdict(verify_pdf(source, [TERM]), "fail")
    output = tmp_path / "hex.redacted.pdf"
    report = redact_pdf(source, output, [TERM])
    _assert_rewrite(source, output, report, before)
    rewritten = output.read_bytes()
    assert b"SECRET" not in rewritten
    assert b"534543524554" not in rewritten.lower()
    assert "SECRET" not in pdfutil.reconstruct_document(output)
    pdfutil.assert_term_absent(output)
    assert_verdict(verify_pdf(output, [TERM]), "pass")


def test_metadata_annotation_outline_and_embedded_file(tmp_path):
    source = pdfutil.write_surfaces(tmp_path / "surfaces.pdf")
    before = pdfutil.digest(source)
    found = pdfutil.located_terms(source)
    for surface in ("docinfo", "annotation", "outline", "embedded-file"):
        assert surface in found, found
    assert "page-text" not in found
    assert "hello" in pdfutil.reconstruct_document(source)

    report = verify_pdf(source, [TERM])
    assert_verdict(report, "fail")
    assert {"metadata", "annotation", "outline", "embedded_file"} <= _kinds(report)
    assert pdfutil.digest(source) == before

    output = tmp_path / "surfaces.redacted.pdf"
    redacted = redact_pdf(source, output, [TERM])
    _assert_rewrite(source, output, redacted, before)
    assert pdfutil.located_terms(output) == {}
    assert "hello" in pdfutil.reconstruct_document(output)
    for surface in ("docinfo", "annotation", "outline", "embedded-file", "page-text"):
        values = pdfutil.surfaces(output)[surface]
        assert all("SECRET" not in value for value in values), (surface, values)
    assert_verdict(verify_pdf(output, [TERM]), "pass")


def test_annotation_outline_and_embedded_file_are_separate_findings(tmp_path):
    cases = (
        (pdfutil.write_annotation, "annotation"),
        (pdfutil.write_outline, "outline"),
        (pdfutil.write_embedded, "embedded_file"),
    )
    for builder, kind in cases:
        source = builder(tmp_path / f"{kind}.pdf")
        before = pdfutil.digest(source)
        report = verify_pdf(source, [TERM])
        assert_verdict(report, "fail")
        assert kind in _kinds(report), report.to_dict()
        output = tmp_path / f"{kind}.redacted.pdf"
        redacted = redact_pdf(source, output, [TERM])
        _assert_rewrite(source, output, redacted, before)
        assert "hello" in pdfutil.reconstruct_document(output)
        assert_verdict(verify_pdf(output, [TERM]), "pass")
        pdfutil.assert_term_absent(output)


def test_black_rectangle_overlay_is_not_redaction(tmp_path):
    source = pdfutil.write_overlay(tmp_path / "overlay.pdf")
    import pikepdf

    operators = []
    with pikepdf.open(source) as pdf:
        for instruction in pikepdf.parse_content_stream(pdf.pages[0]):
            operators.append(str(instruction.operator))
    assert "re" in operators
    assert "f" in operators
    assert "SECRET" in pdfutil.reconstruct_document(source)
    assert b"SECRET" in source.read_bytes()

    report = verify_pdf(source, [TERM])
    assert_verdict(report, "fail")
    assert verdict_of(report) != "pass"
    assert verdict_of(report) != "partial"
    assert "content_stream" in _kinds(report)


def test_overlay_text_can_be_removed(tmp_path):
    source = pdfutil.write_overlay(tmp_path / "overlay.pdf")
    before = pdfutil.digest(source)
    output = tmp_path / "overlay.redacted.pdf"
    report = redact_pdf(source, output, [TERM])
    _assert_rewrite(source, output, report, before)
    assert "SECRET" not in pdfutil.reconstruct_document(output)
    assert_verdict(verify_pdf(output, [TERM]), "pass")


def test_image_only_pdf_is_partial_not_pass(tmp_path):
    source = pdfutil.write_image_only(tmp_path / "image.pdf")
    assert pdfutil.has_image(source)
    assert b"SECRET" not in source.read_bytes()
    assert "SECRET" not in pdfutil.reconstruct_document(source)
    import pikepdf

    operators = set()
    with pikepdf.open(source) as pdf:
        for instruction in pikepdf.parse_content_stream(pdf.pages[0]):
            operators.add(str(instruction.operator))
    assert operators.isdisjoint({"Tj", "TJ", "'", '"'})

    report = verify_pdf(source, [TERM])
    assert_verdict(report, "partial")
    assert verdict_of(report) != "pass"
    assert report.findings == []
    assert "images_not_ocr" in _risks(report)

    before = pdfutil.digest(source)
    output = tmp_path / "image.redacted.pdf"
    redacted = redact_pdf(source, output, [TERM])
    assert pdfutil.digest(source) == before
    assert redacted.input_sha256 == before
    assert enum_value(redacted.rewrite) == "full"
    assert pdfutil.count_eof(output) == 1
    assert_verdict(redacted, "partial")
    assert "images_not_ocr" in _risks(redacted)
    assert_verdict(verify_pdf(output, [TERM]), "partial")


def test_incremental_revision_still_contains_the_term(tmp_path):
    source = pdfutil.write_incremental(tmp_path / "incremental.pdf")
    raw = source.read_bytes()
    assert raw.count(b"%%EOF") == 2
    assert b"SECRET" in raw
    assert pdfutil.reconstruct_document(source) == "hello"
    before = pdfutil.digest(source)

    report = verify_pdf(source, [TERM])
    assert_verdict(report, "fail")
    assert _kinds(report) & {"raw_bytes", "content_stream"}
    assert "incremental_revisions" in _risks(report)
    assert pdfutil.digest(source) == before

    output = tmp_path / "incremental.redacted.pdf"
    redacted = redact_pdf(source, output, [TERM])
    _assert_rewrite(source, output, redacted, before)
    assert b"SECRET" not in output.read_bytes()
    assert_verdict(verify_pdf(output, [TERM]), "pass")


def test_same_path_redaction_does_not_change_bytes(tmp_path):
    source = pdfutil.write_simple(tmp_path / "same.pdf")
    before = source.read_bytes()
    with pytest.raises(SamePathError):
        redact_pdf(source, source, [TERM])
    link = tmp_path / "link.pdf"
    link.symlink_to(source)
    with pytest.raises(SamePathError):
        redact_pdf(source, link, [TERM])
    assert source.read_bytes() == before
    code = main(["redact", str(source), "--term", TERM, "-o", str(source)])
    assert code == 2
    assert source.read_bytes() == before


def test_empty_terms_are_rejected(tmp_path):
    source = pdfutil.write_simple(tmp_path / "terms.pdf")
    before = source.read_bytes()
    output = tmp_path / "out.pdf"
    with pytest.raises(InvalidTermsError):
        verify_pdf(source, [])
    with pytest.raises(InvalidTermsError):
        verify_pdf(source, [""])
    with pytest.raises(InvalidTermsError):
        verify_pdf(source, "SECRET")  # type: ignore[arg-type]
    with pytest.raises(InvalidTermsError):
        redact_pdf(source, output, [])
    assert not output.exists()
    codes = [
        main(["plan", str(source)]),
        main(["verify", str(source)]),
        main(["redact", str(source), "-o", str(output)]),
        main(["verify", str(source), "--term", ""]),
        main(["plan", str(source), "--term", "   "]),
    ]
    assert codes == [2, 2, 2, 2, 2]
    assert not output.exists()
    assert source.read_bytes() == before


def test_encrypted_without_password_is_refused(tmp_path):
    source = pdfutil.write_encrypted(tmp_path / "encrypted.pdf", password="correct-horse")
    before = source.read_bytes()
    output = tmp_path / "out.pdf"
    with pytest.raises(EncryptedPdfError):
        verify_pdf(source, [TERM])
    with pytest.raises(EncryptedPdfError):
        redact_pdf(source, output, [TERM])
    assert not output.exists()
    assert source.read_bytes() == before
    report = verify_pdf(source, [TERM], password="correct-horse")
    assert_verdict(report, "fail")
    assert "correct-horse" not in json.dumps(report.to_dict())


def test_case_sensitive_by_default(tmp_path):
    source = pdfutil.write_simple(tmp_path / "case.pdf")
    assert_verdict(verify_pdf(source, ["secret"]), "pass")
    assert_verdict(verify_pdf(source, ["secret"], case_insensitive=True), "fail")


def test_utf16be_bom_string_is_found_and_removed(tmp_path):
    source = pdfutil.write_utf16(tmp_path / "utf16.pdf")
    raw = source.read_bytes()
    assert b"SECRET" not in raw
    assert b"feff" in raw.lower()
    found = pdfutil.located_terms(source)
    assert "docinfo" in found
    assert "annotation" in found
    assert "page-text" not in found
    assert "hello" in pdfutil.reconstruct_document(source)
    before = pdfutil.digest(source)

    report = verify_pdf(source, [TERM])
    assert_verdict(report, "fail")
    assert "metadata" in _kinds(report)

    output = tmp_path / "utf16.redacted.pdf"
    redacted = redact_pdf(source, output, [TERM])
    _assert_rewrite(source, output, redacted, before)
    assert pdfutil.located_terms(output) == {}
    assert b"SECRET" not in output.read_bytes()
    assert "SECRET".encode("utf-16-be") not in output.read_bytes()
    assert "hello" in pdfutil.reconstruct_document(output)
    assert_verdict(verify_pdf(output, [TERM]), "pass")


def test_utf16be_without_bom_is_found_and_removed(tmp_path):
    source = pdfutil.write_utf16_no_bom(tmp_path / "utf16-nobom.pdf")
    assert b"SECRET" not in source.read_bytes()
    assert "docinfo" in pdfutil.located_terms(source)
    before = pdfutil.digest(source)
    report = verify_pdf(source, [TERM])
    assert_verdict(report, "fail")
    assert "metadata" in _kinds(report)
    output = tmp_path / "utf16-nobom.redacted.pdf"
    redacted = redact_pdf(source, output, [TERM])
    _assert_rewrite(source, output, redacted, before)
    assert pdfutil.located_terms(output) == {}
    assert_verdict(verify_pdf(output, [TERM]), "pass")


def test_report_to_dict_verdicts_are_json_strings(tmp_path):
    secret = pdfutil.write_simple(tmp_path / "secret.pdf")
    clean = pdfutil.write_clean(tmp_path / "clean.pdf")
    image = pdfutil.write_image_only(tmp_path / "image.pdf")
    assert not pdfutil.has_image(clean)
    assert b"/Image" not in clean.read_bytes()

    reports = {
        "fail": verify_pdf(secret, [TERM]),
        "pass": verify_pdf(clean, [TERM]),
        "partial": verify_pdf(image, [TERM]),
    }
    for expected, report in reports.items():
        assert_verdict(report, expected)
        payload = report.to_dict()
        decoded = json.loads(json.dumps(payload))
        assert decoded["verdict"] == expected
        assert isinstance(decoded["verdict"], str)
        assert decoded["verdict"] in {"pass", "fail", "partial"}

    output = tmp_path / "secret.redacted.pdf"
    redacted = redact_pdf(secret, output, [TERM])
    payload = redacted.to_dict()
    assert json.loads(json.dumps(payload))["verdict"] == "pass"


def test_verifier_does_not_import_the_engine():
    root = Path(__file__).resolve().parents[1] / "src" / "proofredact" / "verify"
    sources = list(root.rglob("*.py"))
    assert sources, "verifier package is missing"
    for path in sources:
        for line in path.read_text().splitlines():
            code = line.split("#", 1)[0]
            assert "proofredact.engine" not in code
            assert "import engine" not in code
