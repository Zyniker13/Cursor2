"""Blank PDF strings outside content streams and drop dirty attachments.

Content-stream operators are handled separately. This pass clears document
info, XMP text, annotation and outline strings, form values, structure
text, JavaScript, and embedded files. It also records images, Type3 fonts,
and filters that cannot be decoded.
"""

from __future__ import annotations

from proofredact.engine.pdfutil import (
    bytes_contain,
    classify_path,
    contains_term,
    is_dictionary,
    is_pdf_string,
    is_stream,
    iter_filters,
    name_of,
    object_number,
    path_detail,
    read_stream,
    string_text,
    terms_in,
    type_code,
    unknown_filters,
    visit_objects,
)
from proofredact.engine.report import RiskLog
from proofredact.models import Finding, MatchKind

import pikepdf
from pikepdf import ObjectType

# Text-bearing stream keys. Page /Contents is intentionally absent: those
# streams are rewritten from parsed operators, not destroyed here.
_TEXT_STREAM_KEYS = frozenset({"/JS", "/V", "/DV", "/RC"})

_EMPTY_XMP = (
    b'<?xpacket begin="\xef\xbb\xbf" id="W5M0MpCehiHzreSzNTczkc9d"?>\n'
    b'<x:xmpmeta xmlns:x="adobe:ns:meta/" x:xmptk="pikepdf">\n'
    b' <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">\n'
    b" </rdf:RDF>\n"
    b"</x:xmpmeta>\n"
    b'<?xpacket end="w"?>\n'
)


def _encoded_forms(term: str) -> list[bytes]:
    forms = [
        term.encode("utf-8"),
        term.encode("utf-16-be"),
        term.encode("utf-16-le"),
        b"\xfe\xff" + term.encode("utf-16-be"),
    ]
    try:
        forms.append(term.encode("latin-1"))
    except UnicodeEncodeError:
        pass
    return [form for form in forms if form]


def _strip_term_bytes(data: bytes, terms: list[str], case_insensitive: bool) -> bytes:
    variants: list[str] = []
    for term in terms:
        variants.append(term)
        if case_insensitive:
            variants.extend((term.casefold(), term.lower(), term.upper()))
    for variant in variants:
        for encoded in _encoded_forms(variant):
            data = data.replace(encoded, b"")
    return data


def _xpacket_wrappers(data: bytes) -> tuple[bytes, bytes]:
    begin = b""
    end = b""
    if data.startswith(b"<?xpacket"):
        newline = data.find(b"\n")
        if newline != -1:
            begin = data[: newline + 1]
    marker = data.rfind(b"<?xpacket end")
    if marker != -1:
        end = data[marker:]
        if not end.startswith(b"\n"):
            end = b"\n" + end
        if not end.endswith(b"\n"):
            end += b"\n"
    return begin, end


def _redact_xml(data: bytes, terms: list[str], case_insensitive: bool) -> bytes | None:
    try:
        from lxml import etree
    except ImportError:
        return None
    try:
        parser = etree.XMLParser(recover=True, remove_blank_text=False)
        root = etree.fromstring(data, parser)
    except etree.XMLSyntaxError:
        return None
    for element in root.iter():
        if element.text and contains_term(element.text, terms, case_insensitive):
            element.text = ""
        if element.tail and contains_term(element.tail, terms, case_insensitive):
            element.tail = ""
        for attr, value in list(element.attrib.items()):
            if isinstance(value, str) and contains_term(value, terms, case_insensitive):
                element.attrib[attr] = ""
    body = etree.tostring(root, xml_declaration=False, encoding="utf-8")
    body = _strip_term_bytes(body, terms, case_insensitive)
    if b"<?xpacket" in data[:64] or data.lstrip().startswith(b"<?xpacket"):
        begin, end = _xpacket_wrappers(data)
        return begin + body + end
    return body


def scrub_xmp(
    pdf: pikepdf.Pdf,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> None:
    meta = pdf.Root.get("/Metadata")
    if not is_stream(meta):
        return
    data = read_stream(meta)
    if data is None:
        risks.add("unknown_stream_filter", "XMP metadata stream could not be decoded")
        return
    if not bytes_contain(data, terms, case_insensitive):
        return
    cleaned = _redact_xml(data, terms, case_insensitive)
    if cleaned is None or bytes_contain(cleaned, terms, case_insensitive):
        risks.add("parse_error", "XMP metadata was replaced with an empty packet")
        cleaned = _EMPTY_XMP
    try:
        meta.write(cleaned)  # type: ignore[attr-defined]
    except pikepdf.PdfError:
        risks.add("parse_error", "XMP metadata stream could not be rewritten")


def remove_attachments(
    pdf: pikepdf.Pdf,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> None:
    try:
        names = list(pdf.attachments)
    except (pikepdf.PdfError, RuntimeError, TypeError, ValueError):
        risks.add("parse_error", "embedded file tree could not be read")
        return
    for name in names:
        try:
            spec = pdf.attachments[name]
        except (pikepdf.PdfError, RuntimeError, TypeError, ValueError, KeyError):
            risks.add("parse_error", "embedded file entry could not be read")
            continue
        matched = contains_term(str(name), terms, case_insensitive)
        for attr in ("filename", "description"):
            try:
                value = getattr(spec, attr)
            except (pikepdf.PdfError, RuntimeError, TypeError, ValueError, AttributeError):
                value = ""
            if isinstance(value, str) and contains_term(value, terms, case_insensitive):
                matched = True
        try:
            data = spec.get_file().read_bytes()
        except pikepdf.PdfError:
            risks.add("unknown_stream_filter", "embedded file could not be decoded")
            data = None
        except (RuntimeError, TypeError, ValueError, AttributeError):
            risks.add("parse_error", "embedded file could not be read")
            data = None
        if data is not None and bytes_contain(data, terms, case_insensitive):
            matched = True
        if not matched:
            continue
        try:
            del pdf.attachments[name]
        except (pikepdf.PdfError, RuntimeError, TypeError, ValueError, KeyError):
            risks.add("parse_error", "embedded file could not be removed")


def note_structure(obj: object, risks: RiskLog) -> None:
    code = type_code(obj)
    if code == ObjectType.dictionary and name_of(obj.get("/Type")) == "/Font":  # type: ignore[attr-defined]
        if name_of(obj.get("/Subtype")) == "/Type3":  # type: ignore[attr-defined]
            risks.add(
                "type3_font",
                f"Type3 font object {object_number(obj) or '?'}",
            )
    if code != ObjectType.stream:
        return
    if name_of(obj.get("/Subtype")) == "/Image":  # type: ignore[attr-defined]
        risks.add(
            "images_not_ocr",
            f"image object {object_number(obj) or '?'}",
        )
    bad = unknown_filters(obj)  # type: ignore[arg-type]
    if bad:
        risks.add(
            "unknown_stream_filter",
            f"object {object_number(obj) or '?'} filter {bad[0]}",
        )


def _blank_stream(stream: pikepdf.Object, replacement: bytes, risks: RiskLog, label: str) -> None:
    try:
        stream.write(replacement)
    except pikepdf.PdfError:
        risks.add("parse_error", label)


def _maybe_blank_stream(
    obj: object,
    path: tuple[str, ...],
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> None:
    if not is_stream(obj):
        return
    key = path[-1] if path else ""
    typ = name_of(obj.get("/Type"))  # type: ignore[attr-defined]
    subtype = name_of(obj.get("/Subtype"))  # type: ignore[attr-defined]
    text_stream = key in _TEXT_STREAM_KEYS or typ == "/EmbeddedFile" or subtype == "/XML"
    metadata = typ == "/Metadata" or subtype == "/XML" or key == "/Metadata"
    if not text_stream and not metadata:
        return
    data = read_stream(obj)  # type: ignore[arg-type]
    if data is None:
        risks.add("unknown_stream_filter", "text stream could not be decoded")
        return
    if not bytes_contain(data, terms, case_insensitive):
        return
    if metadata:
        _blank_stream(obj, _EMPTY_XMP, risks, "metadata stream could not be cleared")  # type: ignore[arg-type]
    elif typ == "/EmbeddedFile":
        _blank_stream(obj, b"", risks, "embedded file stream could not be cleared")  # type: ignore[arg-type]
    else:
        _blank_stream(obj, b" ", risks, "text stream could not be cleared")  # type: ignore[arg-type]


def scrub_objects(
    pdf: pikepdf.Pdf,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> None:
    def visitor(obj, path, parent, key) -> None:
        note_structure(obj, risks)
        if is_pdf_string(obj) and parent is not None and key is not None:
            if contains_term(string_text(obj), terms, case_insensitive):
                parent[key] = pikepdf.String("")
            return
        _maybe_blank_stream(obj, path, terms, case_insensitive, risks)

    visit_objects(pdf, visitor)


def _record(
    findings: list[Finding],
    kind: MatchKind,
    text: str,
    terms: list[str],
    case_insensitive: bool,
    path: tuple[str, ...],
    obj: object,
    detail: str,
) -> None:
    number = object_number(obj if is_dictionary(obj) or is_stream(obj) else None)
    for term in terms_in(text, terms, case_insensitive):
        findings.append(
            Finding(
                kind=kind,
                term=term,
                page=None,
                object_id=number,
                detail=detail,
            )
        )


def collect_object_findings(
    pdf: pikepdf.Pdf,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> list[Finding]:
    """Read-only scan of strings, metadata, attachments, and JavaScript."""

    findings: list[Finding] = []

    def visitor(obj, path, parent, key) -> None:
        note_structure(obj, risks)
        if is_pdf_string(obj):
            text = string_text(obj)
            if contains_term(text, terms, case_insensitive):
                container = parent if parent is not None else obj
                _record(
                    findings,
                    classify_path(path),
                    text,
                    terms,
                    case_insensitive,
                    path,
                    container,
                    path_detail(path),
                )
            return
        if not is_stream(obj):
            return
        key_name = path[-1] if path else ""
        typ = name_of(obj.get("/Type"))
        subtype = name_of(obj.get("/Subtype"))
        interesting = (
            key_name in _TEXT_STREAM_KEYS
            or typ in {"/EmbeddedFile", "/Metadata"}
            or subtype == "/XML"
            or key_name == "/Metadata"
        )
        if not interesting:
            return
        data = read_stream(obj)
        if data is None:
            risks.add("unknown_stream_filter", "text stream could not be decoded")
            return
        if not bytes_contain(data, terms, case_insensitive):
            return
        if typ == "/Metadata" or subtype == "/XML" or key_name == "/Metadata":
            kind = MatchKind.XMP
            detail = "metadata stream"
        elif key_name == "/JS":
            kind = MatchKind.JAVASCRIPT
            detail = "JavaScript stream"
        elif typ == "/EmbeddedFile":
            kind = MatchKind.EMBEDDED_FILE
            detail = "embedded file stream"
        else:
            kind = classify_path(path)
            detail = path_detail(path)
        decoded = data.decode("latin-1")
        _record(findings, kind, decoded, terms, case_insensitive, path, obj, detail)

    visit_objects(pdf, visitor)
    _attachment_findings(pdf, terms, case_insensitive, risks, findings)
    return findings


def _attachment_findings(
    pdf: pikepdf.Pdf,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
    findings: list[Finding],
) -> None:
    try:
        names = list(pdf.attachments)
    except (pikepdf.PdfError, RuntimeError, TypeError, ValueError):
        risks.add("parse_error", "embedded file tree could not be read")
        return
    for name in names:
        try:
            spec = pdf.attachments[name]
            data = spec.get_file().read_bytes()
        except pikepdf.PdfError:
            risks.add("unknown_stream_filter", "embedded file could not be decoded")
            continue
        except (RuntimeError, TypeError, ValueError, KeyError, AttributeError):
            risks.add("parse_error", "embedded file could not be read")
            continue
        label = str(name)
        if contains_term(label, terms, case_insensitive) or bytes_contain(
            data, terms, case_insensitive
        ):
            for term in terms:
                if contains_term(label, [term], case_insensitive) or bytes_contain(
                    data, [term], case_insensitive
                ):
                    findings.append(
                        Finding(
                            kind=MatchKind.EMBEDDED_FILE,
                            term=term,
                            page=None,
                            object_id=object_number(getattr(spec, "obj", None)),
                            detail="embedded file",
                        )
                    )
