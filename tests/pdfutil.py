"""Small PDFs generated in-process for Proofredact tests.

Fixtures are born-digital and uncompressed so a byte search can see the
difference between text that is really gone and text that is only covered
by paint. Nothing here is a checked-in binary.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pikepdf

PAGE = (612, 792)
NEEDLE = "SECRET"


def digest(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save_pdf(pdf: pikepdf.Pdf, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pdf.save(
        path,
        compress_streams=False,
        normalize_content=False,
        deterministic_id=True,
    )
    pdf.close()
    return path


def _document() -> tuple[pikepdf.Pdf, pikepdf.Page]:
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=PAGE)
    return pdf, page


def _install_helvetica(pdf: pikepdf.Pdf, page: pikepdf.Page) -> None:
    font = pikepdf.Dictionary(
        Type=pikepdf.Name.Font,
        Subtype=pikepdf.Name.Type1,
        BaseFont=pikepdf.Name.Helvetica,
    )
    resources = pikepdf.Dictionary(page.get("/Resources") or {})
    resources["/Font"] = pikepdf.Dictionary(F1=pdf.make_indirect(font))
    page.Resources = resources


def _set_content(pdf: pikepdf.Pdf, page: pikepdf.Page, content: bytes) -> None:
    page.Contents = pdf.make_stream(content)


def write_simple(path: Path) -> Path:
    """One Helvetica text showing operator with the contiguous literal SECRET."""

    pdf, page = _document()
    _install_helvetica(pdf, page)
    _set_content(pdf, page, b"BT /F1 12 Tf 72 720 Td (SECRET) Tj ET")
    return save_pdf(pdf, path)


def write_split_tj(path: Path) -> Path:
    """SECRET split across a TJ array so the stream lacks the contiguous bytes."""

    return _write_text(
        path,
        b"BT /F1 12 Tf 72 720 Td [(S) 40 (E) 40 (C) 40 (R) 40 (E) 40 (T)] TJ ET",
    )


def write_split_tj_chunks(path: Path) -> Path:
    """The same word split into two chunks, still not contiguous in the stream."""

    return _write_text(path, b"BT /F1 12 Tf 72 720 Td [(SEC) 40 (RET)] TJ ET")


def _write_text(path: Path, content: bytes) -> Path:
    pdf, page = _document()
    _install_helvetica(pdf, page)
    _set_content(pdf, page, content)
    return save_pdf(pdf, path)


def write_hex_text(path: Path) -> Path:
    """SECRET as a hex string operand. ASCII SECRET is not in the file."""

    pdf, page = _document()
    _install_helvetica(pdf, page)
    _set_content(pdf, page, b"BT /F1 12 Tf 72 720 Td <534543524554> Tj ET")
    return save_pdf(pdf, path)


def write_surfaces(path: Path) -> Path:
    """SECRET only in metadata, an annotation, an outline, and an embedded file."""

    pdf, page = _document()
    _install_helvetica(pdf, page)
    _set_content(pdf, page, b"BT /F1 12 Tf 72 720 Td (hello) Tj ET")
    pdf.docinfo["/Keywords"] = "alpha SECRET omega"
    page.Annots = pikepdf.Array(
        [
            pikepdf.Dictionary(
                Type=pikepdf.Name.Annot,
                Subtype=pikepdf.Name.Text,
                Rect=[72, 100, 220, 140],
                Contents="note SECRET here",
                F=4,
            )
        ]
    )
    with pdf.open_outline() as outline:
        outline.root.append(pikepdf.OutlineItem("Heading SECRET", 0))
    pdf.attachments["notes.txt"] = b"carrier SECRET carrier\n"
    return save_pdf(pdf, path)


def write_overlay(path: Path) -> Path:
    """Visible text SECRET with a black rectangle painted over the same spot.

    The rectangle is ordinary path paint. It does not remove the text operator.
    """

    pdf, page = _document()
    _install_helvetica(pdf, page)
    content = (
        b"0 0 0 rg\n"
        b"72 690 250 50 re\n"
        b"f\n"
        b"BT /F1 12 Tf 72 720 Td (SECRET) Tj ET"
    )
    _set_content(pdf, page, content)
    return save_pdf(pdf, path)


def write_image_only(path: Path) -> Path:
    """A painted image XObject and no text. The term is not in the file."""

    pdf, page = _document()
    image = pikepdf.Stream(pdf, b"\x10\x20\x30\x40")
    image.Type = pikepdf.Name.XObject
    image.Subtype = pikepdf.Name.Image
    image.Width = 2
    image.Height = 2
    image.ColorSpace = pikepdf.Name.DeviceGray
    image.BitsPerComponent = 8
    page.Resources = pikepdf.Dictionary(XObject=pikepdf.Dictionary(Im1=pdf.make_indirect(image)))
    _set_content(pdf, page, b"q 2 0 0 2 100 100 cm /Im1 Do Q")
    return save_pdf(pdf, path)


def write_clean(path: Path) -> Path:
    """Born-digital page text that does not contain the term and has no image."""

    pdf, page = _document()
    _install_helvetica(pdf, page)
    _set_content(pdf, page, b"BT /F1 12 Tf 72 720 Td (hello) Tj ET")
    return save_pdf(pdf, path)


def write_utf16(path: Path) -> Path:
    """SECRET only as UTF-16BE PDF strings (BOM FE FF), plus ordinary page text."""

    pdf, page = _document()
    _install_helvetica(pdf, page)
    _set_content(pdf, page, b"BT /F1 12 Tf 72 720 Td (hello) Tj ET")
    pdf.docinfo["/Title"] = _utf16("SECRET")
    page.Annots = pikepdf.Array(
        [
            pikepdf.Dictionary(
                Type=pikepdf.Name.Annot,
                Subtype=pikepdf.Name.Text,
                Rect=[72, 100, 220, 140],
                Contents=pikepdf.String(_utf16("see SECRET")),
                F=4,
            )
        ]
    )
    return save_pdf(pdf, path)


def write_utf16_no_bom(path: Path) -> Path:
    """Info /Subject is UTF-16BE without a BOM. ASCII SECRET is not in the file."""

    pdf, page = _document()
    _install_helvetica(pdf, page)
    _set_content(pdf, page, b"BT /F1 12 Tf 72 720 Td (hello) Tj ET")
    pdf.docinfo["/Subject"] = "SECRET".encode("utf-16-be")
    return save_pdf(pdf, path)


def write_annotation(path: Path) -> Path:
    pdf, page = _hello_page()
    page.Annots = pikepdf.Array(
        [
            pikepdf.Dictionary(
                Type=pikepdf.Name.Annot,
                Subtype=pikepdf.Name.Text,
                Rect=[72, 100, 220, 140],
                Contents="SECRET",
                F=4,
            )
        ]
    )
    return save_pdf(pdf, path)


def write_outline(path: Path) -> Path:
    pdf, page = _hello_page()
    del page
    with pdf.open_outline() as outline:
        outline.root.append(pikepdf.OutlineItem("SECRET", 0))
    return save_pdf(pdf, path)


def write_embedded(path: Path) -> Path:
    pdf, _page = _hello_page()
    pdf.attachments["notes.txt"] = b"SECRET\n"
    return save_pdf(pdf, path)


def _hello_page() -> tuple[pikepdf.Pdf, pikepdf.Page]:
    pdf, page = _document()
    _install_helvetica(pdf, page)
    _set_content(pdf, page, b"BT /F1 12 Tf 72 720 Td (hello) Tj ET")
    return pdf, page


def write_incremental(path: Path) -> Path:
    """Latest page text is hello. The previous uncompressed revision still has SECRET."""

    write_simple(path)
    raw = path.read_bytes()
    if not raw.endswith(b"\n"):
        raw += b"\n"
        path.write_bytes(raw)
    with pikepdf.open(path) as pdf:
        page = pdf.pages[0]
        page_num = page.objgen[0]
        parent_num = page.Parent.objgen[0]
        root_num = pdf.Root.objgen[0]
        size = int(pdf.trailer["/Size"])
        font_name, font_obj = next(iter(page["/Resources"]["/Font"].items()))
        font_num = font_obj.objgen[0]
        font_token = str(font_name)
        if not font_token.startswith("/"):
            font_token = "/" + font_token
    prev = _last_startxref(raw)
    hello = b"BT /F1 12 Tf 72 720 Td (hello) Tj ET"
    new_num = size
    obj_new = (
        f"{new_num} 0 obj\n<< /Length {len(hello)} >>\nstream\n".encode()
        + hello
        + b"\nendstream\nendobj\n"
    )
    obj_page = (
        f"{page_num} 0 obj\n"
        f"<< /Contents {new_num} 0 R /MediaBox [ 0 0 612 792 ] "
        f"/Parent {parent_num} 0 R /Resources << /Font << {font_token} {font_num} 0 R >> >> "
        f"/Type /Page >>\nendobj\n"
    ).encode()
    off_new = len(raw)
    off_page = off_new + len(obj_new)
    off_xref = off_page + len(obj_page)

    def xref_entry(offset: int) -> bytes:
        return f"{offset:010d} 00000 n \n".encode()

    xref = (
        b"xref\n"
        + f"{page_num} 1\n".encode()
        + xref_entry(off_page)
        + f"{new_num} 1\n".encode()
        + xref_entry(off_new)
        + (
            f"trailer << /Root {root_num} 0 R /Size {new_num + 1} /Prev {prev} >>\n"
            f"startxref\n{off_xref}\n%%EOF\n"
        ).encode()
    )
    path.write_bytes(raw + obj_new + obj_page + xref)
    return path


def _last_startxref(data: bytes) -> int:
    marker = b"startxref"
    index = data.rfind(marker)
    if index < 0:
        raise AssertionError("fixture has no startxref")
    line = data[index:].splitlines()[1]
    return int(line.strip())


def text_operands(path: Path) -> list[str]:
    """Decoded string operands of text-showing operators, in order."""

    found: list[str] = []
    with pikepdf.open(path) as pdf:
        for page in pdf.pages:
            try:
                instructions = pikepdf.parse_content_stream(page)
            except pikepdf.PdfError:
                continue
            for instruction in instructions:
                operator = str(instruction.operator)
                operands = list(instruction.operands)
                chosen: list[object] = []
                if operator in {"Tj", "'"}:
                    chosen = operands
                elif operator == '"' and operands:
                    chosen = [operands[-1]]
                elif operator == "TJ" and operands:
                    chosen = list(operands[0])
                for operand in chosen:
                    text = _text_from_operand(operand)
                    if text is not None:
                        found.append(text)
    return found


def write_encrypted(path: Path, password: str = "secret") -> Path:
    pdf, page = _document()
    _install_helvetica(pdf, page)
    _set_content(pdf, page, b"BT /F1 12 Tf 72 720 Td (SECRET) Tj ET")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pdf.save(
        path,
        compress_streams=False,
        normalize_content=False,
        encryption=pikepdf.Encryption(user=password, owner=password),
    )
    pdf.close()
    return path


def _utf16(text: str) -> bytes:
    return b"\xfe\xff" + text.encode("utf-16-be")


def content_stream_bytes(path: Path) -> list[bytes]:
    payloads: list[bytes] = []
    with pikepdf.open(path) as pdf:
        for page in pdf.pages:
            contents = page.get("/Contents")
            if contents is None:
                continue
            streams = contents if isinstance(contents, pikepdf.Array) else [contents]
            for stream in streams:
                payloads.append(stream.read_bytes())
    return payloads


def _text_from_operand(obj: object) -> str | None:
    if isinstance(obj, (int, float)):
        return None
    if isinstance(obj, pikepdf.String):
        return _string_text(obj)
    type_code = getattr(obj, "_type_code", None)
    if type_code == pikepdf.ObjectType.string:
        return _string_text(obj)
    return None


def _string_text(obj: object) -> str:
    text = str(obj)
    as_bytes = getattr(obj, "as_bytes", None)
    if not callable(as_bytes):
        return text
    try:
        raw = as_bytes()
    except Exception:
        return text
    if not isinstance(raw, (bytes, bytearray)):
        return text
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "ignore") or text
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", "ignore") or text
    # Office exporters sometimes omit the BOM and still store UTF-16BE.
    if len(raw) >= 4 and len(raw) % 2 == 0 and b"\x00" in raw:
        decoded = raw.decode("utf-16-be", "ignore")
        if decoded and "\ufffd" not in decoded:
            return decoded
    return text


def _text_from_instructions(instructions: list) -> str:
    parts: list[str] = []
    for instruction in instructions:
        operator = str(instruction.operator)
        operands = list(instruction.operands)
        chosen: list[object] = []
        if operator in {"Tj", "'"}:
            chosen = operands
        elif operator == '"' and operands:
            chosen = [operands[-1]]
        elif operator == "TJ" and operands:
            chosen = list(operands[0])
        for operand in chosen:
            text = _text_from_operand(operand)
            if text:
                parts.append(text)
    return "".join(parts)


def reconstruct_page(page: pikepdf.Page) -> str:
    try:
        instructions = pikepdf.parse_content_stream(page)
    except (pikepdf.PdfError, TypeError, ValueError):
        return ""
    parts = [_text_from_instructions(instructions)]
    seen: set[tuple[int, int]] = set()
    parts.append(_form_text(page.get("/Resources"), seen))
    return "".join(parts)


def _form_text(resources: object, seen: set[tuple[int, int]]) -> str:
    if resources is None:
        return ""
    try:
        xobjects = resources.get("/XObject")  # type: ignore[attr-defined]
    except Exception:
        return ""
    if not xobjects:
        return ""
    parts: list[str] = []
    for value in xobjects.values():
        subtype = str(value.get("/Subtype", ""))
        if subtype != "/Form":
            continue
        try:
            ident = value.objgen
        except Exception:
            ident = None
        if ident is not None:
            if ident in seen:
                continue
            seen.add(ident)
        try:
            instructions = pikepdf.parse_content_stream(value)
        except (pikepdf.PdfError, TypeError, ValueError):
            continue
        parts.append(_text_from_instructions(instructions))
        parts.append(_form_text(value.get("/Resources"), seen))
    return "".join(parts)


def reconstruct_document(path: Path) -> str:
    with pikepdf.open(path) as pdf:
        return "\n".join(reconstruct_page(page) for page in pdf.pages)


def stream_payloads(path: Path) -> list[bytes]:
    payloads: list[bytes] = []
    with pikepdf.open(path) as pdf:
        for obj in pdf.objects:
            if isinstance(obj, pikepdf.Stream):
                try:
                    payloads.append(obj.read_bytes())
                except pikepdf.PdfError:
                    continue
    return payloads


def _walk_strings(obj: object, seen: set[tuple[int, int]], found: list[str]) -> None:
    if isinstance(obj, pikepdf.Object):
        try:
            if obj.is_indirect:
                ident = obj.objgen
                if ident in seen:
                    return
                seen.add(ident)
        except Exception:
            pass
    if isinstance(obj, pikepdf.String):
        found.append(_string_text(obj))
        return
    if isinstance(obj, pikepdf.Array):
        for item in obj:
            _walk_strings(item, seen, found)
        return
    if isinstance(obj, pikepdf.Stream):
        for key in list(obj.keys()):
            _walk_strings(obj[key], seen, found)
        return
    if isinstance(obj, pikepdf.Dictionary):
        for key in list(obj.keys()):
            _walk_strings(obj[key], seen, found)


def pdf_strings(path: Path) -> list[str]:
    found: list[str] = []
    with pikepdf.open(path) as pdf:
        seen: set[tuple[int, int]] = set()
        _walk_strings(pdf.trailer, seen, found)
        for obj in pdf.objects:
            _walk_strings(obj, seen, found)
    return found


def surfaces(path: Path) -> dict[str, list[str]]:
    """Text recovered independently of Proofredact, grouped by PDF surface."""

    path = Path(path)
    docinfo: list[str] = []
    annotations: list[str] = []
    outlines: list[str] = []
    embedded: list[str] = []
    metadata: list[str] = []
    with pikepdf.open(path) as pdf:
        info = pdf.docinfo
        if info is not None:
            for key in list(info.keys()):
                value = info[key]
                if isinstance(value, pikepdf.String):
                    docinfo.append(_string_text(value))
                else:
                    docinfo.append(str(value))
        for page in pdf.pages:
            annots = page.get("/Annots") or []
            for annot in annots:
                if annot is None:
                    continue
                for field in ("/Contents", "/RC", "/Subj", "/T", "/NM"):
                    value = annot.get(field)
                    if isinstance(value, pikepdf.String):
                        annotations.append(_string_text(value))
                    elif value is not None:
                        annotations.append(str(value))
        try:
            with pdf.open_outline() as outline:
                def walk(items: list) -> None:
                    for item in items:
                        outlines.append(str(item.title or ""))
                        walk(list(item.children))

                walk(list(outline.root))
        except (pikepdf.PdfError, RuntimeError, KeyError):
            pass
        for name, spec in pdf.attachments.items():
            embedded.append(str(name))
            try:
                payload = spec.get_file().read_bytes()
            except (pikepdf.PdfError, AttributeError, KeyError):
                payload = b""
            embedded.append(payload.decode("utf-8", "ignore"))
            embedded.append(payload.decode("latin1", "ignore"))
            description = getattr(spec, "description", "")
            if description:
                embedded.append(str(description))
        meta = pdf.Root.get("/Metadata") if pdf.Root is not None else None
        if isinstance(meta, pikepdf.Stream):
            try:
                metadata.append(meta.read_bytes().decode("utf-8", "ignore"))
            except pikepdf.PdfError:
                pass
    page_text = []
    with pikepdf.open(path) as pdf:
        page_text = [reconstruct_page(page) for page in pdf.pages]
    return {
        "docinfo": docinfo,
        "annotation": annotations,
        "outline": outlines,
        "embedded-file": embedded,
        "metadata": metadata,
        "page-text": page_text,
        "pdf-string": pdf_strings(path),
    }


def located_terms(path: Path, term: str = NEEDLE) -> dict[str, list[str]]:
    """Map surface name -> matching snippets. Includes raw byte hits."""

    path = Path(path)
    found: dict[str, list[str]] = {}
    raw = path.read_bytes()
    if term.encode("utf-8") in raw:
        found.setdefault("raw-bytes", []).append(term)
    utf16 = term.encode("utf-16-be")
    if utf16 in raw or (b"\xfe\xff" + utf16) in raw:
        found.setdefault("raw-utf16", []).append(term)
    if utf16.hex().encode("ascii") in raw.lower():
        found.setdefault("raw-utf16-hex", []).append(term)
    for name, values in surfaces(path).items():
        hits = [value for value in values if term in value]
        if hits:
            found[name] = hits
    stream_hits = []
    for payload in stream_payloads(path):
        if term.encode("utf-8") in payload:
            stream_hits.append(payload.decode("latin1", "ignore"))
    if stream_hits:
        found["stream"] = stream_hits
    return found


def assert_term_absent(path: Path, term: str = NEEDLE) -> None:
    found = located_terms(path, term)
    assert not found, "term still present:\n" + "\n".join(
        f"{name}: {value[:200]!r}" for name, values in found.items() for value in values
    )


def count_eof(path: Path) -> int:
    return Path(path).read_bytes().count(b"%%EOF")


def has_image(path: Path) -> bool:
    raw = Path(path).read_bytes()
    if b"/Subtype /Image" in raw or b"/Subtype/Image" in raw:
        return True
    with pikepdf.open(path) as pdf:
        for page in pdf.pages:
            resources = page.get("/Resources") or {}
            xobjects = resources.get("/XObject") or {}
            for value in xobjects.values():
                if str(value.get("/Subtype", "")) == "/Image":
                    return True
            try:
                instructions = pikepdf.parse_content_stream(page)
            except pikepdf.PdfError:
                continue
            for instruction in instructions:
                if str(instruction.operator) == "Do":
                    return True
    return False
