"""Walk a PDF and collect every place a term could still be recovered.

The walk is independent of any redaction engine. A black rectangle drawn over
text is ignored; the text operators underneath are still read. Streams are
decompressed with pikepdf. Bytes that pikepdf no longer points at (an old
incremental revision) are searched in the raw file, excluding compressed
stream bodies.
"""

from __future__ import annotations

import hashlib
import io
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path

import pikepdf

from proofredact.errors import EncryptedPdfError, ProofredactError
from proofredact.models import MatchKind, Risk
from proofredact.verify.const import MAX_PAGE_TEXT, MAX_PDF_BYTES
from proofredact.verify.content import parse_instructions, strip_payloads
from proofredact.verify.decode import describe_pdf_string
from proofredact.verify.rawfile import RawIndex, index_raw_pdf
from proofredact.verify.streams import has_unknown_filter, read_stream

_SCOPE_DETAIL = {
    "page": "page content stream",
    "form": "form xobject",
    "appearance": "annotation appearance",
    "pattern": "tiling pattern",
    "glyph": "type3 glyph procedure",
    "softmask": "soft mask",
}
_PAGE_TEXT_KINDS = {"page", "form", "appearance", "pattern", "softmask"}
_STRUCTURE_KEYS = {"/ActualText", "/Alt", "/E"}
_XMP_NAME = re.compile(r"<([A-Za-z][\w.-]*):([A-Za-z][\w.-]*)\b")
_XMP_SKIP = {"RDF", "Description", "li", "Seq", "Bag", "Alt", "xpacket"}


@dataclass
class TextHit:
    """Decoded text that will be matched against the caller's terms."""

    kind: MatchKind
    text: str
    page: int | None
    object_id: int | None
    location: str
    encoding: str
    priority: int


@dataclass
class ByteHit:
    """Bytes searched as UTF-8, Latin-1, and UTF-16."""

    kind: MatchKind
    data: bytes
    page: int | None
    object_id: int | None
    location: str
    priority: int


@dataclass
class Survey:
    """Everything verify and inspect need from one document."""

    sha256: str
    pages: int
    encrypted: bool
    eof_count: int
    images: int
    annotations: int
    outlines: int
    embedded_files: int
    has_javascript: bool
    metadata_keys: list[str]
    page_text: list[dict]
    risks: list[Risk]
    texts: list[TextHit] = field(default_factory=list)
    blobs: list[ByteHit] = field(default_factory=list)
    raw: bytes = b""
    ranges: list[tuple[int, int]] = field(default_factory=list)
    raw_strings: list[tuple[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def analyze_path(path: Path | str, password: str | None) -> Survey:
    """Open ``path`` and survey it. Raises on encryption, size, and I/O errors."""

    data, digest = read_pdf_bytes(path)
    return analyze_bytes(
        data,
        password,
        depth=0,
        strict=True,
        seen_digests=set(),
        sha256=digest,
    )


def read_pdf_bytes(path: Path | str) -> tuple[bytes, str]:
    """Read a PDF, enforcing the 100MB ceiling. Return bytes and SHA-256 hex."""

    file_path = Path(path)
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise ProofredactError(f"cannot read PDF: {exc.strerror or exc}") from exc
    if not file_path.is_file():
        raise ProofredactError("path is not a file")
    if size > MAX_PDF_BYTES:
        raise ProofredactError("PDF exceeds 100MB")
    try:
        data = file_path.read_bytes()
    except OSError as exc:
        raise ProofredactError(f"cannot read PDF: {exc.strerror or exc}") from exc
    if len(data) > MAX_PDF_BYTES:
        raise ProofredactError("PDF exceeds 100MB")
    return data, hashlib.sha256(data).hexdigest()


def analyze_bytes(
    data: bytes,
    password: str | None,
    *,
    depth: int,
    strict: bool,
    seen_digests: set[str],
    sha256: str | None = None,
) -> Survey:
    """Survey PDF bytes. Nested calls set ``strict`` false so they cannot raise."""

    digest = sha256 or hashlib.sha256(data).hexdigest()
    if digest in seen_digests:
        survey = _blank_survey(data, digest)
        survey.notes.append("skipped a repeated embedded PDF")
        return survey
    seen_digests.add(digest)
    raw_index = index_raw_pdf(data)
    pdf, buffer, problem = _open_bytes(data, password, strict=strict)
    survey = _blank_survey(data, digest)
    survey.eof_count = raw_index.eof_count
    survey.ranges = raw_index.ranges
    survey.raw_strings = raw_index.strings
    if raw_index.truncated:
        survey.notes.append("raw PDF string scan truncated")
        survey.risks.append(
            Risk("parse_error", "raw PDF string scan stopped before the file ended")
        )
    if pdf is None:
        if problem == "encrypted":
            survey.risks.append(Risk("parse_error", "embedded PDF is encrypted"))
            survey.encrypted = True
        else:
            survey.risks.append(Risk("parse_error", "embedded PDF could not be parsed"))
        _add_eof_risk(survey, embedded=depth > 0)
        return survey
    try:
        analyzer = _Analyzer(
            pdf=pdf,
            buffer=buffer,
            data=data,
            raw_index=raw_index,
            depth=depth,
            password=password,
            seen_digests=seen_digests,
        )
        built = analyzer.run(digest)
    finally:
        pdf.close()
    return built


class _Analyzer:
    """One pass over an open document."""

    def __init__(
        self,
        *,
        pdf: pikepdf.Pdf,
        buffer: io.BytesIO,
        data: bytes,
        raw_index: RawIndex,
        depth: int,
        password: str | None,
        seen_digests: set[str],
    ) -> None:
        self.pdf = pdf
        self.buffer = buffer
        self.data = data
        self.raw_index = raw_index
        self.depth = depth
        self.password = password
        self.seen_digests = seen_digests
        self.visited = pikepdf.ObjectSet()
        self.consumed = pikepdf.ObjectSet()
        self.parsed = pikepdf.ObjectSet()
        self.recorded = pikepdf.ObjectSet()
        self.texts: list[TextHit] = []
        self.blobs: list[ByteHit] = []
        self.notes: list[str] = []
        self.parse_messages: list[str] = []
        self.unknown_filters: list[str] = []
        self.metadata_keys: list[str] = []
        self.page_parts: dict[int, list[str]] = {}
        self.page_map: list[tuple[pikepdf.Object, int]] = []
        self.page_count = 0
        self.inline_count = 0
        self.inline_payloads: dict[tuple, list[bytes]] = {}
        self.annotation_count = 0
        self.outline_count = 0
        self.embedded_ids: set[tuple] = set()
        self.extra_images = 0
        self.type3 = False
        self.embedded_incremental = False
        self.has_javascript = False
        self.info: pikepdf.Object | None = None
        self._stack_guard = 0

    def run(self, digest: str) -> Survey:
        self._prepare_pages()
        info = self.pdf.trailer.get("/Info")
        self.info = info if isinstance(info, pikepdf.Dictionary) else None
        self._content_scopes()
        self._attachments()
        self._walk_from(self.pdf.trailer, MatchKind.OTHER, None, "trailer")
        try:
            objects = list(self.pdf.objects)
        except Exception as exc:
            self._parse(f"object list ({type(exc).__name__})")
            objects = []
        for obj in objects:
            self._walk_from(obj, MatchKind.OTHER, None, "object")
        images = self._image_count()
        self.type3 = self.type3 or _has_type3(self.pdf)
        return self._build(digest, images)

    def _prepare_pages(self) -> None:
        try:
            pages = list(self.pdf.pages)
        except Exception as exc:
            self._parse(f"page tree ({type(exc).__name__})")
            pages = []
        self.page_count = len(pages)
        for number, page in enumerate(pages, start=1):
            try:
                self.page_map.append((page.obj, number))
            except Exception:
                continue

    def _content_scopes(self) -> None:
        try:
            scopes = list(self.pdf.content_scopes())
        except Exception as exc:
            self._parse(f"content scopes ({type(exc).__name__})")
            return
        for scope in scopes:
            try:
                self._one_scope(scope)
            except Exception as exc:
                self._parse(f"content scope ({type(exc).__name__})")

    def _one_scope(self, scope) -> None:
        page = self._page_number(getattr(scope, "page", None))
        location = _SCOPE_DETAIL.get(str(scope.kind), "content stream")
        streams = _scope_streams(scope)
        object_id = _scope_object_id(scope, streams)
        for stream in streams:
            self.parsed.add(stream)
        self._parse_target(scope.content, page, object_id, location, str(scope.kind), streams)
        for stream in streams:
            self._consume_stream(
                stream,
                MatchKind.CONTENT_STREAM,
                page,
                location,
                parse=False,
            )

    def _parse_target(self, target, page, object_id, location, scope_kind, streams) -> None:
        try:
            instructions = pikepdf.parse_content_stream(target)
        except Exception as exc:
            # An unknown filter already becomes unknown_stream_filter when the
            # stream is read. A second parse_error would only restate that.
            if not any(has_unknown_filter(stream) for stream in streams):
                self._parse(f"content stream ({type(exc).__name__})")
            return
        parsed = parse_instructions(instructions)
        self.inline_count += parsed.inline_count
        payloads = parsed.inline_payloads
        for stream in streams:
            key = _stream_token(stream)
            self.inline_payloads.setdefault(key, []).extend(payloads)
        if page is not None and scope_kind in _PAGE_TEXT_KINDS and parsed.blocks:
            self.page_parts.setdefault(page, []).append("\n".join(parsed.blocks))
        for block in parsed.blocks:
            self._add_text(
                MatchKind.CONTENT_STREAM,
                block,
                page,
                object_id,
                f"reconstructed text in {location}",
                "content-stream-reconstructed",
                100,
            )
        for operand in parsed.operands:
            self._add_pdf_string(
                operand,
                MatchKind.CONTENT_STREAM,
                page,
                object_id,
                f"text operand in {location}",
                90,
            )
        for attribute in parsed.structure:
            self._add_pdf_string(
                attribute,
                MatchKind.STRUCTURE,
                page,
                object_id,
                "structure attribute in content stream",
                80,
            )

    def _attachments(self) -> None:
        try:
            names = list(self.pdf.attachments.keys())
        except Exception as exc:
            self._parse(f"attachments ({type(exc).__name__})")
            return
        for name in names:
            try:
                spec = self.pdf.attachments[name]
            except Exception:
                self._parse("attachment entry unreadable")
                continue
            filename = _safe_attr(spec, "filename")
            description = _safe_attr(spec, "description")
            if filename:
                self._add_text(
                    MatchKind.EMBEDDED_FILE,
                    filename,
                    None,
                    None,
                    "embedded file name",
                    "utf-8",
                    70,
                )
            if description:
                self._add_text(
                    MatchKind.EMBEDDED_FILE,
                    description,
                    None,
                    None,
                    "embedded file description",
                    "utf-8",
                    70,
                )
            try:
                handle = spec.get_file()
                stream = handle.obj
            except Exception:
                self._parse("embedded file unreadable")
                continue
            self._consume_stream(
                stream,
                MatchKind.EMBEDDED_FILE,
                None,
                f"embedded file {filename or name}",
                parse=False,
            )

    def _walk_from(self, obj, kind: MatchKind, page: int | None, location: str) -> None:
        stack: list[tuple] = [(obj, kind, page, location)]
        while stack:
            if len(stack) > 200_000:
                self._parse("object graph exceeded the walk limit")
                break
            current, kind, page, location = stack.pop()
            try:
                children = self._visit(current, kind, page, location)
            except Exception as exc:
                self._parse(f"object walk ({type(exc).__name__})")
                continue
            for child in reversed(children):
                stack.append(child)

    def _visit(self, obj, kind: MatchKind, page: int | None, location: str) -> list[tuple]:
        if obj is None or isinstance(obj, (str, int, float, bool)):
            return []
        if not isinstance(obj, pikepdf.Object):
            return []
        if isinstance(obj, pikepdf.Name):
            if str(obj) == "/JavaScript":
                self.has_javascript = True
            return []
        if isinstance(obj, pikepdf.String):
            self._add_pdf_string(obj, kind, page, None, location, 70)
            return []
        if not self.visited.add(obj):
            return []
        if isinstance(obj, pikepdf.Stream):
            self._consume_stream(obj, kind, page, location, parse=True)
            return self._dict_children(obj, kind, page, location)
        if isinstance(obj, pikepdf.Array):
            return [(item, kind, page, location) for item in obj]
        if isinstance(obj, pikepdf.Dictionary):
            if str(obj.get("/Type") or "") == "/Page":
                page = self._page_number(obj) or page
            self._note_container(obj, kind)
            return self._dict_children(obj, kind, page, location)
        return []

    def _dict_children(self, obj, kind: MatchKind, page: int | None, location: str) -> list[tuple]:
        children = []
        try:
            items = list(obj.items())
        except Exception:
            return []
        parent_id = _object_id(obj)
        for key, value in items:
            key_s = str(key)
            if key_s == "/S" and str(value) == "/JavaScript":
                self.has_javascript = True
            if key_s == "/Annots" and isinstance(value, pikepdf.Array):
                self.annotation_count += sum(
                    1 for item in value if isinstance(item, pikepdf.Dictionary)
                )
            child_kind, child_location = self._child_kind(obj, key_s, value, kind, location)
            if isinstance(value, pikepdf.String):
                self._add_pdf_string(
                    value, child_kind, page, parent_id, child_location, 70
                )
                continue
            children.append((value, child_kind, page, child_location))
        return children

    def _child_kind(
        self,
        parent,
        key: str,
        value,
        kind: MatchKind,
        location: str,
    ) -> tuple[MatchKind, str]:
        try:
            parent_type = str(parent.get("/Type") or "")
        except Exception:
            parent_type = ""

        if key == "/JS" or (
            key == "/JavaScript" and isinstance(value, (pikepdf.String, pikepdf.Stream))
        ):
            self.has_javascript = True
            return MatchKind.JAVASCRIPT, "javascript"
        if key == "/JavaScript":
            return MatchKind.JAVASCRIPT, "javascript"
        if key in _STRUCTURE_KEYS:
            return MatchKind.STRUCTURE, f"structure {key}"
        if key == "/Contents" and parent_type == "/Page":
            return MatchKind.CONTENT_STREAM, "page content stream"
        if key == "/Contents" and parent_type == "/Annot":
            return MatchKind.ANNOTATION, "annotation /Contents"
        if parent_type == "/Annot" and key in {"/RC", "/T", "/Subj"}:
            return MatchKind.ANNOTATION, f"annotation {key}"
        if key in {"/V", "/DV", "/TU"} and (
            kind == MatchKind.FORM
            or parent_type in {"/Annot", "/Field"}
            or "/FT" in parent
        ):
            return MatchKind.FORM, f"form field {key}"
        if key in {"/Opt", "/TM"} and (kind == MatchKind.FORM or "/FT" in parent):
            return MatchKind.FORM, f"form field {key}"
        if self._is_info(parent):
            self.metadata_keys.append(key.lstrip("/"))
            return MatchKind.METADATA, f"document info {key}"
        if key == "/Title" and (
            kind == MatchKind.OUTLINE or _looks_like_outline_item(parent)
        ):
            return MatchKind.OUTLINE, "outline title"
        if key == "/Info":
            return MatchKind.METADATA, "document info"
        if key == "/Metadata":
            return MatchKind.XMP, "xmp metadata"
        if key in {"/EF", "/EmbeddedFile"} or parent_type == "/EmbeddedFile":
            return MatchKind.EMBEDDED_FILE, "embedded file"
        if key in {"/UF", "/F", "/Desc"} and (
            parent_type == "/Filespec" or "/EF" in parent or kind == MatchKind.EMBEDDED_FILE
        ):
            return MatchKind.EMBEDDED_FILE, f"embedded file {key}"
        if key == "/Outlines":
            return MatchKind.OUTLINE, "outline"
        if key in {"/AcroForm", "/XFA"} or (key == "/Fields" and parent_type == "/AcroForm"):
            return MatchKind.FORM, "acroform"
        if key == "/StructTreeRoot" or (
            key == "/K" and (kind == MatchKind.STRUCTURE or parent_type in {"/StructTreeRoot", "/StructElem"})
        ):
            return MatchKind.STRUCTURE, "structure tree"
        if key == "/Annots":
            return MatchKind.ANNOTATION, "annotation"
        if kind in {
            MatchKind.OUTLINE,
            MatchKind.FORM,
            MatchKind.STRUCTURE,
            MatchKind.ANNOTATION,
            MatchKind.METADATA,
            MatchKind.EMBEDDED_FILE,
            MatchKind.JAVASCRIPT,
            MatchKind.XMP,
            MatchKind.CONTENT_STREAM,
        }:
            return kind, location
        return MatchKind.OTHER, location if location != "trailer" else "pdf string"

    def _note_container(self, obj, kind: MatchKind) -> None:
        parent_type = str(obj.get("/Type") or "")
        if (
            kind == MatchKind.OUTLINE
            and "/Title" in obj
            and parent_type != "/Outlines"
            and not self._is_info(obj)
        ):
            self.outline_count += 1
        if str(obj.get("/S") or "") == "/JavaScript":
            self.has_javascript = True

    def _consume_stream(
        self,
        stream: pikepdf.Stream,
        kind: MatchKind,
        page: int | None,
        location: str,
        *,
        parse: bool,
    ) -> None:
        if not isinstance(stream, pikepdf.Stream):
            return
        if not self.consumed.add(stream):
            return
        object_id = _object_id(stream)
        subtype = str(stream.get("/Subtype") or "")
        type_name = str(stream.get("/Type") or "")
        if subtype == "/Image":
            kind = MatchKind.IMAGE
            location = "image xobject"
            parse = False
        elif type_name == "/Metadata" or subtype == "/XML":
            kind = MatchKind.XMP
            location = location or "xmp metadata"
            parse = False
        elif type_name == "/EmbeddedFile":
            kind = MatchKind.EMBEDDED_FILE
            location = location or "embedded file"
            parse = False
        elif subtype == "/Form":
            kind = MatchKind.CONTENT_STREAM
            location = location or "form xobject"
            parse = True

        payload, problem, filters = read_stream(stream)
        if problem == "unknown":
            unknown = [name for name in filters if name]
            self.unknown_filters.extend(unknown or ["/unknown"])
            if type_name == "/EmbeddedFile" or kind == MatchKind.EMBEDDED_FILE:
                self.embedded_ids.add(_stream_token(stream))
            return
        if problem == "parse" or payload is None:
            self._parse(
                "stream"
                + (f" {object_id}" if object_id is not None else "")
                + " could not be decoded"
            )
            return

        if kind == MatchKind.EMBEDDED_FILE or (
            payload.startswith(b"%PDF-") and kind != MatchKind.CONTENT_STREAM
        ):
            self.embedded_ids.add(_stream_token(stream))
            self._absorb_embedded_bytes(payload, location, object_id)
            return

        if kind == MatchKind.CONTENT_STREAM and parse and self.parsed.add(stream):
            self._parse_target(stream, page, object_id, location, "form", [stream])

        if kind == MatchKind.CONTENT_STREAM:
            payload = strip_payloads(payload, self.inline_payloads.get(_stream_token(stream), []))
        if kind == MatchKind.XMP:
            self._record_xmp(payload, page, object_id, location)
        if payload:
            priority = 40 if kind != MatchKind.RAW_BYTES else 20
            self.blobs.append(
                ByteHit(kind, payload, page, object_id, location, priority)
            )

    def _absorb_embedded_bytes(self, data: bytes, location: str, object_id: int | None) -> None:
        if data.startswith(b"%PDF-") and self.depth < 4:
            inner = analyze_bytes(
                data,
                self.password,
                depth=self.depth + 1,
                strict=False,
                seen_digests=self.seen_digests,
            )
            self._merge_embedded(inner, location)
            return
        if data.startswith(b"%PDF-"):
            self._parse("embedded PDF nesting limit")
        self.blobs.append(
            ByteHit(MatchKind.EMBEDDED_FILE, data, None, object_id, location, 40)
        )

    def _merge_embedded(self, inner: Survey, location: str) -> None:
        prefix = location or "embedded file"
        for hit in inner.texts:
            self.texts.append(
                TextHit(
                    MatchKind.EMBEDDED_FILE,
                    hit.text,
                    hit.page,
                    hit.object_id,
                    f"{prefix}: {hit.location}",
                    hit.encoding,
                    hit.priority,
                )
            )
        for blob in inner.blobs:
            self.blobs.append(
                ByteHit(
                    MatchKind.EMBEDDED_FILE,
                    blob.data,
                    blob.page,
                    blob.object_id,
                    f"{prefix}: {blob.location}",
                    blob.priority,
                )
            )
        for text, encoding in inner.raw_strings:
            self.texts.append(
                TextHit(
                    MatchKind.EMBEDDED_FILE,
                    text,
                    None,
                    None,
                    f"{prefix}: uncompressed PDF string",
                    encoding,
                    25,
                )
            )
        for start, end in inner.ranges:
            chunk = inner.raw[start:end]
            if chunk:
                self.blobs.append(
                    ByteHit(
                        MatchKind.EMBEDDED_FILE,
                        chunk,
                        None,
                        None,
                        f"{prefix}: uncompressed bytes",
                        20,
                    )
                )
        self.extra_images += inner.images
        if inner.has_javascript:
            self.has_javascript = True
        if inner.eof_count != 1:
            self.embedded_incremental = True
        for risk in inner.risks:
            if risk.code == "type3_font":
                self.type3 = True
            elif risk.code == "unknown_stream_filter":
                self.unknown_filters.append("/embedded")
            elif risk.code == "parse_error":
                self._parse("embedded file could not be fully scanned")
            elif risk.code == "incremental_revisions":
                self.embedded_incremental = True
        self.notes.extend(inner.notes)

    def _record_xmp(self, data: bytes, page: int | None, object_id: int | None, location: str) -> None:
        text = _decode_xml(data)
        if not text:
            return
        self._add_text(MatchKind.XMP, text, page, object_id, location, "utf-8", 80)
        for match in _XMP_NAME.finditer(text):
            prefix, local = match.group(1), match.group(2)
            if prefix.lower() in {"rdf", "xml"} or local in _XMP_SKIP:
                continue
            self.metadata_keys.append(f"{prefix}:{local}")

    def _add_pdf_string(
        self,
        obj,
        kind: MatchKind,
        page: int | None,
        object_id: int | None,
        location: str,
        priority: int,
    ) -> None:
        if not isinstance(obj, pikepdf.String):
            return
        try:
            if not self.recorded.add(obj):
                return
        except TypeError:
            return
        try:
            text, encoding = describe_pdf_string(obj)
        except Exception:
            return
        if not text:
            return
        own_id = _object_id(obj)
        self._add_text(
            kind,
            text,
            page,
            own_id if own_id is not None else object_id,
            location,
            encoding,
            priority,
        )

    def _add_text(
        self,
        kind: MatchKind,
        text: str,
        page: int | None,
        object_id: int | None,
        location: str,
        encoding: str,
        priority: int,
    ) -> None:
        if not text:
            return
        self.texts.append(
            TextHit(kind, text, page, object_id, location, encoding, priority)
        )

    def _image_count(self) -> int:
        identities: set[tuple] = set()
        try:
            objects = list(self.pdf.objects)
        except Exception:
            objects = []
        for obj in objects:
            if isinstance(obj, pikepdf.Stream) and str(obj.get("/Subtype") or "") == "/Image":
                identities.add(_stream_token(obj))
        for page_obj, _number in self.page_map:
            try:
                thumb = page_obj.get("/Thumb")
            except Exception:
                continue
            if isinstance(thumb, pikepdf.Stream):
                identities.add(_stream_token(thumb))
        return len(identities) + self.inline_count + self.extra_images

    def _page_number(self, page) -> int | None:
        if page is None:
            return None
        target = page.obj if isinstance(page, pikepdf.Page) else page
        if not isinstance(target, pikepdf.Object):
            return None
        for obj, number in self.page_map:
            try:
                if obj.is_same_object_as(target):
                    return number
            except Exception:
                continue
        return None

    def _is_info(self, obj) -> bool:
        if self.info is None or not isinstance(obj, pikepdf.Dictionary):
            return False
        try:
            return obj.is_same_object_as(self.info)
        except Exception:
            return False

    def _parse(self, message: str) -> None:
        if message not in self.parse_messages:
            self.parse_messages.append(message)

    def _build(self, digest: str, images: int) -> Survey:
        risks: list[Risk] = []
        if images:
            risks.append(
                Risk(
                    "images_not_ocr",
                    f"{images} image(s) present; text inside images was not OCR'd",
                )
            )
        if self.type3:
            risks.append(
                Risk(
                    "type3_font",
                    "Type3 font present; glyph procedures are not reconstructed as text",
                )
            )
        if self.unknown_filters:
            names = sorted(set(self.unknown_filters))
            shown = ", ".join(names[:8])
            if len(names) > 8:
                shown += ", ..."
            risks.append(Risk("unknown_stream_filter", f"stream filter not decompressed: {shown}"))
        if self.raw_index.eof_count != 1 or self.embedded_incremental:
            risks.append(_eof_risk(self.raw_index.eof_count, self.embedded_incremental))
        if self.raw_index.truncated:
            self._parse("raw PDF string scan stopped before the file ended")
        if self.parse_messages:
            first = self.parse_messages[0][:140]
            if len(self.parse_messages) > 1:
                first = f"{first} (+{len(self.parse_messages) - 1} more)"
            risks.append(Risk("parse_error", first))

        page_text = []
        for number in range(1, self.page_count + 1):
            text = "\n".join(part for part in self.page_parts.get(number, []) if part)
            truncated = len(text) > MAX_PAGE_TEXT
            if truncated:
                text = text[:MAX_PAGE_TEXT]
            page_text.append({"page": number, "text": text, "truncated": truncated})

        notes = list(self.notes)
        if self.raw_index.truncated and "raw PDF string scan truncated" not in notes:
            notes.append("raw PDF string scan truncated")

        return Survey(
            sha256=digest,
            pages=self.page_count,
            encrypted=bool(self.pdf.is_encrypted),
            eof_count=self.raw_index.eof_count,
            images=images,
            annotations=self.annotation_count,
            outlines=self.outline_count,
            embedded_files=len(self.embedded_ids),
            has_javascript=self.has_javascript,
            metadata_keys=sorted(set(self.metadata_keys)),
            page_text=page_text,
            risks=risks,
            texts=self.texts,
            blobs=self.blobs,
            raw=self.data,
            ranges=self.raw_index.ranges,
            raw_strings=self.raw_index.strings,
            notes=notes,
        )


def _blank_survey(data: bytes, digest: str) -> Survey:
    return Survey(
        sha256=digest,
        pages=0,
        encrypted=False,
        eof_count=data.count(b"%%EOF"),
        images=0,
        annotations=0,
        outlines=0,
        embedded_files=0,
        has_javascript=False,
        metadata_keys=[],
        page_text=[],
        risks=[],
        raw=data,
    )


def _add_eof_risk(survey: Survey, *, embedded: bool) -> None:
    if survey.eof_count == 1 and not embedded:
        return
    if survey.eof_count != 1:
        survey.risks.append(_eof_risk(survey.eof_count, embedded))


def _eof_risk(count: int, embedded: bool) -> Risk:
    if count != 1 and embedded:
        detail = (
            f"file contains {count} %%EOF markers; "
            "an embedded file also has more than one revision"
        )
    elif count != 1:
        detail = f"file contains {count} %%EOF markers"
    else:
        detail = "embedded file contains more than one %%EOF marker"
    return Risk("incremental_revisions", detail)


def _open_bytes(
    data: bytes, password: str | None, *, strict: bool
) -> tuple[pikepdf.Pdf | None, io.BytesIO | None, str | None]:
    buffer = io.BytesIO(data)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            if password is None:
                pdf = pikepdf.open(buffer)
            else:
                pdf = pikepdf.open(buffer, password=password)
    except pikepdf.PasswordError as exc:
        if strict:
            raise EncryptedPdfError("PDF is encrypted") from exc
        return None, None, "encrypted"
    except pikepdf.PdfError as exc:
        if strict:
            raise ProofredactError(f"could not parse PDF: {exc}") from exc
        return None, None, "parse"
    except Exception as exc:
        if strict:
            raise ProofredactError(f"could not parse PDF: {exc}") from exc
        return None, None, "parse"
    if pdf.is_encrypted and password is None:
        pdf.close()
        if strict:
            raise EncryptedPdfError("PDF is encrypted")
        return None, None, "encrypted"
    return pdf, buffer, None


def _scope_streams(scope) -> list[pikepdf.Stream]:
    content = scope.content
    if str(scope.kind) == "page":
        try:
            contents = content.get("/Contents")
        except Exception:
            return []
        if isinstance(contents, pikepdf.Stream):
            return [contents]
        if isinstance(contents, pikepdf.Array):
            return [item for item in contents if isinstance(item, pikepdf.Stream)]
        return []
    if isinstance(content, pikepdf.Stream):
        return [content]
    return []


def _scope_object_id(scope, streams: list[pikepdf.Stream]) -> int | None:
    if len(streams) == 1:
        return _object_id(streams[0])
    return _object_id(scope.content)


def _object_id(obj) -> int | None:
    try:
        if isinstance(obj, pikepdf.Object) and obj.is_indirect:
            number = int(obj.objgen[0])
            if number > 0:
                return number
    except Exception:
        return None
    return None


def _stream_token(stream: pikepdf.Stream) -> tuple:
    try:
        if stream.is_indirect:
            return ("i", stream.objgen)
    except Exception:
        pass
    return ("d", id(stream))


def _has_type3(pdf: pikepdf.Pdf) -> bool:
    try:
        objects = list(pdf.objects)
    except Exception:
        return False
    for obj in objects:
        if not isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
            continue
        try:
            if str(obj.get("/Subtype") or "") == "/Type3":
                return True
        except Exception:
            continue
    return False


def _looks_like_outline_item(obj) -> bool:
    if not isinstance(obj, pikepdf.Dictionary) or "/Title" not in obj:
        return False
    if str(obj.get("/Type") or "") == "/Outlines":
        return False
    return any(key in obj for key in ("/Parent", "/Dest", "/A", "/Next", "/Prev", "/First"))


def _safe_attr(obj, name: str) -> str:
    try:
        value = getattr(obj, name)
    except Exception:
        return ""
    if isinstance(value, str):
        return value
    return ""


def _decode_xml(data: bytes) -> str:
    if data.startswith((b"\xfe\xff", b"\xff\xfe")):
        try:
            return data.decode("utf-16")
        except Exception:
            pass
    try:
        return data.decode("utf-8")
    except Exception:
        return data.decode("latin-1", errors="replace")
