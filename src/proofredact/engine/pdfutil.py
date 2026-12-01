"""Small PDF helpers shared by the redaction engine.

String matching is substring matching. Case folding is used only when the
caller asks for it. Passwords never appear in this module.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

import pikepdf
from pikepdf import ObjectType

from proofredact.models import MatchKind

# Filters qpdf can decode or safely pass through. /Crypt and private names
# are treated as unknown because the plaintext is not visible.
DECODABLE_FILTERS = frozenset(
    {
        "/ASCIIHexDecode",
        "/ASCII85Decode",
        "/LZWDecode",
        "/FlateDecode",
        "/RunLengthDecode",
        "/CCITTFaxDecode",
        "/JBIG2Decode",
        "/DCTDecode",
        "/JPXDecode",
    }
)

TEXT_SHOWING = frozenset({b"Tj", b"TJ", b"'", b'"'})


def type_code(obj: object) -> ObjectType | None:
    if isinstance(obj, pikepdf.Object):
        return obj._type_code
    return None


def is_stream(obj: object) -> bool:
    return type_code(obj) == ObjectType.stream


def is_dictionary(obj: object) -> bool:
    return type_code(obj) in (ObjectType.dictionary, ObjectType.stream)


def is_array(obj: object) -> bool:
    return type_code(obj) == ObjectType.array


def is_pdf_string(obj: object) -> bool:
    return type_code(obj) == ObjectType.string


def string_text(obj: object) -> str:
    """Decode a PDF string, including UTF-16 with or without a BOM."""

    if isinstance(obj, str):
        return obj
    if is_pdf_string(obj):
        try:
            raw = obj.as_bytes()  # type: ignore[attr-defined]
        except Exception:
            raw = b""
        if isinstance(raw, bytes) and _utf16be_without_bom(raw):
            return raw.decode("utf-16-be", "replace")
        return obj.as_str()  # type: ignore[attr-defined]
    if isinstance(obj, bytes):
        return decode_bytes(obj)
    return ""


def _utf16be_without_bom(raw: bytes) -> bool:
    """Office tools sometimes store UTF-16BE and omit the FE FF BOM."""

    return (
        len(raw) >= 4
        and len(raw) % 2 == 0
        and b"\x00" in raw
        and not raw.startswith((b"\xfe\xff", b"\xff\xfe"))
    )


def decode_bytes(data: bytes) -> str:
    if data.startswith((b"\xfe\xff", b"\xff\xfe")):
        try:
            return data.decode("utf-16")
        except UnicodeError:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeError:
        return data.decode("latin-1", errors="replace")


def name_of(obj: object) -> str:
    if obj is None:
        return ""
    text = str(obj)
    if text and not text.startswith("/"):
        return "/" + text
    return text


def object_number(obj: object) -> int | None:
    try:
        if isinstance(obj, pikepdf.Object) and obj.is_indirect:
            number = int(obj.objgen[0])
            return number or None
    except (AttributeError, TypeError, ValueError):
        return None
    return None


def contains_term(text: str, terms: list[str], case_insensitive: bool) -> bool:
    if not text:
        return False
    if case_insensitive:
        haystack = text.casefold()
        return any(term.casefold() in haystack for term in terms)
    return any(term in text for term in terms)


def terms_in(text: str, terms: list[str], case_insensitive: bool) -> list[str]:
    if not text:
        return []
    if case_insensitive:
        haystack = text.casefold()
        return [term for term in terms if term.casefold() in haystack]
    return [term for term in terms if term in text]


def _encoded_forms(term: str) -> Iterator[bytes]:
    yield term.encode("utf-8")
    yield term.encode("utf-16-be")
    yield term.encode("utf-16-le")
    yield b"\xfe\xff" + term.encode("utf-16-be")
    try:
        yield term.encode("latin-1")
    except UnicodeEncodeError:
        return


def bytes_contain(data: bytes, terms: list[str], case_insensitive: bool) -> bool:
    """True when decompressed bytes hold a term as contiguous text.

    Latin-1 covers PDF literal bytes. UTF-16 is checked by decoding a
    leading BOM and by searching for the term's UTF-16 encoding. A sliding
    decode of every code unit is intentionally not done: short terms would
    match random binary.
    """

    if not data:
        return False
    texts = [data.decode("latin-1")]
    if data.startswith((b"\xfe\xff", b"\xff\xfe")):
        try:
            texts.append(data.decode("utf-16"))
        except UnicodeError:
            pass
    try:
        texts.append(data.decode("utf-8"))
    except UnicodeError:
        pass
    if any(contains_term(text, terms, case_insensitive) for text in texts):
        return True
    variants: list[str] = []
    for term in terms:
        variants.append(term)
        if case_insensitive:
            variants.append(term.casefold())
            variants.append(term.lower())
            variants.append(term.upper())
    for variant in variants:
        for encoded in _encoded_forms(variant):
            if encoded and encoded in data:
                return True
    return False


def iter_filters(stream: pikepdf.Object) -> Iterator[str]:
    filters = stream.get("/Filter")
    if filters is None:
        return
    if is_array(filters):
        for item in filters:
            yield name_of(item)
        return
    yield name_of(filters)


def unknown_filters(stream: pikepdf.Object) -> list[str]:
    return [name for name in iter_filters(stream) if name not in DECODABLE_FILTERS]


def read_stream(stream: pikepdf.Object) -> bytes | None:
    try:
        return stream.read_bytes()
    except pikepdf.PdfError:
        return None


def operator_bytes(instruction: object) -> bytes:
    operator = instruction.operator  # type: ignore[attr-defined]
    if isinstance(operator, bytes):
        return bytes(operator)
    return str(operator).encode("latin-1", errors="ignore")


def is_inline_image(instruction: object) -> bool:
    return operator_bytes(instruction) == b"INLINE IMAGE"


def classify_path(keys: tuple[str, ...]) -> MatchKind:
    names = set(keys)
    if "/JS" in names:
        return MatchKind.JAVASCRIPT
    if "/Metadata" in names:
        return MatchKind.XMP
    if "/EmbeddedFiles" in names or "/EmbeddedFile" in names or "/EF" in names:
        return MatchKind.EMBEDDED_FILE
    if "/Outlines" in names:
        return MatchKind.OUTLINE
    if "/Annots" in names or "/Annot" in names:
        return MatchKind.ANNOTATION
    if "/AcroForm" in names or "/Fields" in names:
        return MatchKind.FORM
    if "/StructTreeRoot" in names or "/ActualText" in names or "/Alt" in names:
        return MatchKind.STRUCTURE
    if "/Info" in names:
        return MatchKind.METADATA
    if "/Contents" in names:
        return MatchKind.CONTENT_STREAM
    return MatchKind.OTHER


def path_detail(keys: tuple[str, ...]) -> str:
    if not keys:
        return "trailer"
    return " ".join(keys[-4:])[:180]


def visit_objects(
    pdf: pikepdf.Pdf,
    visitor: Callable[[object, tuple[str, ...], object | None, object], None],
) -> None:
    """Walk the trailer graph once, including shared and cyclic objects.

    ``visitor(obj, path, parent, key)`` sees every object. ``parent[key]``
    is ``obj`` when ``parent`` is not None. Children are snapshotted before
    the visitor runs so a visitor may replace a value it is given.
    """

    seen = pikepdf.ObjectSet()
    stack: list[tuple[object, tuple[str, ...], object | None, object]] = [
        (pdf.trailer, (), None, None)
    ]
    while stack:
        obj, path, parent, key = stack.pop()
        if obj is None:
            continue
        code = type_code(obj)
        if code in (ObjectType.array, ObjectType.dictionary, ObjectType.stream):
            try:
                if not seen.add(obj):  # type: ignore[arg-type]
                    continue
            except TypeError:
                continue
        children: list[tuple[object, tuple[str, ...], object, object]] = []
        if code == ObjectType.array:
            for index in range(len(obj)):  # type: ignore[arg-type]
                children.append(
                    (obj[index], path + (f"[{index}]",), obj, index)  # type: ignore[index]
                )
        elif code in (ObjectType.dictionary, ObjectType.stream):
            for name in list(obj.keys()):  # type: ignore[attr-defined]
                children.append(
                    (obj[name], path + (str(name),), obj, name)  # type: ignore[index]
                )
        visitor(obj, path, parent, key)
        stack.extend(reversed(children))
