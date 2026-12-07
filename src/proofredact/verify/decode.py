"""Term matching and PDF string decoding.

PDF strings are decoded with pikepdf (UTF-16 when a BOM is present, otherwise
PDFDocEncoding). Stream and file bytes are searched as UTF-8, Latin-1, and
UTF-16 with and without a BOM. Matching is a substring test; case-insensitive
mode uses :meth:`str.casefold`.
"""

from __future__ import annotations

import pikepdf

from proofredact.verify.const import MAX_SNIPPET

_PRINTABLE_LIMIT = 80


def text_contains(haystack: str, needle: str, *, case_insensitive: bool) -> bool:
    """Return True when ``needle`` is a substring of ``haystack``."""

    if not needle or not haystack:
        return False
    if case_insensitive:
        return needle.casefold() in haystack.casefold()
    return needle in haystack


def snippet(haystack: str, needle: str, *, case_insensitive: bool) -> str:
    """Return a short printable window around the first match."""

    if not haystack:
        return ""
    idx, length = _match_span(haystack, needle, case_insensitive=case_insensitive)
    if idx < 0:
        window = haystack[:MAX_SNIPPET]
    else:
        start = max(0, idx - 24)
        end = min(len(haystack), idx + max(length, 1) + 24)
        window = haystack[start:end]
    cleaned = "".join(ch if ch.isprintable() else " " for ch in window)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > MAX_SNIPPET:
        cleaned = cleaned[:MAX_SNIPPET]
    return cleaned


def _match_span(haystack: str, needle: str, *, case_insensitive: bool) -> tuple[int, int]:
    if not needle:
        return -1, 0
    if not case_insensitive:
        idx = haystack.find(needle)
        return (idx, len(needle)) if idx >= 0 else (-1, 0)
    folded = haystack.casefold()
    want = needle.casefold()
    idx = folded.find(want)
    if idx < 0:
        return -1, 0
    if len(folded) == len(haystack):
        return idx, len(want)
    # casefold can change length (for example ß -> ss). Approximate the origin.
    scale = len(haystack) / len(folded)
    origin = min(len(haystack) - 1, int(idx * scale))
    return origin, len(needle)


def describe_pdf_string(obj: pikepdf.String) -> tuple[str, str]:
    """Decode one PDF string and name the encoding that applied.

    pikepdf exposes the raw bytes (BOM included) and the Unicode value. Hex
    versus literal is only visible in the serialized form pikepdf produces;
    both decodings are still listed in ``encodings_checked``.
    """

    raw = obj.as_bytes()
    text = unicode_from_pdf_bytes(raw)
    return text, encoding_of_pdf_bytes(raw, serialized=_unparsed(obj))


def encoding_of_pdf_bytes(raw: bytes, *, serialized: bytes = b"") -> str:
    """Name the encoding of raw PDF string bytes."""

    if raw.startswith(b"\xfe\xff"):
        return "utf-16-be-bom"
    if raw.startswith(b"\xff\xfe"):
        return "utf-16-le-bom"
    if _utf16be_without_bom(raw):
        return "utf-16-be"
    if serialized.startswith(b"<"):
        return "pdf-hex-decoded"
    return "pdf-literal-decoded"


def unicode_from_pdf_bytes(raw: bytes) -> str:
    """Decode PDF string bytes, including UTF-16BE that omits the BOM.

    A BOM selects UTF-16BE or UTF-16LE. An even-length string that contains a
    NUL and no BOM is the other pattern office tools write: UTF-16BE without
    a byte order mark. pikepdf's ``as_str`` leaves those NULs in place, so a
    search for the characters would miss the word.
    """

    if not raw:
        return ""
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", "replace")
    if _utf16be_without_bom(raw):
        return raw.decode("utf-16-be", "replace")
    try:
        return pikepdf.String(raw).as_str()
    except Exception:
        return raw.decode("latin-1", errors="replace")


def _utf16be_without_bom(raw: bytes) -> bool:
    return (
        len(raw) >= 4
        and len(raw) % 2 == 0
        and b"\x00" in raw
        and not raw.startswith((b"\xfe\xff", b"\xff\xfe"))
    )


def decode_pdf_bytes(raw: bytes) -> str:
    """Decode raw PDF string bytes the way a reader would."""

    return unicode_from_pdf_bytes(raw)


def find_in_bytes(
    data: bytes | memoryview, needle: str, *, case_insensitive: bool
) -> tuple[str, str] | None:
    """Search binary data. Return ``(encoding, snippet)`` for the first hit.

    Encodings are tried in the public report order. UTF-8 and Latin-1 are
    tried before UTF-16 so an ASCII term is reported as UTF-8.
    """

    if not needle or not data:
        return None
    blob = bytes(data) if isinstance(data, memoryview) else data
    checks = (
        ("utf-8", _utf8_hit),
        ("latin-1", _latin1_hit),
        ("utf-16-be", lambda b, n, ci: _utf16_hit(b, n, "utf-16-be", ci)),
        ("utf-16-le", lambda b, n, ci: _utf16_hit(b, n, "utf-16-le", ci)),
        ("utf-16-be-bom", lambda b, n, ci: _utf16_bom_hit(b, n, "be", ci)),
        ("utf-16-le-bom", lambda b, n, ci: _utf16_bom_hit(b, n, "le", ci)),
    )
    for encoding, check in checks:
        if check(blob, needle, case_insensitive):
            return encoding, _bytes_snippet(blob, needle, encoding, case_insensitive)
    return None


def _unparsed(obj: pikepdf.String) -> bytes:
    try:
        return obj.unparse()
    except Exception:
        return b""


def _utf8_hit(data: bytes, needle: str, case_insensitive: bool) -> bool:
    if not case_insensitive:
        try:
            return needle.encode("utf-8") in data
        except UnicodeEncodeError:
            return False
    # errors="replace" keeps valid sequences intact and will not join bytes
    # across an invalid sequence into a false ASCII match.
    text = data.decode("utf-8", errors="replace")
    return text_contains(text, needle, case_insensitive=True)


def _latin1_hit(data: bytes, needle: str, case_insensitive: bool) -> bool:
    if not case_insensitive:
        try:
            encoded = needle.encode("latin-1")
        except UnicodeEncodeError:
            return False
        return encoded in data
    return text_contains(data.decode("latin-1"), needle, case_insensitive=True)


def _utf16_hit(data: bytes, needle: str, encoding: str, case_insensitive: bool) -> bool:
    if len(data) < 2:
        return False
    if not case_insensitive:
        try:
            return needle.encode(encoding) in data
        except UnicodeEncodeError:
            return False
    even = data[: len(data) - (len(data) % 2)]
    text = even.decode(encoding, errors="replace")
    return text_contains(text, needle, case_insensitive=True)


def _utf16_bom_hit(data: bytes, needle: str, endian: str, case_insensitive: bool) -> bool:
    bom = b"\xfe\xff" if endian == "be" else b"\xff\xfe"
    encoding = "utf-16-be" if endian == "be" else "utf-16-le"
    if not case_insensitive:
        try:
            encoded = bom + needle.encode(encoding)
        except UnicodeEncodeError:
            return False
        return encoded in data
    start = 0
    # Cap BOM scans. Binary data can contain the two BOM bytes by chance.
    for _ in range(32):
        idx = data.find(bom, start)
        if idx < 0:
            return False
        chunk = data[idx + 2 : idx + 2 + 1_000_000]
        if _utf16_hit(chunk, needle, encoding, True):
            return True
        start = idx + 2
    return False


def _bytes_snippet(
    data: bytes, needle: str, encoding: str, case_insensitive: bool
) -> str:
    """Best-effort printable window. Never raises."""

    try:
        if encoding == "latin-1":
            text = data.decode("latin-1")
        elif encoding == "utf-8":
            text = data.decode("utf-8", errors="replace")
        elif encoding in {"utf-16-be", "utf-16-le"}:
            even = data[: len(data) - (len(data) % 2)]
            text = even.decode(encoding, errors="replace")
        elif encoding == "utf-16-be-bom":
            text = _bom_text(data, b"\xfe\xff", "utf-16-be")
        elif encoding == "utf-16-le-bom":
            text = _bom_text(data, b"\xff\xfe", "utf-16-le")
        else:
            text = data.decode("latin-1", errors="replace")
    except Exception:
        text = ""
    if len(text) > 4000:
        # Snippets only need the match. Avoid casefolding multi-megabyte blobs
        # twice when the caller already knows the term is present.
        folded_needle = needle.casefold() if case_insensitive else needle
        probe = text.casefold() if case_insensitive else text
        idx = probe.find(folded_needle)
        if idx < 0:
            text = text[:_PRINTABLE_LIMIT]
        else:
            text = text[max(0, idx - 40) : idx + len(needle) + 40]
    return snippet(text, needle, case_insensitive=case_insensitive)


def _bom_text(data: bytes, bom: bytes, encoding: str) -> str:
    idx = data.find(bom)
    if idx < 0:
        return ""
    chunk = data[idx + 2 : idx + 2 + 4000]
    even = chunk[: len(chunk) - (len(chunk) % 2)]
    return even.decode(encoding, errors="replace")
