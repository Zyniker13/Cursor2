"""Search the raw PDF for text that a parser drops.

Compressed stream bodies are excluded. Flate and other compression filters can
contain a short ASCII term by chance, and those bytes are not the document
text. Uncompressed streams and every byte outside a stream are searched. PDF
literal and hex strings in those regions are decoded before matching, which is
what catches an old incremental revision that is still sitting in the file.

``%%EOF`` is counted across the whole file. A count other than one means more
than one revision (or a file that is not a single complete PDF).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from proofredact.verify.decode import decode_pdf_bytes, encoding_of_pdf_bytes

_MAX_STRINGS = 50_000
_MAX_LITERAL = 2_000_000
_MAX_HEX_DIGITS = 4_000_000

# Compression and image/crypt filters. ASCII85 and ASCIIHex are encodings of
# the payload, not compression, so a stream that uses only those is searched.
_COMPRESSION = (
    b"FlateDecode",
    b"LZWDecode",
    b"RunLengthDecode",
    b"DCTDecode",
    b"CCITTFaxDecode",
    b"JBIG2Decode",
    b"JPXDecode",
    b"Crypt",
    b"Fl",
    b"LZW",
    b"RL",
    b"DCT",
    b"CCF",
)

_FILTER_VALUE = re.compile(rb"/Filter\b\s*(\[[^\]]*\]|/[A-Za-z0-9]+)")
_LENGTH_DIRECT = re.compile(rb"/Length\b\s+(\d+)\b(?!\s+\d+\s+R\b)")
_NAME_TOKEN = re.compile(rb"/([A-Za-z0-9]+)")


@dataclass
class RawIndex:
    """Plaintext regions of one PDF byte string."""

    eof_count: int
    ranges: list[tuple[int, int]] = field(default_factory=list)
    strings: list[tuple[str, str]] = field(default_factory=list)
    truncated: bool = False


def index_raw_pdf(data: bytes) -> RawIndex:
    """Index uncompressed bytes and the PDF strings stored in them."""

    eof_count = data.count(b"%%EOF")
    excluded = _compressed_ranges(data)
    ranges = _complement(len(data), excluded)
    strings: list[tuple[str, str]] = []
    truncated = False
    for start, end in ranges:
        found, hit_cap = _strings_in_range(data, start, end, _MAX_STRINGS - len(strings))
        strings.extend(found)
        if hit_cap:
            truncated = True
            break
    return RawIndex(
        eof_count=eof_count, ranges=ranges, strings=strings, truncated=truncated
    )


def _compressed_ranges(data: bytes) -> list[tuple[int, int]]:
    """Return ``[start, end)`` bodies of streams that are not plaintext."""

    ranges: list[tuple[int, int]] = []
    position = 0
    limit = len(data)
    while position < limit:
        found = data.find(b"stream", position)
        if found < 0:
            break
        if not _is_stream_keyword(data, found):
            position = found + 1
            continue
        dictionary = _dictionary_before(data, found)
        if dictionary is None:
            position = found + 6
            continue
        dict_start, dict_end = dictionary
        body = _stream_body(data, found, data[dict_start:dict_end])
        if body is None:
            position = found + 6
            continue
        body_start, body_end = body
        if _dictionary_is_compressed(data[dict_start:dict_end]):
            ranges.append((body_start, body_end))
        position = body_end
    return _merge(ranges)


def _is_stream_keyword(data: bytes, index: int) -> bool:
    """True when ``index`` points at a real ``stream`` keyword.

    ``endstream`` contains the same letters and must not count. The keyword
    has to be delimited and followed by a line break, matching the PDF spec.
    """

    if index < 0 or index + 6 > len(data):
        return False
    if data[index : index + 9] == b"endstream":
        return False
    if index >= 3 and data[index - 3 : index] == b"end":
        return False
    if index > 0 and data[index - 1] not in b" \t\r\n":
        return False
    after = index + 6
    if after >= len(data) or data[after] not in b"\r\n":
        return False
    return True


def _dictionary_before(data: bytes, stream_at: int) -> tuple[int, int] | None:
    """Return the ``<<...>>`` immediately before a stream keyword."""

    cursor = stream_at - 1
    while cursor >= 0 and data[cursor] in b" \t\r\n":
        cursor -= 1
    if cursor < 1 or data[cursor - 1 : cursor + 1] != b">>":
        return None
    end = cursor + 1
    start = _matching_dict_open(data, cursor - 1)
    if start is None:
        return None
    return start, end


def _matching_dict_open(data: bytes, close_lt_index: int) -> int | None:
    """Walk backward from the ``>`` of a closing ``>>`` to its ``<<``."""

    depth = 0
    index = close_lt_index
    while index > 0:
        pair = data[index - 1 : index + 1]
        if pair == b">>":
            depth += 1
            index -= 2
            continue
        if pair == b"<<":
            depth -= 1
            index -= 2
            if depth == 0:
                return index
            continue
        index -= 1
    return None


def _stream_body(data: bytes, stream_at: int, dictionary: bytes) -> tuple[int, int] | None:
    """Return the byte span of a stream body, exclusive of ``endstream``."""

    after = stream_at + 6
    if data[after : after + 2] == b"\r\n":
        start = after + 2
    elif after < len(data) and data[after] in b"\r\n":
        start = after + 1
    else:
        return None
    length = _direct_length(dictionary)
    if length is not None and start + length <= len(data):
        end = start + length
        if _endstream_follows(data, end):
            return start, end
    end = _find_endstream(data, start)
    if end is None:
        return None
    return start, end


def _direct_length(dictionary: bytes) -> int | None:
    match = _LENGTH_DIRECT.search(dictionary)
    if match is None:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def _endstream_follows(data: bytes, position: int) -> bool:
    index = position
    limit = min(len(data), position + 8)
    while index < limit and data[index] in b" \t\r\n":
        index += 1
    return data.startswith(b"endstream", index)


def _find_endstream(data: bytes, start: int) -> int | None:
    position = start
    while position < len(data):
        found = data.find(b"endstream", position)
        if found < 0:
            return None
        before_ok = found == 0 or data[found - 1] in b" \t\r\n"
        after = found + 9
        after_ok = after >= len(data) or data[after] in b" \t\r\n<>[]/%"
        if before_ok and after_ok:
            return found
        position = found + 9
    return None


def _dictionary_is_compressed(dictionary: bytes) -> bool:
    """True when ``/Filter`` names a compression filter.

    A missing filter, or only ASCIIHex/ASCII85, leaves plaintext (or an
    encoding of plaintext) in the body. Those bodies stay in the search.
    """

    if b"/Length" not in dictionary and b"/Filter" not in dictionary:
        return False
    match = _FILTER_VALUE.search(dictionary)
    if match is None:
        return False
    value = match.group(1)
    names = {item for item in _NAME_TOKEN.findall(value)}
    # Longest-name check: ``Fl`` must not match inside ``FlateDecode`` because
    # both are listed, and either one means compression.
    return any(name in names for name in _COMPRESSION)


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not ranges:
        return []
    ordered = sorted(ranges)
    merged = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _complement(size: int, excluded: list[tuple[int, int]]) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    cursor = 0
    for start, end in excluded:
        if start > cursor:
            ranges.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < size:
        ranges.append((cursor, size))
    return [(start, end) for start, end in ranges if end > start]


def _strings_in_range(
    data: bytes, start: int, end: int, budget: int
) -> tuple[list[tuple[str, str]], bool]:
    """Decode PDF literal and hex strings that lie entirely inside ``[start, end)``."""

    found: list[tuple[str, str]] = []
    if budget <= 0:
        return found, True
    index = start
    while index < end:
        current = data[index]
        if current == 0x25:  # %
            while index < end and data[index] not in b"\r\n":
                index += 1
            continue
        if current == 0x28:  # (
            parsed = _parse_literal(data, index, end)
            if parsed is None:
                index += 1
                continue
            raw, nxt = parsed
            _append_string(found, raw, hex_form=False)
            index = nxt
            if len(found) >= budget:
                return found, True
            continue
        if current == 0x3C and index + 1 < end and data[index + 1] != 0x3C:  # <
            parsed = _parse_hex(data, index, end)
            if parsed is None:
                index += 1
                continue
            raw, nxt = parsed
            _append_string(found, raw, hex_form=True)
            index = nxt
            if len(found) >= budget:
                return found, True
            continue
        index += 1
    return found, False


def _append_string(found: list[tuple[str, str]], raw: bytes, *, hex_form: bool) -> None:
    if not raw:
        return
    text = decode_pdf_bytes(raw)
    if not text:
        return
    if raw.startswith(b"\xfe\xff") or raw.startswith(b"\xff\xfe"):
        encoding = encoding_of_pdf_bytes(raw)
    elif hex_form:
        encoding = "pdf-hex-decoded"
    else:
        encoding = "pdf-literal-decoded"
    found.append((text, encoding))


def _parse_literal(data: bytes, start: int, limit: int) -> tuple[bytes, int] | None:
    """Parse a PDF literal string starting at ``(``. Return decoded bytes and end."""

    index = start + 1
    out = bytearray()
    depth = 1
    while index < limit:
        if len(out) > _MAX_LITERAL:
            return None
        current = data[index]
        if current == 0x5C:  # backslash
            index += 1
            if index >= limit:
                return None
            escaped = data[index]
            mapped = {
                0x6E: 0x0A,  # n
                0x72: 0x0D,  # r
                0x74: 0x09,  # t
                0x62: 0x08,  # b
                0x66: 0x0C,  # f
                0x28: 0x28,  # (
                0x29: 0x29,  # )
                0x5C: 0x5C,  # \
            }.get(escaped)
            if mapped is not None:
                out.append(mapped)
                index += 1
                continue
            if escaped in b"\r\n":
                if escaped == 0x0D and index + 1 < limit and data[index + 1] == 0x0A:
                    index += 2
                else:
                    index += 1
                continue
            if escaped in b"01234567":
                digits = bytearray((escaped,))
                index += 1
                for _ in range(2):
                    if index < limit and data[index] in b"01234567":
                        digits.append(data[index])
                        index += 1
                    else:
                        break
                out.append(int(digits, 8) & 0xFF)
                continue
            out.append(escaped)
            index += 1
            continue
        if current == 0x28:  # (
            depth += 1
            out.append(current)
            index += 1
            continue
        if current == 0x29:  # )
            depth -= 1
            index += 1
            if depth == 0:
                return bytes(out), index
            out.append(current)
            continue
        out.append(current)
        index += 1
    return None


def _parse_hex(data: bytes, start: int, limit: int) -> tuple[bytes, int] | None:
    """Parse a PDF hex string starting at ``<`` (not ``<<``)."""

    index = start + 1
    digits = bytearray()
    while index < limit:
        current = data[index]
        if current == 0x3E:  # >
            break
        if current in b" \t\r\n\f\x00":
            index += 1
            continue
        if current in b"0123456789abcdefABCDEF":
            digits.append(current)
            if len(digits) > _MAX_HEX_DIGITS:
                return None
            index += 1
            continue
        return None
    else:
        return None
    if index >= limit or data[index] != 0x3E:
        return None
    index += 1
    if not digits:
        return b"", index
    if len(digits) % 2 == 1:
        digits.append(ord("0"))
    try:
        return bytes.fromhex(digits.decode("ascii")), index
    except ValueError:
        return None
