"""Decode PDF streams with the filters pikepdf can actually undo.

``StreamDecodeLevel.generalized`` undoes Flate, LZW, ASCII85, and ASCIIHex.
``specialized`` also undoes RunLength. DCT (JPEG) is not undone to pixels;
the JPEG byte stream is what can still carry a comment or EXIF string, and
pixel text is reported separately as ``images_not_ocr``. Any other filter is
unknown: the payload is not searched, and the caller records a blocking risk.
"""

from __future__ import annotations

import pikepdf
from pikepdf import StreamDecodeLevel

_GENERAL = {
    "/FlateDecode",
    "/Fl",
    "/LZWDecode",
    "/LZW",
    "/ASCII85Decode",
    "/A85",
    "/ASCIIHexDecode",
    "/AHx",
}
_RUNLENGTH = {"/RunLengthDecode", "/RL"}
_DCT = {"/DCTDecode", "/DCT"}
_KNOWN = _GENERAL | _RUNLENGTH | _DCT


def has_unknown_filter(stream: pikepdf.Stream) -> bool:
    """True when ``/Filter`` names something this module will not decompress."""

    return any(name not in _KNOWN for name in stream_filter_names(stream))


def stream_filter_names(stream: pikepdf.Stream) -> list[str]:
    """Return ``/Filter`` names, each with a leading slash."""

    try:
        filters = stream.get("/Filter")
    except Exception:
        return []
    if filters is None:
        return []
    if isinstance(filters, pikepdf.Array):
        return [_normalize(item) for item in filters]
    return [_normalize(filters)]


def read_stream(stream: pikepdf.Stream) -> tuple[bytes | None, str | None, list[str]]:
    """Return ``(payload, problem, filter_names)``.

    ``problem`` is ``None`` on success, ``"unknown"`` when a filter is not one
    we can decompress, and ``"parse"`` when a known filter fails to decode.
    """

    names = stream_filter_names(stream)
    unknown = [name for name in names if name not in _KNOWN]
    if unknown:
        return None, "unknown", names
    try:
        payload = _decode(stream, names)
    except Exception:
        return None, "parse", names
    if payload is None:
        return None, "parse", names
    return payload, None, names


def _decode(stream: pikepdf.Stream, names: list[str]) -> bytes | None:
    if not names:
        return stream.read_bytes(StreamDecodeLevel.generalized)
    if any(name in _DCT for name in names):
        if all(name in _GENERAL or name in _DCT for name in names):
            try:
                return stream.read_bytes(StreamDecodeLevel.generalized)
            except Exception:
                if all(name in _DCT for name in names):
                    return stream.read_raw_bytes()
                raise
        if all(name in _DCT for name in names):
            return stream.read_raw_bytes()
        return stream.read_bytes(StreamDecodeLevel.all)
    level = (
        StreamDecodeLevel.specialized
        if any(name in _RUNLENGTH for name in names)
        else StreamDecodeLevel.generalized
    )
    return stream.read_bytes(level)


def _normalize(item: object) -> str:
    text = str(item)
    if not text.startswith("/"):
        return "/" + text
    return text
