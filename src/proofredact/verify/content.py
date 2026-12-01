"""Reconstruct text from PDF content streams.

Text-showing operators inside one ``BT``/``ET`` block are concatenated.
``TJ`` kerning numbers are ignored, so a word split across string operands is
still one word. Each operand is also retained on its own. Marked-content
``ActualText``, ``Alt``, and ``E`` values are returned separately; they are
structure attributes, not painted text.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pikepdf

from proofredact.verify.decode import unicode_from_pdf_bytes

_TEXT_OPERATORS = {"Tj", "'", '"', "TJ"}
_STRUCTURE_KEYS = {"/ActualText", "/Alt", "/E"}


@dataclass
class ParsedContent:
    """Text recovered from one parsed content stream."""

    blocks: list[str] = field(default_factory=list)
    operands: list[pikepdf.String] = field(default_factory=list)
    structure: list[pikepdf.String] = field(default_factory=list)
    inline_count: int = 0
    inline_payloads: list[bytes] = field(default_factory=list)


def parse_instructions(instructions: list) -> ParsedContent:
    """Walk instructions from :func:`pikepdf.parse_content_stream`."""

    parsed = ParsedContent()
    block: list[str] = []
    in_text = False
    saw_text_block = False

    for instruction in instructions:
        try:
            operator = str(instruction.operator)
        except Exception:
            continue
        if operator == "INLINE IMAGE" or type(instruction).__name__ == "ContentStreamInlineImage":
            parsed.inline_count += 1
            payload = _inline_payload(instruction)
            if payload:
                parsed.inline_payloads.append(payload)
            continue
        if operator == "BT":
            saw_text_block = True
            in_text = True
            block = []
            continue
        if operator == "ET":
            parsed.blocks.append("".join(block))
            block = []
            in_text = False
            continue

        operands = _operands(instruction)
        content_strings: list[pikepdf.String] = []
        for operand in operands:
            _collect_strings(operand, content_strings, parsed.structure)
        parsed.operands.extend(content_strings)

        if operator not in _TEXT_OPERATORS:
            continue
        shown = _shown_text(operator, operands)
        if shown is None:
            continue
        if in_text or not saw_text_block:
            block.append(shown)
        else:
            # Text-showing operator outside a text object. Keep it as its own
            # block so the bytes are still searched.
            parsed.blocks.append(shown)

    if block:
        parsed.blocks.append("".join(block))
    parsed.blocks = [part for part in parsed.blocks if part]
    return parsed


def strip_payloads(data: bytes, payloads: list[bytes]) -> bytes:
    """Remove inline-image byte spans from a decompressed content stream.

    Those bytes are image samples. Searching them as page text produces false
    hits; image presence is reported separately.
    """

    if not payloads or not data:
        return data
    stripped = data
    for payload in payloads:
        if not payload:
            continue
        idx = stripped.find(payload)
        if idx >= 0:
            stripped = stripped[:idx] + b" " + stripped[idx + len(payload) :]
    return stripped


def _operands(instruction) -> list:
    try:
        return list(instruction.operands)
    except Exception:
        return []


def _inline_payload(instruction) -> bytes:
    image = getattr(instruction, "iimage", None)
    if image is None:
        return b""
    try:
        return image.read_raw_bytes()
    except Exception:
        return b""


def _collect_strings(
    obj, content: list[pikepdf.String], structure: list[pikepdf.String]
) -> None:
    if isinstance(obj, pikepdf.String):
        content.append(obj)
        return
    if isinstance(obj, pikepdf.Array):
        for item in obj:
            _collect_strings(item, content, structure)
        return
    if isinstance(obj, pikepdf.Dictionary):
        for key, value in obj.items():
            if str(key) in _STRUCTURE_KEYS:
                _collect_into(value, structure)
            else:
                _collect_strings(value, content, structure)


def _collect_into(obj, sink: list[pikepdf.String]) -> None:
    if isinstance(obj, pikepdf.String):
        sink.append(obj)
        return
    if isinstance(obj, pikepdf.Array):
        for item in obj:
            _collect_into(item, sink)
        return
    if isinstance(obj, pikepdf.Dictionary):
        for value in obj.values():
            _collect_into(value, sink)


def _shown_text(operator: str, operands: list) -> str | None:
    """Concatenate the string operands of one text-showing operator."""

    if operator in {"Tj", "'"}:
        return _join(operands)
    if operator == '"':
        # aw ac string
        return _join(operands[-1:]) if operands else ""
    if operator == "TJ" and operands:
        return _join([operands[0]])
    return None


def _join(values: list) -> str:
    parts: list[str] = []
    for value in values:
        _append_text(value, parts)
    return "".join(parts)


def _append_text(obj, parts: list[str]) -> None:
    if isinstance(obj, pikepdf.String):
        try:
            parts.append(unicode_from_pdf_bytes(obj.as_bytes()))
        except Exception:
            parts.append(str(obj))
        return
    if isinstance(obj, pikepdf.Array):
        for item in obj:
            _append_text(item, parts)
        return
    if isinstance(obj, pikepdf.Dictionary):
        for key, value in obj.items():
            if str(key) in _STRUCTURE_KEYS:
                continue
            _append_text(value, parts)
