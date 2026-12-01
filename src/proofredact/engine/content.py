"""Remove text from PDF content streams by deleting text-showing operands.

Black rectangles are not drawn. A term split across the strings of one
``TJ`` array, or across ``Tj`` operators inside one ``BT``...``ET`` block,
is removed by blanking those operands even when the raw stream never
contains the term as contiguous bytes.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pikepdf
from pikepdf import ObjectType

from proofredact.engine.pdfutil import (
    TEXT_SHOWING,
    bytes_contain,
    contains_term,
    is_array,
    is_dictionary,
    is_inline_image,
    is_pdf_string,
    is_stream,
    name_of,
    operator_bytes,
    read_stream,
    string_text,
    type_code,
)
from proofredact.engine.report import RiskLog


@dataclass
class Scope:
    kind: str
    content: object
    resources: object
    page: object


@dataclass
class Piece:
    instr_index: int
    path: tuple[object, ...]
    text: str


@dataclass
class Prepared:
    scope: object
    instructions: list[object]
    blanks: dict[int, set[tuple[object, ...]]] = field(default_factory=dict)
    shown: list[Piece] = field(default_factory=list)
    page_key: tuple[object, ...] = ()
    wiped: bool = False


def page_number(scope: object) -> int | None:
    page = getattr(scope, "page", None)
    if page is None:
        return None
    try:
        return int(page.index) + 1
    except (AttributeError, TypeError, ValueError, RuntimeError):
        return None


def page_key(scope: object) -> tuple[object, ...]:
    page = getattr(scope, "page", None)
    if page is not None:
        try:
            return ("page", page.obj.objgen)
        except (AttributeError, TypeError, RuntimeError):
            return ("page", id(page))
    return ("detached", id(scope))


def iter_string_paths(operand: object, prefix: tuple[object, ...]):
    code = type_code(operand)
    if code == ObjectType.string or is_pdf_string(operand):
        yield prefix, string_text(operand)
        return
    if code == ObjectType.array:
        for index, item in enumerate(operand):  # type: ignore[arg-type]
            yield from iter_string_paths(item, prefix + (index,))
        return
    if code == ObjectType.dictionary:
        for key in operand.keys():  # type: ignore[attr-defined]
            yield from iter_string_paths(operand[key], prefix + (str(key),))


def instruction_strings(instruction: object):
    if is_inline_image(instruction):
        return
    for index, operand in enumerate(list(instruction.operands)):  # type: ignore[attr-defined]
        yield from iter_string_paths(operand, (index,))


def instruction_shown(index: int, instruction: object) -> list[Piece]:
    if is_inline_image(instruction):
        return []
    operator = operator_bytes(instruction)
    if operator not in TEXT_SHOWING:
        return []
    operands = list(instruction.operands)  # type: ignore[attr-defined]
    if not operands:
        return []
    if operator in (b"Tj", b"'"):
        paths = iter_string_paths(operands[0], (0,))
    elif operator == b'"':
        last = len(operands) - 1
        paths = iter_string_paths(operands[last], (last,))
    else:
        paths = iter_string_paths(operands[0], (0,))
    return [Piece(index, path, text) for path, text in paths]


def matching_indexes(
    texts: list[str], terms: list[str], case_insensitive: bool
) -> set[int]:
    """Indexes of pieces whose text overlaps a term in the concatenation.

    Ranges are measured on the casefolded pieces when folding is on, because
    casefold can change the length of a piece.
    """

    folded = [text.casefold() if case_insensitive else text for text in texts]
    ranges: list[tuple[int, int]] = []
    cursor = 0
    for part in folded:
        ranges.append((cursor, cursor + len(part)))
        cursor += len(part)
    if cursor == 0:
        return set()
    haystack = "".join(folded)
    needles = [term.casefold() if case_insensitive else term for term in terms]
    spans: list[tuple[int, int]] = []
    for needle in needles:
        if not needle:
            continue
        start = 0
        while True:
            found = haystack.find(needle, start)
            if found < 0:
                break
            spans.append((found, found + len(needle)))
            start = found + 1
    if not spans:
        return set()
    hits: set[int] = set()
    for index, (start, end) in enumerate(ranges):
        if start == end:
            continue
        for span_start, span_end in spans:
            if start < span_end and end > span_start:
                hits.add(index)
                break
    return hits


def _blank_pieces(pieces: list[Piece], indexes: set[int], blanks: dict) -> None:
    for index in indexes:
        piece = pieces[index]
        blanks.setdefault(piece.instr_index, set()).add(piece.path)


def apply_block_rule(
    instructions: list[object],
    blanks: dict[int, set[tuple[object, ...]]],
    terms: list[str],
    case_insensitive: bool,
) -> None:
    """Blank every shown string in a BT...ET block that contains a term."""

    block: list[Piece] = []

    def flush() -> None:
        nonlocal block
        if block and contains_term(
            "".join(piece.text for piece in block), terms, case_insensitive
        ):
            for piece in block:
                blanks.setdefault(piece.instr_index, set()).add(piece.path)
        block = []

    in_text = False
    for index, instruction in enumerate(instructions):
        if is_inline_image(instruction):
            continue
        operator = operator_bytes(instruction)
        if operator == b"BT":
            flush()
            in_text = True
            continue
        if operator == b"ET":
            flush()
            in_text = False
            continue
        shown = instruction_shown(index, instruction)
        if not shown:
            continue
        block.extend(shown)
        if not in_text:
            # Text outside BT is still a block: consecutive operators stay
            # together until the next BT/ET so a split word is not missed.
            continue
    flush()


def apply_span_rule(pieces: list[Piece], blanks: dict, terms, case_insensitive) -> None:
    if not pieces:
        return
    hits = matching_indexes([piece.text for piece in pieces], terms, case_insensitive)
    _blank_pieces(pieces, hits, blanks)


def apply_string_rule(instructions, blanks, terms, case_insensitive) -> None:
    for index, instruction in enumerate(instructions):
        if is_inline_image(instruction):
            continue
        for path, text in instruction_strings(instruction):
            if contains_term(text, terms, case_insensitive):
                blanks.setdefault(index, set()).add(path)


def rebuild_operand(operand: object, path: tuple[object, ...], blanks: set):
    code = type_code(operand)
    if code == ObjectType.string:
        if path in blanks:
            return pikepdf.String("")
        return operand
    if code == ObjectType.array:
        return pikepdf.Array(
            [
                rebuild_operand(item, path + (index,), blanks)
                for index, item in enumerate(operand)  # type: ignore[arg-type]
            ]
        )
    if code == ObjectType.dictionary:
        rebuilt = pikepdf.Dictionary()
        for key in operand.keys():  # type: ignore[attr-defined]
            rebuilt[key] = rebuild_operand(
                operand[key], path + (str(key),), blanks
            )
        return rebuilt
    return operand


def rebuild_instructions(instructions: list[object], blanks: dict) -> list[object]:
    rebuilt: list[object] = []
    for index, instruction in enumerate(instructions):
        if is_inline_image(instruction) or index not in blanks:
            rebuilt.append(instruction)
            continue
        paths = blanks[index]
        operands = [
            rebuild_operand(operand, (operand_index,), paths)
            for operand_index, operand in enumerate(list(instruction.operands))  # type: ignore[attr-defined]
        ]
        rebuilt.append(
            pikepdf.ContentStreamInstruction(operands, instruction.operator)  # type: ignore[attr-defined]
        )
    return rebuilt


def iter_scope_streams(scope: object):
    content = scope.content
    if getattr(scope, "kind", None) == "page" and type_code(content) == ObjectType.dictionary:
        contents = content.get("/Contents")  # type: ignore[attr-defined]
        if is_stream(contents):
            yield contents
        elif is_array(contents):
            for item in contents:  # type: ignore[attr-defined]
                if is_stream(item):
                    yield item
        return
    if is_stream(content):
        yield content


def write_content(pdf: pikepdf.Pdf, scope: object, data: bytes) -> None:
    content = scope.content
    if getattr(scope, "kind", None) == "page" and type_code(content) == ObjectType.dictionary:
        content["/Contents"] = pdf.make_stream(data)  # type: ignore[index]
        return
    if is_stream(content):
        content.write(data)  # type: ignore[attr-defined]
        return
    raise pikepdf.PdfError("content scope cannot be rewritten")


def wipe_scope(pdf: pikepdf.Pdf, scope: object) -> None:
    write_content(pdf, scope, b" ")


def _manual_scopes(pdf: pikepdf.Pdf) -> list[Scope]:
    scopes: list[Scope] = []
    seen = pikepdf.ObjectSet()

    def add_stream(kind: str, stream: object, page: object) -> None:
        if not is_stream(stream):
            return
        try:
            if not seen.add(stream):  # type: ignore[arg-type]
                return
        except TypeError:
            return
        resources = stream.get("/Resources")  # type: ignore[attr-defined]
        scopes.append(Scope(kind, stream, resources, page))
        discover(resources, page)

    def discover(resources: object, page: object) -> None:
        if type_code(resources) not in (ObjectType.dictionary, ObjectType.stream):
            return
        try:
            if not seen.add(resources):  # type: ignore[arg-type]
                return
        except TypeError:
            return
        xobjects = resources.get("/XObject")  # type: ignore[attr-defined]
        if is_dictionary(xobjects):
            for value in xobjects.values():  # type: ignore[attr-defined]
                if is_stream(value) and name_of(value.get("/Subtype")) == "/Form":
                    add_stream("form", value, page)
        patterns = resources.get("/Pattern")  # type: ignore[attr-defined]
        if is_dictionary(patterns):
            for value in patterns.values():  # type: ignore[attr-defined]
                if is_stream(value):
                    add_stream("pattern", value, page)
        fonts = resources.get("/Font")  # type: ignore[attr-defined]
        if is_dictionary(fonts):
            for value in fonts.values():  # type: ignore[attr-defined]
                if not is_dictionary(value):
                    continue
                if name_of(value.get("/Subtype")) != "/Type3":
                    continue
                discover(value.get("/Resources"), page)
                procs = value.get("/CharProcs")
                if is_dictionary(procs):
                    for glyph in procs.values():  # type: ignore[attr-defined]
                        add_stream("glyph", glyph, page)
        states = resources.get("/ExtGState")  # type: ignore[attr-defined]
        if is_dictionary(states):
            for value in states.values():  # type: ignore[attr-defined]
                if not is_dictionary(value):
                    continue
                mask = value.get("/SMask")
                if is_dictionary(mask):
                    group = mask.get("/G")
                    if is_stream(group):
                        add_stream("softmask", group, page)

    def add_appearance(appearance: object, page: object) -> None:
        if is_stream(appearance):
            add_stream("appearance", appearance, page)
        elif is_dictionary(appearance):
            for value in appearance.values():  # type: ignore[attr-defined]
                add_appearance(value, page)

    def add_fields(fields: object, page: object) -> None:
        if not is_array(fields):
            return
        for field in fields:  # type: ignore[attr-defined]
            if not is_dictionary(field):
                continue
            add_appearance(field.get("/AP"), page)
            add_fields(field.get("/Kids"), page)

    for page in pdf.pages:
        scopes.append(Scope("page", page.obj, page.obj.get("/Resources"), page))
        discover(page.obj.get("/Resources"), page)
        annots = page.obj.get("/Annots")
        if is_array(annots):
            for annot in annots:
                if is_dictionary(annot):
                    add_appearance(annot.get("/AP"), page)
    acroform = pdf.Root.get("/AcroForm")
    if is_dictionary(acroform):
        discover(acroform.get("/DR"), None)
        add_fields(acroform.get("/Fields"), None)
    return scopes


def load_scopes(pdf: pikepdf.Pdf, risks: RiskLog) -> list[object]:
    scopes: list[object] = []
    try:
        scopes.extend(pdf.content_scopes())
    except (pikepdf.PdfError, RuntimeError, TypeError, ValueError, AttributeError) as exc:
        risks.add(
            "parse_error",
            f"content scope walk failed ({type(exc).__name__})",
        )
    try:
        scopes.extend(_manual_scopes(pdf))
    except (pikepdf.PdfError, RuntimeError, TypeError, ValueError, AttributeError) as exc:
        risks.add(
            "parse_error",
            f"resource walk failed ({type(exc).__name__})",
        )
    return scopes


def _prepare_scope(
    pdf: pikepdf.Pdf,
    scope: object,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> Prepared | None:
    if getattr(scope, "kind", "") == "glyph":
        risks.add("type3_font", "Type3 glyph procedure")
    content = scope.content
    if (
        getattr(scope, "kind", None) == "page"
        and type_code(content) == ObjectType.dictionary
        and content.get("/Contents") is None  # type: ignore[attr-defined]
    ):
        return None
    try:
        instructions = list(pikepdf.parse_content_stream(content))  # type: ignore[arg-type]
    except (pikepdf.PdfError, RuntimeError, TypeError, ValueError) as exc:
        risks.add(
            "parse_error",
            f"could not parse {getattr(scope, 'kind', 'content')} stream ({type(exc).__name__})",
        )
        data = b""
        readable = True
        for stream in iter_scope_streams(scope):
            decoded = read_stream(stream)
            if decoded is None:
                readable = False
                risks.add(
                    "unknown_stream_filter",
                    "content stream could not be decoded",
                )
            elif decoded:
                data += decoded
        if (not readable) or bytes_contain(data, terms, case_insensitive):
            try:
                wipe_scope(pdf, scope)
            except pikepdf.PdfError:
                risks.add("parse_error", "could not replace an unparseable content stream")
        return Prepared(scope=scope, instructions=[], wiped=True, page_key=page_key(scope))
    for instruction in instructions:
        if is_inline_image(instruction):
            number = page_number(scope)
            where = f"page {number}" if number else "content stream"
            risks.add("images_not_ocr", f"inline image on {where}")
    blanks: dict[int, set[tuple[object, ...]]] = {}
    shown: list[Piece] = []
    for index, instruction in enumerate(instructions):
        shown.extend(instruction_shown(index, instruction))
    apply_string_rule(instructions, blanks, terms, case_insensitive)
    apply_block_rule(instructions, blanks, terms, case_insensitive)
    apply_span_rule(shown, blanks, terms, case_insensitive)
    return Prepared(
        scope=scope,
        instructions=instructions,
        blanks=blanks,
        shown=shown,
        page_key=page_key(scope),
    )


def _span_group(preps: list[Prepared], terms: list[str], case_insensitive: bool) -> None:
    pieces: list[Piece] = []
    owners: list[Prepared] = []
    for prep in preps:
        for piece in prep.shown:
            pieces.append(piece)
            owners.append(prep)
    if not pieces:
        return
    for index in matching_indexes(
        [piece.text for piece in pieces], terms, case_insensitive
    ):
        piece = pieces[index]
        owners[index].blanks.setdefault(piece.instr_index, set()).add(piece.path)


def _cross_blank(preps: list[Prepared], terms: list[str], case_insensitive: bool) -> None:
    groups: dict[tuple[object, ...], list[Prepared]] = {}
    for prep in preps:
        groups.setdefault(prep.page_key, []).append(prep)
    for group in groups.values():
        if len(group) < 2:
            continue
        _span_group(group, terms, case_insensitive)
        _span_group(list(reversed(group)), terms, case_insensitive)
        if len(group) <= 32:
            pairs = [
                (left, right)
                for index, left in enumerate(group)
                for right in group[index + 1 :]
            ]
        else:
            pages = [prep for prep in group if getattr(prep.scope, "kind", "") == "page"]
            others = [prep for prep in group if getattr(prep.scope, "kind", "") != "page"]
            pairs = [(page, other) for page in pages for other in others]
        for left, right in pairs:
            _span_group([left, right], terms, case_insensitive)
            _span_group([right, left], terms, case_insensitive)


def _write_prepared(
    pdf: pikepdf.Pdf,
    prep: Prepared,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> None:
    if prep.wiped:
        return
    try:
        rewritten = rebuild_instructions(prep.instructions, prep.blanks)
        data = pikepdf.unparse_content_stream(rewritten)
    except (pikepdf.PdfError, RuntimeError, TypeError, ValueError) as exc:
        risks.add(
            "parse_error",
            f"could not rewrite {getattr(prep.scope, 'kind', 'content')} stream ({type(exc).__name__})",
        )
        original = b"".join(
            decoded
            for stream in iter_scope_streams(prep.scope)
            if (decoded := read_stream(stream)) is not None
        )
        if bytes_contain(original, terms, case_insensitive):
            try:
                wipe_scope(pdf, prep.scope)
            except pikepdf.PdfError:
                risks.add("parse_error", "could not replace a content stream")
        return
    try:
        write_content(pdf, prep.scope, data)
    except pikepdf.PdfError:
        risks.add(
            "parse_error",
            f"could not write {getattr(prep.scope, 'kind', 'content')} stream",
        )


def redact_content_streams(
    pdf: pikepdf.Pdf,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> None:
    seen = pikepdf.ObjectSet()
    prepared: list[Prepared] = []
    for scope in load_scopes(pdf, risks):
        content = getattr(scope, "content", None)
        if content is None:
            continue
        try:
            if not seen.add(content):
                continue
        except TypeError:
            continue
        prep = _prepare_scope(pdf, scope, terms, case_insensitive, risks)
        if prep is not None:
            prepared.append(prep)
    _cross_blank(prepared, terms, case_insensitive)
    for prep in prepared:
        _write_prepared(pdf, prep, terms, case_insensitive, risks)


def wipe_content_bytes(
    pdf: pikepdf.Pdf,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> None:
    """Replace a content stream whose decompressed bytes still hold a term."""

    seen = pikepdf.ObjectSet()
    for scope in load_scopes(pdf, risks):
        for stream in iter_scope_streams(scope):
            try:
                if not seen.add(stream):
                    continue
            except TypeError:
                continue
            data = read_stream(stream)
            if data is None:
                risks.add(
                    "unknown_stream_filter",
                    "content stream could not be decoded",
                )
                continue
            if bytes_contain(data, terms, case_insensitive):
                try:
                    stream.write(b" ")
                except pikepdf.PdfError:
                    risks.add("parse_error", "could not blank a content stream")


def shown_text(instructions: list[object]) -> str:
    parts: list[str] = []
    for index, instruction in enumerate(instructions):
        parts.extend(piece.text for piece in instruction_shown(index, instruction))
    return "".join(parts)


def _finding(kind, term: str, scope: object, object_id: int | None, detail: str):
    from proofredact.models import Finding

    return Finding(
        kind=kind,
        term=term,
        page=page_number(scope),
        object_id=object_id,
        detail=detail,
    )


def content_findings(
    pdf: pikepdf.Pdf,
    terms: list[str],
    case_insensitive: bool,
    risks: RiskLog,
) -> list:
    """Findings for text that survived redaction. Read-only."""

    from proofredact.models import MatchKind

    findings = []
    grouped: dict[tuple[object, ...], list[tuple[int | None, str]]] = {}
    seen = pikepdf.ObjectSet()
    for scope in load_scopes(pdf, risks):
        content = getattr(scope, "content", None)
        try:
            if content is None or not seen.add(content):
                continue
        except TypeError:
            continue
        object_id = None
        for stream in iter_scope_streams(scope):
            object_id = _object_number(stream)
            break
        try:
            instructions = list(pikepdf.parse_content_stream(content))  # type: ignore[arg-type]
        except (pikepdf.PdfError, RuntimeError, TypeError, ValueError):
            risks.add("parse_error", "output content stream could not be parsed")
            payload = b"".join(
                decoded
                for stream in iter_scope_streams(scope)
                if (decoded := read_stream(stream)) is not None
            )
            for term in terms:
                if bytes_contain(payload, [term], case_insensitive):
                    findings.append(
                        _finding(
                            MatchKind.CONTENT_STREAM,
                            term,
                            scope,
                            object_id,
                            f"unparsed {getattr(scope, 'kind', 'content')} stream",
                        )
                    )
            continue
        text = shown_text(instructions)
        grouped.setdefault(page_key(scope), []).append((page_number(scope), text))
        detail = f"shown text in {getattr(scope, 'kind', 'content')} stream"
        for term in _terms_in(text, terms, case_insensitive):
            findings.append(
                _finding(MatchKind.CONTENT_STREAM, term, scope, object_id, detail)
            )
        for _path, extra in (
            pair
            for instruction in instructions
            for pair in instruction_strings(instruction)
        ):
            for term in _terms_in(extra, terms, case_insensitive):
                findings.append(
                    _finding(
                        MatchKind.CONTENT_STREAM,
                        term,
                        scope,
                        object_id,
                        "string operand in content stream",
                    )
                )
        payload = b"".join(
            decoded
            for stream in iter_scope_streams(scope)
            if (decoded := read_stream(stream)) is not None
        )
        for term in terms:
            if bytes_contain(payload, [term], case_insensitive):
                findings.append(
                    _finding(
                        MatchKind.RAW_BYTES,
                        term,
                        scope,
                        object_id,
                        "decompressed content stream bytes",
                    )
                )
    for parts in grouped.values():
        page = parts[0][0] if parts else None
        texts = [text for _page, text in parts]
        candidates = ["".join(texts), "".join(reversed(texts))]
        if len(texts) <= 32:
            for index, left in enumerate(texts):
                for right in texts[index + 1 :]:
                    candidates.append(left + right)
                    candidates.append(right + left)
        for joined in candidates:
            for term in _terms_in(joined, terms, case_insensitive):
                from proofredact.models import Finding

                findings.append(
                    Finding(
                        kind=MatchKind.CONTENT_STREAM,
                        term=term,
                        page=page,
                        object_id=None,
                        detail="shown text joined across content streams",
                    )
                )
    return findings


def _object_number(obj: object) -> int | None:
    from proofredact.engine.pdfutil import object_number

    return object_number(obj)


def _terms_in(text: str, terms: list[str], case_insensitive: bool) -> list[str]:
    from proofredact.engine.pdfutil import terms_in

    return terms_in(text, terms, case_insensitive)
