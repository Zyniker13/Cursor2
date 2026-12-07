# Proofredact roadmap

This document is the phase-1 contract for Proofredact. It is written for the person who implements a layer and for the person who audits it. If the code and this document disagree about a verdict, a risk code, a report field, or a refusal, this document wins until both change in the same commit.

Proofredact deletes targeted strings from a PDF and then proves, by reading the file back, that those strings are gone. It is a local library, a command-line tool, and an MCP server. It is not a black-rectangle tool. Drawing a filled path over text and calling that redaction is the failure mode this project exists to catch.

Phase 1 is a text proof. It is not an image proof, not an OCR product, and not a legal opinion about whether a disclosure is sufficient.

## 1. Problem

A PDF is a graph of objects plus one or more byte ranges that describe how to find them. Text on a page is usually an operator in a content stream, not a character the viewer "owns" as a picture. The operator `Tj` takes a string and paints it. `TJ` takes an array of strings and kerning numbers and paints those strings. The streams are usually Flate-compressed, so a person who opens the file in a text editor sees noise and concludes the text is gone. It is not gone. Anyone who inflates the stream, or who uses `mutool`, `qpdf`, `pikepdf`, or Acrobat's copy buffer, gets the string back.

The common "redaction" people actually ship is a black rectangle. A word processor or a PDF editor draws a filled path, `0 0 0 rg x y w h re f`, on top of the text and leaves the `Tj` operand where it was. The page looks redacted. The file still contains the name, the account number, or the medical term. Incremental save makes this worse: the editor appends a new xref table and a new `%%EOF`, the viewer shows the latest revision, and the previous revision's objects sit earlier in the file, uncompressed or compressed, still holding the original content stream. Info dictionaries, XMP packets, annotation contents, outline titles, AcroForm values, embedded files, and document JavaScript are separate objects from the page stream, so a tool that only rewrites page content leaves them alone.

Real leaks come from this. Court filings, FOIA releases, and "exported to PDF" reports have been recovered by copying text out of a box that looked black, by inflating a content stream, or by carving an earlier revision out of an incrementally updated file. A screenshot of a black box is not evidence that the string was removed.

Proofredact's promise is narrower and stricter than "the page looks redacted." After a successful run, the targeted strings are not recoverable from the file bytes by the scans this document defines. Success means the verdict is `pass`. The program produces that verdict only when a second, independent scan of the written file finds none of the terms and finds none of the blocking risks below. A black rectangle is not an input to that decision. The rectangle may remain as drawing operators; the string must not.

The promise is about the targeted strings, not about every secret that might be implied by a page. It is a substring search over decoded text and over specific encodings of the raw file. It is not a guarantee about scanned pages, photographs, Type3 glyph outlines, or a filter we cannot decode. Those cases are reported as `partial` so they cannot be mistaken for a clean result.

## 2. Threat model

Each threat below says what an attacker, or a careless prior editor, can leave in a file, and how version 1 treats it. The three treatments are: **removed** (the engine deletes or blanks that carrier when it contains a term), **detected as residual** (the verifier returns `fail` and a `Finding` if the term is still there), or **reported as an unproven risk** (the verifier returns at best `partial`, with a `Risk`, because absence cannot be shown). A carrier can be both removed and detected: the engine tries to remove it, and the verifier fails the file if the attempt left a copy.

Matching is a substring, case-sensitive by default. "Secret" does not match "secret". "cat" matches "category". Over-redaction is acceptable. Under-redaction is a defect. The `case_insensitive` flag casefolds with `str.casefold` and does not apply NFKC, strip zero-width characters, or fold compatibility lookalikes. Those bypasses are Phase 2, not a silent hole in the default mode. The default mode is byte-for-character exact on the decoded Unicode string.

### Overlay-only redaction

A filled rectangle, a highlight annotation, a white text span, or an image sticker on top of text does not remove the text. Version 1 never treats a painting operator as redaction. The underlying text-showing operators are still parsed. If they reconstruct to a targeted term, the engine blanks them and the verifier, if they are still present, reports a residual of kind `content_stream` and verdict `fail`. The black rectangle itself may stay in the content stream. It is drawings, not text. Leaving it is not a failure. Leaving the text under it is a failure. The hostile fixture in the verification section is this case, and `verify` on that file must fail.

### Text in compressed content streams

Page contents and Form XObjects are usually Flate-compressed streams. The term is not a contiguous ASCII run in the file bytes, which is why a naive `grep` both misses real text and, for short terms, false-hits inside compressed bytes. Version 1 decompresses streams with qpdf (through pikepdf) and parses the operators. When the term is present, the engine blanks the text operands and saves a new compressed stream that does not contain them. A residual after decompression is `fail`, kind `content_stream`. A hit that exists only inside the compressed bytes of a Flate, LZW, DCT, JPX, JBIG2, or CCITT stream does not count; the decompressed bytes are what count. See "Raw-byte false positives" below.

### Incremental updates and multiple `%%EOF`

PDF allows an appended revision: new objects, a new xref, a new trailer, a new `startxref`, and another `%%EOF`. The viewer displays the latest generation of each object. The old generation remains in the file. A redaction that "updates" a content stream incrementally leaves the previous content stream recoverable with a hex editor or with a parser that walks every xref.

Version 1 counts the byte string `%%EOF` in the raw file. The count is `data.count(b"%%EOF")`. It does not try to decide whether a match sits inside a stream. That can over-count, and over-counting becomes `partial`, never a false `pass`. Exactly one occurrence is required for `pass`. More than one occurrence adds the blocking risk `incremental_revisions`.

The engine saves a new file with a full qpdf rewrite and never passes `incremental=True`. Unreachable objects from earlier revisions are dropped by that rewrite. The verifier then reads the output, not the input. If an old revision's text is still sitting in uncompressed bytes, the raw-byte scan reports a residual of kind `raw_bytes` and the verdict is `fail`, even if the resolved object graph no longer points at those bytes. If the orphaned text exists only inside a compressed stream the resolver no longer exposes, version 1 does not promise to inflate every historical generation. It refuses to call that `pass`: `incremental_revisions` keeps the verdict at `partial` or worse. After a correct rewrite the output has one `%%EOF` and the risk is gone.

### Info and XMP metadata

The document Info dictionary (`/Title`, `/Author`, `/Subject`, `/Keywords`, `/Creator`, `/Producer`, and any custom keys) holds PDF text strings. XMP is a metadata stream, usually XML, sometimes Flate-compressed, referenced from `/Root /Metadata`. People redact the page and leave the title.

Info strings are ordinary PDF strings. The engine blanks any PDF string whose decoded text contains a term, which covers Info. The verifier classifies a hit there as kind `metadata` and verdict `fail`. XMP is a stream, not a PDF string, so string blanking does not edit the XML. The engine must clear or rewrite a metadata stream whose decompressed bytes contain a term contiguously. The verifier classifies that residual as kind `xmp`. A hit in either place is `fail`.

### Annotations

Annotations carry `/Contents`, rich text `/RC`, `/T`, `/Subj`, and an appearance dictionary `/AP` whose normal appearance is a Form XObject with its own content stream. A comment can contain the term even when the page looks clean, and the appearance stream can paint the term again. String blanking covers the annotation's PDF strings. The content-stream parser covers appearance streams, including appearances that are not the one currently displayed. A residual is kind `annotation`. Popup annotations and replies are annotations and are included.

### Outlines

Outline items (bookmarks) store the visible title in `/Title`. The title is often the heading that was just "redacted" on the page. String blanking removes a title that contains a term. A residual is kind `outline`. The outline tree is walked in full, including items that are closed in the viewer.

### AcroForm values

Form fields store the current value in `/V`, the default in `/DV`, and sometimes human-readable text in `/TU`. Choice fields store the export value and the display string. The visible appearance is again a Form XObject. XFA datasets, when present, are XML streams under the AcroForm. String blanking covers PDF string values. The stream parser and the fallback cover appearance streams and an XFA stream that still contains the term as contiguous text. A residual is kind `form`. Version 1 does not need to understand the field semantically. It needs the bytes of the value to stop containing the term.

### Embedded files

The names tree `/EmbeddedFiles`, annotation file specs (`/FS`), and `/AF` associated files hold file streams. The attachment can be the spreadsheet the page was redacted to hide. If the embedded file's bytes contain the term in UTF-8, PDFDocEncoding, or either endian of UTF-16 (with or without a BOM), the engine removes the embedded file spec and its stream, not only the filename. String blanking still clears a filename that contains the term when the bytes do not. A residual stream is kind `embedded_file` and verdict `fail`. Removing an attachment whose bytes do not contain the term is not required.

### JavaScript

Document JavaScript lives in the `/JavaScript` name tree, in `/OpenAction`, and in additional-actions dictionaries (`/AA`) on the catalog, pages, annotations, and fields. The script is a PDF string or a stream. Version 1 does not execute JavaScript. If the script bytes contain the term, the engine removes that action or name-tree entry. A residual is kind `javascript`. Scripts that do not contain the term are left in place. This is targeted redaction, not a JavaScript sanitizer. A remaining script is not by itself a blocking risk. The verifier may record a note that JavaScript is still present.

### Structure tree, ActualText, and Alt

Tagged PDF stores a structure tree at `/StructTreeRoot`. Elements carry `/ActualText` and `/Alt`, which accessibility tools read, and which often hold the real word when the painted glyphs are a logo or a split run. Marked-content property lists (`BDC` / `DP` with a property dictionary) carry the same keys. These are PDF strings. String blanking removes them when they contain a term. The verifier classifies a hit under the structure tree, or in an ActualText/Alt property, as kind `structure`. A residual is `fail`. The engine must not assume that visible text and ActualText are the same string; both are searched.

### Marked content

`BMC`, `BDC`, and `EMC` wrap ordinary content-stream operators. They do not hide those operators from a parser that understands text-showing operators. Version 1 parses text inside marked content the same way it parses text outside it. A term painted inside a marked-content span is removed with the surrounding text block and, if left behind, detected as `content_stream`. ActualText on the property list is the structure case above. A parser that skips from `BDC` to `EMC` without reading the operators inside is wrong.

### Optional content

Optional content groups (`/OCProperties`, `/OC` on a `BDC` or on an XObject) can hide a layer in the viewer while the text remains in the content stream. Version 1 does not consult the on/off state of a layer. Text in an optional-content span is still text. It is removed when the reconstructed text contains a term, and a residual is `content_stream`. The OCG's name is a PDF string and is blanked when it contains a term. Optional content is not an unproven risk by itself. A parser that drops `OC` spans because they are currently hidden will under-redact, and the verifier will fail the file.

### Piece info

`/PieceInfo` holds application-private dictionaries (Illustrator, InDesign, and others) that can echo editorial text. PDF strings inside them are blanked when they contain a term. Private streams whose decompressed bytes contain the term contiguously must be emptied or rewritten, or the verifier fails the file with kind `other`. Piece info is not a separate unproven risk. If we cannot decompress a PieceInfo stream, that is the `unknown_stream_filter` risk below.

### Thumbnails

A page `/Thumb` is an image stream, a small rendering of the page that can still show the redacted word. Version 1 does not destroy pixels. A thumbnail counts as an image, so the file takes the blocking risk `images_not_ocr` and cannot `pass`. A PDF string inside the thumbnail dictionary is still blanked and, if present, detected like any other string. The pixels are the unproven part.

### Hex strings and PDF escape sequences

PDF strings are either literal `(...)` or hexadecimal `<...>`. Literal strings use escapes: `\n`, `\r`, `\t`, `\b`, `\f`, `\(`, `\)`, `\\`, and `\ddd` octal. A hex string may contain whitespace. The term can be written so that the raw content stream does not contain those ASCII characters in order. `<534543524554>` is `SECRET`. `(SEC\122ET)` is `SECRET` once the octal escape is decoded. Version 1 decodes escapes and hex before matching, both in the content-stream tokenizer and in the object-graph string walk. The engine replaces the whole operand with an empty string; it does not try to surgically edit inside an escape sequence. A residual that is visible only after decoding is still a residual and is `fail`.

### UTF-16BE and UTF-16LE, with and without a BOM

PDF text strings are PDFDocEncoding, or UTF-16BE with a leading BOM `FE FF`. In the wild, writers also emit UTF-16LE (BOM `FF FE`) and UTF-16 with the BOM omitted. Info dictionaries from office exporters are often UTF-16BE. Version 1 decodes a PDF string as UTF-16BE if it starts with `FE FF`, and as UTF-16LE if it starts with `FF FE`. It also treats an even-length string that contains a zero byte and does not start with a BOM as UTF-16BE without a BOM, which is the other pattern office tools produce. The raw-byte scan, restricted to uncompressed regions, searches for all of these encodings of each term: UTF-8, PDFDocEncoding, UTF-16BE with BOM, UTF-16BE without BOM, UTF-16LE with BOM, and UTF-16LE without BOM. A hit in any of them counts. The engine's string walk uses the same decoding, so a UTF-16 Info value is blanked rather than left as "not valid Latin-1." Residuals are `fail` under whichever kind the container is (`metadata`, `xmp`, `content_stream`, `raw_bytes`, and so on).

The scan must not interpret arbitrary high-entropy stream bytes as UTF-16 in order to manufacture hits. UTF-16 attempts on PDF strings follow the rules in the previous paragraph. UTF-16 attempts on the raw file are exact searches for the encoded term, not a decode of the whole file as UTF-16.

### Text split across `TJ` arrays

Kerning writes a word as an array of one-character strings and small numbers: `[(S) 40 (E) 30 (C) 20 (R) 20 (E) 20 (T)] TJ`. The literal word `SECRET` is not a contiguous substring of the content stream, before or after decompression. A fallback that only searches decompressed bytes for the contiguous term will not see it, will not blank it, and will then depend on a verifier that makes the same mistake. Both would report `pass` while copy-paste still yields the word.

Version 1 reconstructs text by decoding each text-showing string operand and concatenating those strings, and by ignoring the numeric adjustment entries in a `TJ` array. No space or other character is inserted for a number. The reconstruction is how the term is detected. The engine blanks every text-showing operand in the text object when the reconstruction contains the term, including operands that do not individually contain it. That is what makes the split array actually disappear. The verifier reconstructs the same way and fails the file if the term is still present. Split `TJ` is the parser's job. The byte fallback is not allowed to be the only thing that handles it.

Reconstruction is specified in full under Architecture. The short version: ignore `TJ` gaps, do not ignore real string operands that happen to be spaces, and do not stop at the first text object if the page-level concatenation contains the term.

### Type3 fonts and outline text with no Unicode

A Type3 font's glyphs are content streams of drawing operators. A word can be painted as vectors with no Unicode string and no ToUnicode map. A Type1 or TrueType font with no ToUnicode map has a similar gap: the content stream contains character codes, and the parser's idea of "the string" may be the code bytes rather than the word a person reads. Version 1 does not interpret glyph outlines as text and does not invent Unicode from font programs.

If any font used by the document has `/Subtype /Type3`, the verifier adds the blocking risk `type3_font`. The verdict cannot be `pass`. If a Type3 charproc or a content stream also happens to contain the term as a literal decoded string, that is an ordinary residual and the verdict is `fail`. The unproven part, which `type3_font` stands for, is the outline that draws a word without ever storing that word as text. Missing ToUnicode on other font types is not separately detected in version 1. It is called out here so an auditor does not think `pass` means "a human cannot read the page." `pass` means the targeted Unicode strings are absent from the carriers we scan. Phase 2 and Phase 3 are where geometric and OCR coverage grow.

### Text painted in images and scans

A scan is an image XObject (or an inline image) with no text operators. The term may be plainly visible and absent from every string. Version 1 does not OCR and does not rewrite pixels. If the document contains any image XObject, any inline image (`BI` / `ID` / `EI`), or any thumbnail, the verifier adds `images_not_ocr`. A file with images must not receive verdict `pass`, even when the image is a logo, a soft mask, an image mask, or a decoration, and even when the term is not found anywhere else. The verdict is `partial` when the term is absent, and `fail` when the term is also present as text. There is no size cutoff and no "decorative" exception. Turning images into a `pass` would make the common scanned-and-stamped PDF look proven. It is not proven.

The engine does not delete images as part of text redaction. An image whose compressed bytes happen to contain the term is subject to the raw-byte false-positive rule: hits wholly inside compressed image bytes do not count. Hits in an uncompressed image stream do count as `raw_bytes` and produce `fail`, and the image risk is still recorded. `worse_verdict` keeps `fail`.

### Object streams

Modern files pack many small objects into an object stream (`/Type /ObjStm`), which is itself compressed. The term can sit in a string inside an object stream and be invisible to a raw `grep`. pikepdf exposes those objects already decoded. The verifier walks the decoded object graph, so strings inside object streams are searched, and the engine's string walk blanks them. The raw-byte scan ignores matches that lie wholly inside the compressed object-stream bytes, for the same reason it ignores other compressed false positives. The decompressed objects are the evidence. Version 1 does not require the output to disable object streams. A full rewrite may recompress objects. The verifier must still walk decoded objects on the way back in. Treatment: removed when the decoded string contains the term, detected as a residual on the decoded object, not treated as an unproven risk merely because an object stream exists.

### Duplicate objects

An incremental file can contain two objects numbered `12 0 obj` with different generations, or two bodies of which only one is referenced by the newest xref. The resolver returns the latest. The older body is the incremental-update problem. Version 1's full rewrite keeps a single resolved generation and drops the unreferenced duplicate. The verifier does not trust the engine's word for that: it scans uncompressed bytes for the term, and it treats `%%EOF` count greater than one as `incremental_revisions`. A duplicate that still contains the term in uncompressed bytes is a `raw_bytes` residual and verdict `fail`. A duplicate we cannot see because it is compressed and unreferenced cannot produce `pass` while a second `%%EOF` remains.

### Encryption

An encrypted file stores strings and streams under a Crypt filter. Opening it without a password either fails or, in the empty-user-password case, succeeds while `is_encrypted` is still true. Version 1 refuses encrypted files unless the caller passes a password. `password=None` on an encrypted file raises `EncryptedPdfError`, including when the user password is empty and pikepdf would otherwise open the file. A wrong password raises `EncryptedPdfError`. The CLI maps that to exit code 2. It is not a report, and it is not a `pass`.

When a password is supplied and accepted, the engine redacts the decrypted document and saves a new file with no encryption dictionary. The output is not re-encrypted. The verifier opens the output without a password. A note `decrypted_on_write` is added so the operator can see that the output is unprotected. The password is never written to the report, to stdout, or to a log. If the output is somehow still encrypted, the run must not return `pass`.

### Signatures invalidated by rewriting

A digital signature covers a byte range of a particular serialization. A full rewrite changes those bytes, so the signature no longer verifies. That is a consequence, not a hidden copy of the term. Version 1 does not try to preserve signatures and does not re-sign. If the input contains a signature dictionary (`/Type /Sig`, or a `/ByteRange` on a signature), the engine adds a note `signature_present`. Notes do not affect the verdict. The signed bytes are not a second copy that survives a correct rewrite, because the rewrite builds a new file from the resolved object graph rather than appending. Phase 2 adds an explicit warning path and an option to refuse signed inputs. In version 1 a signature is not a blocking risk and not a residual, unless the signature dictionary's strings themselves contain the term, in which case those strings are blanked like any other string.

### What version 1 is claiming, and what it is not

`pass` claims: the terms are not substrings of decoded PDF strings, of decompressed streams we could read, of reconstructed page text, or of the uncompressed regions of the file; no blocking risk fired; the file contains one `%%EOF`; and, for a redaction, the output was produced by a full rewrite. `pass` does not claim that a person holding a printout, a scan, or a font-outline page cannot read the word. Those are `partial` when the corresponding risk is present, and they are outside the claim when they are not detected. Audits should test the claim that is actually made.

## 3. What "proven" means

The verdict is a property of one scan of one file against one term list. It is not a property of the engine's intentions. The verifier computes it. The engine may call the verifier and return that report, with the redaction fields filled in. The verifier must not import the engine. Sharing the text-reconstruction implementation between them is a defect: one bug would then blind both, and the "proof" would be the redactor checking its own work. Two implementations, tested against the same fixtures, are the point.

### `fail`

Verdict `fail` if any targeted term is still present in any of the following:

- a decoded PDF string (literal or hex, escapes resolved, UTF-16 and PDFDocEncoding decoded)
- a decompressed stream, including content streams, metadata, XFA, JavaScript streams, and embedded-file streams
- reconstructed page text, with `TJ` numeric gaps ignored
- Info metadata, XMP, annotations, outlines, AcroForm values, attachments, or JavaScript
- uncompressed regions of the raw file, including bytes that belong to an orphaned incremental revision and are no longer in the resolved object graph

One finding is enough. Further findings are still collected so the operator can see the scope, but the verdict does not get worse than `fail`.

### `partial`

Verdict `partial` if no targeted term is found and a blocking risk remains. `partial` is not a clean bill of health. It means "we looked, we did not find the string, and we refuse to call the file proven."

Blocking risk codes in version 1:

| Code | When it is emitted |
| --- | --- |
| `images_not_ocr` | Any image XObject, inline image, or thumbnail exists. No OCR was run. Version 1 never OCRs. |
| `type3_font` | Any Type3 font is present in the document. |
| `unknown_stream_filter` | A stream could not be decompressed (crypt filter other than one the password already unlocked, an unknown filter, or a qpdf read error on that stream). |
| `incremental_revisions` | The raw file contains the bytes `%%EOF` more than once. |
| `parse_error` | The file could not be fully parsed, the content-stream tokenizer lost synchronization, or an object that should have been scanned was skipped because it failed to decode. |

A file with images must not receive verdict `pass`. That rule is absolute in version 1. There is no allowlist of image types.

Fail closed: a risk code this version does not name also blocks `pass`. A typo in a risk code must not become a clean bill. Observations that must not block `pass` go in `notes`, not in `risks`. The named codes above are the ones the verifier is required to emit when the condition holds. They are not an allowlist.

`partial` outranks a clean scan and loses to `fail`. If the term is present and an image is present, the verdict is `fail`, and the image risk is still on the report so the operator does not "fix" the text and then mistake the next run for a full proof.

### `pass`

Verdict `pass` only when all of the following hold:

- every targeted term is absent from everything the `fail` list scans
- no blocking risk is present
- the file contains exactly one `%%EOF`
- for mode `redact`, the output was produced by a full rewrite, not by an incremental append

Mode `plan` and mode `verify` do not write a file. They can still return `pass` for a file that already meets the scan rules. `rewrite` on those reports is None. Mode `redact` sets `rewrite` to `full` only when the save was a non-incremental qpdf rewrite. If the verifier then observes a `%%EOF` count other than one, the verdict is `partial` or `fail` regardless of the `rewrite` field. The field records what the writer did. The count records what the bytes are.

### Raw-byte false positives

A short term can appear by chance inside Flate-compressed bytes. Those offsets do not count. The same is true of the other compression filters qpdf treats as compressed data: LZWDecode, DCTDecode, JPXDecode, JBIG2Decode, and CCITTFaxDecode. A match whose entire span lies inside the raw byte range of such a stream body (the bytes between `stream` and `endstream`, after the EOL that PDF requires) is ignored.

Hits in uncompressed bytes count, including an unfiltered stream and the regions outside stream bodies (header, xref, trailer, literal strings in uncompressed objects, orphaned revisions). Hits in decoded PDF strings count. Hits in decompressed stream contents count. ASCIIHexDecode and ASCII85Decode are encodings, not a reason to ignore bytes: decode them and search the result. Do not let a compressed false positive flip a clean file to `fail`, and do not let a compressed region hide a term that decompression would have revealed. The decompressed search is mandatory. The raw search is additional.

### How a term matches

Substring, not word boundary, not regular expression. Case-sensitive unless `case_insensitive` is true, in which case both sides are compared with `str.casefold`. Version 1 does not normalize Unicode, strip zero-width characters, or treat compatibility characters as equal. A term split by a zero-width space can evade version 1. That limitation is explicit so nobody audits `pass` as if it included Phase 2 normalization.

A term list must be a non-empty sequence of non-empty strings. A `str` is rejected (`InvalidTermsError`), because iterating it would redact individual characters. Empty strings are rejected. The report records the terms as the caller supplied them. The report contains the terms because the operator asked for those terms. Logs must not.

### Who computes the verdict

`proofredact.verify.scan.verify_pdf` computes the verdict. `proofredact.engine.redact.redact_pdf` writes a candidate file and then calls `verify_pdf`. It returns that report, with `mode` set to `redact`, hashes filled in, and `rewrite` set to `full`. It does not replace a `fail` from the verifier with `pass` because the blanking step "should have worked."

The verifier imports `proofredact.models` and `proofredact.errors` only, plus pikepdf and the standard library. It does not import `proofredact.engine`. The engine may import the verifier. The CLI and the MCP tools may import both. `proofredact/__init__.py` imports none of them, so `import proofredact` is safe before those packages exist and stays safe if one of them fails to import.

Combining two partial results uses `worse_verdict`. The order is `fail` > `partial` > `pass`. Lexicographic order on the strings is the opposite for `fail` and `partial` and must not be used.

```python
from proofredact.models import Verdict, worse_verdict

verdict = Verdict.PASS
if findings:
    verdict = worse_verdict(verdict, Verdict.FAIL)
if risks or eof_count != 1:
    verdict = worse_verdict(verdict, Verdict.PARTIAL)
```

On a redact run, a `rewrite` value other than `full` is treated like a blocking condition and also forces the verdict to at least `partial`.

## 4. Non-goals for version 1

Version 1 does not ship a GUI. There is no window, no page preview, and no drag handle.

Version 1 does not OCR. It will not shell out to Tesseract, and it will not send a page to a cloud vision API. Scanned text is the `images_not_ocr` risk.

Version 1 does not redact regions or pixels. It does not accept a rectangle and delete the glyphs inside it. It does not sample image XObjects and black out pixels. A caller who wants that behavior is asking for Phase 2 (regions, still by deleting content) or Phase 3 (pixels). Painting a rectangle in version 1 would be the bug the project exists to catch, so the engine must not "helpfully" draw one.

Version 1 does not accept regular expressions. Terms are literal substrings. There is no `/pattern/` syntax and no glob.

Version 1 does not run as a cloud service. There is no account, no upload endpoint, and no telemetry. The MCP server is stdio on the operator's machine. The library does not open a network connection.

Version 1 makes no claim about scanned pages. A `partial` report on a scan is the product working as specified, not a weak `pass`.

Version 1 does not give legal advice. A `pass` verdict is a statement about this scanner and this term list. It is not a statement that a disclosure, a privilege review, or a filing meets any statute, rule, or agency schedule.

Also out of scope for version 1: re-signing documents, preserving PDF/A conformance beyond what qpdf happens to keep, redacting by font-encoding cryptanalysis, and any promise about text that is only visible as outlines in a non-Type3 font without a Unicode map. The last item is documented in the threat model so the limit is visible. It is not silently upgraded to a `pass`.

## 5. Architecture

### Layout

```
src/proofredact/__init__.py           __version__ only; imports nothing else
src/proofredact/errors.py             ProofredactError and the four specific errors
src/proofredact/models.py             Verdict, MatchKind, Finding, Risk, RedactionReport
src/proofredact/engine/redact.py      redact_pdf
src/proofredact/verify/scan.py        verify_pdf
src/proofredact/verify/inspect.py     inspect_pdf
src/proofredact/cli/main.py           console script proofredact
src/proofredact/mcp/server.py         stdio server, console script proofredact-mcp
src/proofredact/mcp/tools.py          plain functions the server wraps
tests/                                pytest fixtures and verdict tests
```

Public functions:

```python
def redact_pdf(
    input_path,
    output_path,
    terms,
    *,
    case_insensitive: bool = False,
    password: str | None = None,
) -> RedactionReport: ...

def verify_pdf(
    path,
    terms,
    *,
    case_insensitive: bool = False,
    password: str | None = None,
    input_sha256: str | None = None,
    mode: str = "verify",
) -> RedactionReport: ...

def inspect_pdf(path, *, password: str | None = None) -> dict: ...
```

`proofredact.cli.main:main` and `proofredact.mcp.server:main` are the console entry points. Paths accept `str` or `os.PathLike`. `terms` is a non-empty sequence of non-empty `str`.

The stack is Python 3.11 or newer, pikepdf 9 or newer (qpdf), pytest 8 or newer, and the official `mcp` Python SDK 1.0 or newer. Everything runs locally. The content-stream parser is our code. pikepdf is the object model and the full-rewrite serializer. Do not shell out to `sed`, and do not decide redaction by running a regular expression over a content stream as the only strategy. A tokenizer is required because literal strings nest, escapes change the byte length, and hex strings contain whitespace.

### Engine algorithm

`redact_pdf` does the following, in order.

1. Resolve both paths. If they refer to the same file (same resolved path, or same device and inode when both exist), raise `SamePathError`. Do not open the input for writing. Do not pass `allow_overwriting_input=True`.
2. Validate `terms` as a non-empty sequence of non-empty strings. Otherwise raise `InvalidTermsError`.
3. Hash the input bytes with SHA-256 before any write. This is `input_sha256`.
4. Open the file with pikepdf. If it is encrypted and `password` is None, raise `EncryptedPdfError`, including the empty-user-password case where pikepdf can open the file and `is_encrypted` is true. If a password is provided and rejected, raise `EncryptedPdfError`. If the file is not encrypted, ignore a password that was passed.
5. Parse every content stream and every Form XObject. That includes each page `/Contents` (a single stream or an array), Form XObjects in resource dictionaries, appearance streams on annotations and form fields, and Form XObjects nested inside other Form XObjects. Guard cycles. Also parse streams that are in a resource dictionary even if no `Do` currently invokes them: an unreferenced-from-the-content but still-reachable XObject is still in the file.
6. Tokenize each stream. Respect comments, literal strings, hex strings, arrays, names, and inline images. An inline image runs from `BI` to `EI`; its dictionary and samples are not operators, and a naive split on whitespace will desynchronize the tokenizer and either miss text or corrupt the stream. If the tokenizer loses synchronization, record `parse_error` rather than saving a `pass`.
7. Inside each `BT`/`ET` text object, reconstruct text from the string operands of `Tj`, `'`, `"`, and `TJ`. For `"` the operand is the string after the two spacing numbers. For `TJ`, concatenate the strings and drop the numbers. Decode each string (escapes, hex, UTF-16 BOM, PDFDocEncoding) before concatenating. Do not insert a character for a kerning number. Do insert the characters of a string operand that is a space. Text-showing operators that appear outside `BT`/`ET` are their own text object.
8. If a text object's reconstruction contains any term, replace every text-showing string operand in that object with an empty string. Leave the operators, the kerning numbers, and the positioning in place so the stream stays syntactically valid. Blank every operand, not only the operands that individually contain the term. That is the split-`TJ` rule. A block that was `[(Hello) 40 (SECRET)] TJ` becomes `[() 40 ()] TJ`. Hello disappears. That over-redaction is required by the rule and is acceptable.
9. After per-object blanking, reconstruct each page in content-stream order, inlining Form XObject text at `Do`, still ignoring `TJ` numbers and inserting nothing between objects. If a term is present only in that page-level string, blank every text-showing operand on the page. Cross-object splits are handled here, in the parser, not by the byte fallback. Over-redaction of the page is acceptable. Under-redaction is a defect.
10. Walk the entire object graph. For every PDF string (not PDF name) whose decoded text contains a term, replace the string with an empty string. This covers Info, outlines, annotation contents, form values, ActualText, Alt, PieceInfo, and JavaScript stored as strings. Do not rewrite names such as `/FlateDecode`.
11. Remove embedded files whose bytes contain the term in any encoding the raw scan would use. Remove the file spec, not only the description. Apply the same rule to file specs hung off annotations.
12. Remove JavaScript actions and JavaScript name-tree entries whose script contains the term. Do not execute the script.
13. If a metadata / XMP stream, an XFA stream, a ToUnicode CMap, a PieceInfo stream, or any other decompressed non-image stream still contains a term as a contiguous decoded string, rewrite that stream without the term or replace it with an empty stream. Image streams are not emptied: they become `images_not_ocr` instead. Destroying arbitrary image bytes is Phase 3.
14. Save to `output_path` with a full qpdf rewrite. Do not pass `incremental=True`. Do not linearize. Do not pass an encryption parameter. The output is a new serialization of the resolved graph, unencrypted, with unreachable objects dropped. pikepdf's ordinary `pdf.save(output_path)` does this when `incremental` is left false and the destination is a different file.
15. Call `verify_pdf` on the output with `mode="redact"`, `password=None` (the output is unencrypted), and `input_sha256` set to the hash from step 3. Set `rewrite` to `full` on the returned report. Set `output_sha256` to the hash of the written file. The engine returns that report.

If step 15 returns `fail`, apply the aggressive fallback up to three times. Each attempt:

- empty any remaining PDF string that contains a term
- if a content stream's decompressed bytes still contain a term contiguously, replace that stream with an empty content stream
- apply step 13 again to non-image streams that still contain the term contiguously

Then save a full rewrite again and verify again. Stop early when the verdict is no longer `fail`. Append a note `fallback_applied:N` when `N > 0`. Do not draw a rectangle during fallback. Do not loop past three attempts. If the verdict is still `fail` after the third attempt, return that failing report and leave the output file in place so the operator can see it. A `partial` result (images, Type3, incremental count, unknown filter, parse error) is not a reason to keep looping. Fallback will not turn an image into a proof.

The fallback sees contiguous bytes only. `(SEC) 40 (RET) Tj` does not contain `SECRET` contiguously, so fallback will not repair a split `TJ` that the parser missed. Tests must fail an engine that relies on fallback for that fixture.

If verify raises `EncryptedPdfError` on the output, the engine raises `ProofredactError`. It does not report `pass`.

Input bytes are only read. After `redact_pdf` returns, the input file's SHA-256 equals the hash taken in step 3.

### Verifier

`verify_pdf` re-opens the path from disk. It does not accept a pikepdf handle from the engine. It hashes the file it opened.

When `input_sha256` is None, the report's `input_sha256` is the hash of `path` and `output_sha256` is None. When `input_sha256` is provided, the report's `input_sha256` is the provided value and `output_sha256` is the hash of `path`. Redact uses the second form. Plan and a standalone verify use the first. `mode` is whatever the caller passed (`plan`, `verify`, or `redact`) and must be one of those three strings.

The scan walks the same carriers the threat model lists, using its own tokenizer and its own string decoder, and applies the verdict rules in section 3. It records every finding, not only the first. `categories_checked` lists the categories actually scanned, using `MatchKind` values: `content_stream`, `metadata`, `annotation`, `outline`, `embedded_file`, `structure`, `javascript`, `form`, `xmp`, `raw_bytes`, `image`, `other`. A category that was skipped because of `parse_error` is omitted, and the risk is set. `encodings_checked` lists the encodings actually applied, using these names: `literal`, `hex`, `pdfdocencoding`, `utf-8`, `utf-16be`, `utf-16le`. The UTF-16 names include both the BOM and the no-BOM search.

`Finding.page` is 1-based. It is None for a hit that is not on a page. `Finding.object_id` is the PDF object number (the integer before `obj`), not the generation, and None for a raw-byte hit that is not inside a parsed object. `detail` is one short sentence. It may quote at most a few dozen characters of context. It is not a second copy of the page.

Classification:

- text-showing operators and decompressed page or Form XObject streams: `content_stream`
- `/Info`: `metadata`
- a metadata stream or XML packet: `xmp`
- annotations, including their appearances: `annotation`
- the outline tree: `outline`
- embedded file streams: `embedded_file`
- the structure tree and ActualText / Alt: `structure`
- JavaScript actions and the JavaScript name tree: `javascript`
- AcroForm values, appearances, and XFA: `form`
- a string on an image dictionary, as opposed to the pixels: `image`
- uncompressed file bytes that are not better classified: `raw_bytes`
- anything else that still contains the term: `other`

Image presence is a risk, not a finding, unless the term itself was recovered from that image's dictionary, stream (uncompressed), or related strings.

### Inspect

`inspect_pdf` does not take terms and does not produce a verdict. It opens the file under the same encryption rule (refuse without a password) and returns the dictionary in section 6. It exists so an agent can see what kind of file it is about to redact: page count, whether it is incremental, whether images will force `partial`, whether JavaScript is present.

### CLI and MCP

The CLI and the MCP server are thin. They validate arguments, enforce the MCP path jail and size cap, call the functions above, and serialize `RedactionReport.to_dict()` or the inspect dictionary. They do not implement a second redaction algorithm. MCP tool functions live in `proofredact.mcp.tools` so tests can call them without stdio. The server in `proofredact.mcp.server` wraps those functions. Neither prints the report to stdout. Stdout on the MCP process is the protocol. The CLI is the program that prints JSON to stdout.

### Dependencies and save settings

pikepdf 9 talks to a recent qpdf. Binary wheels bundle qpdf, so a normal install does not need a system `libqpdf` at runtime. A from-source build does. The save used by the engine is a full rewrite: `incremental` false, `linearize` false, no encryption argument. `object_stream_mode` may stay at qpdf's default. Tests that want to know whether a term survived must ask the verifier or decompress streams. They must not treat "the term's ASCII does not appear in the raw output" as the definition of success, because a future writer might recompress objects, and they must not treat a raw hit inside a compressed stream as success's failure.

## 6. Report schema

`RedactionReport.to_dict()` returns JSON-ready values. Enums become their strings (`"pass"`, `"content_stream"`). `None` stays JSON `null`. This is the object the CLI prints and the object the MCP tools return.

| Field | Type | Meaning |
| --- | --- | --- |
| `verdict` | `"pass"`, `"fail"`, or `"partial"` | Section 3. |
| `mode` | `"plan"`, `"verify"`, or `"redact"` | Which operation produced the report. Plan does not write. Verify does not write. Redact writes and then verifies. |
| `input_sha256` | string | Lowercase hex SHA-256, 64 characters, of the input file as stored on disk. For a standalone verify or a plan, that is the file being scanned. |
| `output_sha256` | string or null | Lowercase hex SHA-256 of the written file on a redact run, or of `path` when the caller passed `input_sha256` into `verify_pdf`. Null when there is no separate output. |
| `terms` | list of strings | The caller's terms, in order, unchanged. |
| `encodings_checked` | list of strings | Subset of `literal`, `hex`, `pdfdocencoding`, `utf-8`, `utf-16be`, `utf-16le`. |
| `categories_checked` | list of strings | `MatchKind` values the scan actually covered. |
| `findings` | list of objects | One object per recovered occurrence: `kind`, `term`, `page` (integer ≥ 1 or null), `object_id` (integer or null), `detail`. |
| `risks` | list of objects | `code` and `detail`. Any entry blocks `pass`. |
| `rewrite` | `"full"` or null | `"full"` only after a non-incremental save performed by this run. |
| `notes` | list of strings | Non-blocking observations. Suggested notes: `signature_present`, `decrypted_on_write`, `fallback_applied:N`, `javascript_present`. |

A finding means the term was recovered. A risk means it was not, or not only, a question of recovery: something we cannot see might still hold it, or the file structure itself is not a single clean revision. Notes are comments.

Example of a `partial` verify, pretty-printed the way the CLI prints reports (`indent=2`, `ensure_ascii=False`, trailing newline):

```json
{
  "verdict": "partial",
  "mode": "verify",
  "input_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "output_sha256": null,
  "terms": ["Project Nightingale"],
  "encodings_checked": ["literal", "hex", "pdfdocencoding", "utf-8", "utf-16be", "utf-16le"],
  "categories_checked": ["content_stream", "metadata", "image", "raw_bytes"],
  "findings": [],
  "risks": [
    {
      "code": "images_not_ocr",
      "detail": "Page 1 contains an image XObject and version 1 does not OCR."
    }
  ],
  "rewrite": null,
  "notes": []
}
```

### `inspect_pdf`

`inspect_pdf` returns this dictionary and nothing else. Counts are non-negative integers, not nested objects. Locations of terms come from a verify report, not from inspect.

| Field | Type | Meaning |
| --- | --- | --- |
| `sha256` | string | Lowercase hex SHA-256 of the on-disk bytes, before decryption. |
| `pages` | int | Number of pages. |
| `encrypted` | bool | True if the file on disk is encrypted. Inspect only returns this when a password was supplied and accepted; otherwise it raises `EncryptedPdfError`. |
| `incremental_eof_count` | int | `data.count(b"%%EOF")`. |
| `images` | int | Image XObjects plus inline images plus thumbnails. |
| `annotations` | int | Annotation dictionaries. |
| `outlines` | int | Outline items. |
| `embedded_files` | int | Embedded file specs. |
| `has_javascript` | bool | True if any JavaScript action or JavaScript name-tree entry exists. |
| `metadata_keys` | list of strings | Info keys without the leading slash (`Title`, `Author`, …), plus `XMP` when a metadata stream exists. Sorted, unique. |
| `page_text` | list | One entry per page, in order: `page` (1-based int), `text` (reconstructed text, at most 20000 characters), `truncated` (bool, true when the reconstruction was cut). |
| `risks` | list | Same `{code, detail}` objects as on a report. No terms are required to compute structural risks. |

The 20000-character cap is on Unicode characters, applied with a slice. `truncated` is true only when the cut discarded something. Empty pages appear in the list with empty text and `truncated` false. Reconstruction for `page_text` uses the same `TJ`-gap rule as the verifier, so inspect's text is what plan and verify will see as page text. It is capped so a huge content stream cannot blow up an MCP response. The cap does not apply to the verifier's matching: the verifier searches the full reconstruction, not the truncated preview.

### JSON schema

The MCP resource `proofredact://schema/report` returns this schema as `application/json`. It describes `RedactionReport.to_dict()`, not the inspect dictionary.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "proofredact://schema/report",
  "title": "RedactionReport",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "verdict",
    "mode",
    "input_sha256",
    "output_sha256",
    "terms",
    "encodings_checked",
    "categories_checked",
    "findings",
    "risks",
    "rewrite",
    "notes"
  ],
  "properties": {
    "verdict": {"enum": ["pass", "fail", "partial"]},
    "mode": {"enum": ["plan", "verify", "redact"]},
    "input_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "output_sha256": {
      "anyOf": [
        {"type": "null"},
        {"type": "string", "pattern": "^[0-9a-f]{64}$"}
      ]
    },
    "terms": {"type": "array", "items": {"type": "string"}, "minItems": 1},
    "encodings_checked": {"type": "array", "items": {"type": "string"}},
    "categories_checked": {"type": "array", "items": {"type": "string"}},
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["kind", "term", "page", "object_id", "detail"],
        "properties": {
          "kind": {
            "enum": [
              "content_stream",
              "metadata",
              "annotation",
              "outline",
              "embedded_file",
              "structure",
              "javascript",
              "form",
              "xmp",
              "raw_bytes",
              "image",
              "other"
            ]
          },
          "term": {"type": "string"},
          "page": {"anyOf": [{"type": "null"}, {"type": "integer", "minimum": 1}]},
          "object_id": {"anyOf": [{"type": "null"}, {"type": "integer"}]},
          "detail": {"type": "string"}
        }
      }
    },
    "risks": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["code", "detail"],
        "properties": {
          "code": {"type": "string", "minLength": 1},
          "detail": {"type": "string"}
        }
      }
    },
    "rewrite": {"anyOf": [{"type": "null"}, {"const": "full"}]},
    "notes": {"type": "array", "items": {"type": "string"}}
  }
}
```

## 7. MCP interface

The server name is `proofredact`. The transport is stdio. The entry point is `proofredact-mcp`, which calls `proofredact.mcp.server:main`. Build it on the official `mcp` Python SDK (`mcp>=1.0`), using `FastMCP` or the lower-level server. Tools are the plain functions in `proofredact.mcp.tools`. The server process does not print logs, reports, or PDF data to stdout. Stdout is the protocol. Diagnostics, if any, go to stderr and must not contain terms, passwords, page text, or document excerpts at any log level, including debug.

The server does not accept a root argument on any tool. A model client that could pass `root=/` would be able to turn the jail off. The root is the process working directory at startup, or `PROOFREDACT_ROOT` if that environment variable is set. Every path the tools touch is resolved against that root.

### Path jail and size cap

For each caller-supplied path:

- Reject a null byte (`UnsafePathError`).
- If the path is relative, join it to the root before resolving.
- Resolve symlinks and `..` with a realpath-style resolution.
- Accept the path only when the resolved path equals the resolved root or is a descendant of it. A symlink inside the root that points outside is a rejection, not a follow.
- For a file that will be read, reject a size greater than 104857600 bytes (100 MiB) before reading the body into a report path. For an output path that does not exist yet, require that its parent directory resolves inside the root.
- Do not return raw PDF bytes, base64 PDF, or a page rendering. Return the report dictionaries only.

`UnsafePathError`, `EncryptedPdfError`, `SamePathError`, and `InvalidTermsError` propagate as tool errors. They are not converted into a report with verdict `pass`. A tool error corresponds to CLI exit code 2, not to exit code 1.

### Tools

`inspect_pdf(path, password=None)` calls `inspect_pdf` and returns the inspect dictionary.

`plan_redaction(path, terms, case_insensitive=False, password=None)` calls `verify_pdf` on the input with `mode="plan"`. It does not write a file. The report describes what is in the file now. A `fail` plan means a redact run has work to do. A `partial` plan means a later `pass` is impossible in version 1 until the blocking condition is gone (for images, it will not be gone).

`redact_pdf(input_path, output_path, terms, case_insensitive=False, password=None)` calls the engine. The output path must be a different file inside the root. The return value is the engine's report (`mode` `redact`).

`verify_pdf(path, terms, case_insensitive=False, password=None)` calls `verify_pdf` with `mode="verify"` and `input_sha256=None`. This is the independent second pass. Agents use it on the output path after redaction. They must not treat the `redact_pdf` return value as the proof, even though that return value was also produced by the verifier: the second call is how a different process, later, shows the bytes on disk still say what the report said. It also keeps the tool boundary honest if a future engine bug starts returning a report it built itself.

`compare_pdf(input_path, output_path, terms, case_insensitive=False, password=None)` does not rewrite. It refuses identical paths with `SamePathError`. It returns:

```json
{
  "input_sha256": "<hex of input path>",
  "output_sha256": "<hex of output path>",
  "identical_bytes": false,
  "input_eof_count": 1,
  "output_eof_count": 1,
  "output_report": {}
}
```

`output_report` is a `verify_pdf` report on the output (`mode` `verify`). `identical_bytes` is true when the two hashes match, which means the output was not a distinct rewrite. The agent compares `input_sha256` to the hash from its earlier plan report if it wants to prove the input was not overwritten after planning.

Plan and verify are separate tools because the agent must not trust the redactor's own report alone. The writer has a motive, in the sense of a bug, to believe its blanking worked. A second tool forces a second call on the bytes that were actually saved. The prompt below tells the agent to do that, and to treat only `pass` as success.

### Prompt `redact_and_prove`

The server registers a prompt named `redact_and_prove` with this instruction:

> You are redacting a PDF with Proofredact. Do not draw black rectangles, and do not tell the user a file is clean because it looks redacted.
>
> 1. Call `plan_redaction` on the input path with the exact terms.
> 2. Choose an output path that is a different file under the server root. Never overwrite the input.
> 3. Call `redact_pdf` to write that new file.
> 4. Call `verify_pdf` on the output path with the same terms. This scan is the proof. Do not skip it, and do not treat the `redact_pdf` report as a substitute.
> 5. Only verdict `pass` is success. `fail` means a targeted string is still in the file. `partial` means the string was not found, but unproven content remains: images without OCR, a Type3 font, an unknown stream filter, more than one `%%EOF`, or a parse error. Partial is not a clean bill of health. Say that plainly.
>
> Do not claim the strings were removed from scanned pages or photographs. Version 1 does not read pixels.

### Resource

`proofredact://schema/report` returns the JSON schema in section 6. Clients that want to validate a report locally can fetch it. The schema does not include PDF bytes.

### Logging

Do not log terms at info, warning, error, or debug. Do not log passwords. Do not log reconstructed page text. It is fine to log that a redact run finished, the verdict, the risk codes, the input and output hashes, and the file sizes. The operator's report contains the terms because they asked for those terms. A debug log of the same strings would copy secrets into a log file the operator did not ask to curate.

## 8. CLI

The command is `proofredact`. Subcommands are `inspect`, `plan`, `redact`, and `verify`.

```
proofredact inspect [--password PASS] PDF
proofredact plan [--password PASS] [--ignore-case] --term TERM [--term TERM]... PDF
proofredact redact [--password PASS] [--ignore-case] --term TERM [--term TERM]... PDF OUTPUT
proofredact verify [--password PASS] [--ignore-case] --term TERM [--term TERM]... PDF
```

`--term` is required and repeatable on `plan`, `redact`, and `verify`. `--ignore-case` sets `case_insensitive=True`. `--password` is the PDF password. It may show up in the process list; that is a known version-1 limitation, and callers who care should use the library API and keep the password out of argv. The CLI must still not write the password into the JSON report or into an error message.

Stdout for `plan`, `redact`, and `verify` is one JSON document: `json.dumps(report.to_dict(), indent=2, ensure_ascii=False)` plus a trailing newline. No progress chatter on stdout. Stdout for `inspect` is the inspect dictionary in the same encoding. Stderr receives operational errors as plain text and does not echo the term list.

Exit codes:

| Code | When |
| --- | --- |
| 0 | `plan`, `redact`, or `verify` returned verdict `pass`. `inspect` produced a summary. |
| 1 | Verdict is `fail` or `partial`. |
| 2 | Usage error, missing file, `EncryptedPdfError`, `SamePathError`, `InvalidTermsError`, or any other operational failure. |

Exit code 1 still prints the report on stdout. A `redact` that exits 1 may have written an output file. That file is not clean. Scripts must check the exit code and the `verdict` field, not only the existence of the output path.

`inspect` has no verdict. Structural risks in its JSON do not by themselves change the exit code to 1. Failure to read the file is exit 2.

## 9. Verification methodology

Tests live in `tests/` and run with pytest. They build fixtures with pikepdf, in memory or in `tmp_path`. They do not check in opaque binary PDFs when the fixture can be generated. Generated fixtures are readable in review, which matters more here than in a normal project: a reviewer has to be able to see that the "redaction" under test really did leave the text in place.

Every redact test asserts three things that are independent of the verdict. The input file's SHA-256 is unchanged after the call. The output path is a different file. The output contains the byte string `%%EOF` exactly once.

Term absence is asserted through `verify_pdf`, and, for the uncompressed carriers, by decoding the relevant strings. A test that only checks `term.encode() not in output_bytes` is not sufficient: a compressed false positive can fail a good file, and a split `TJ` can pass a bad one. A test that only checks the engine's return value, without calling `verify_pdf` itself, does not exercise the independent path. Call `verify_pdf` from the test.

Construct the fixtures as follows. Expected verdicts are for the default case-sensitive match.

**Simple `Tj`.** One page, Helvetica, content stream `BT /F1 12 Tf 72 720 Td (SECRET) Tj ET`, with a normal font resource. `plan` and `verify` on this file return `fail` with a `content_stream` finding, page 1. After `redact_pdf` to a new path, `verify_pdf` on the output returns `pass`, the reconstructed page text does not contain `SECRET`, and the output has one `%%EOF`. There is no image in this fixture. If the test adds a font descriptor that is not an image, `pass` remains available.

**Split `TJ`.** Content stream `BT /F1 12 Tf 72 720 Td [(SEC) 40 (RET)] TJ ET`. The decompressed stream does not contain the contiguous bytes `SECRET`. `verify_pdf` on the input returns `fail` because reconstruction joins the operands. After redaction, `verify_pdf` returns `pass` and the text-showing operands are empty. An implementation that only searches contiguous bytes will leave the array in place; this test is how that bug is caught. Do not "fix" the test by making the verifier skip reconstruction.

**Hex string.** `BT /F1 12 Tf 72 720 Td <534543524554> Tj ET` (hex for `SECRET`). Input verify is `fail`. Output verify is `pass`.

**UTF-16 metadata.** Set the Info `/Title` (or `/Subject`) to a UTF-16BE PDF string of the term, with a BOM. Also build a variant whose UTF-16BE bytes have no BOM, by writing the raw string rather than letting pikepdf pick the encoding, if the binding allows it. Input verify is `fail`, kind `metadata`. After redaction the Info string is empty or otherwise free of the term, and verify is `pass` when the page has no images and no other risks.

**Annotation.** A text annotation whose `/Contents` is the term, on a page that otherwise has no text and no images. Input verify is `fail`, kind `annotation`. Output verify is `pass`.

**Outline.** One outline item whose title is the term. Input verify is `fail`, kind `outline`. Output verify is `pass`.

**Embedded file.** Attach a small text file (an embedded file spec and a stream) whose bytes are the term plus a newline. Input verify is `fail`, kind `embedded_file`. After redaction the embedded file is gone, not merely renamed, and verify is `pass`.

**Black rectangle over live text.** Page content paints `(SECRET) Tj` and then paints a black rectangle over that region (`0 0 0 rg` and a `re` `f` that covers the text position). The file looks redacted to a renderer and is not. `verify_pdf` returns `fail` with a `content_stream` finding. This is the regression the project is for. Redaction of this file, which has no image, then verifies as `pass`, and the text operand is gone. The rectangle may remain.

**Image-only page.** One page whose only content is an image XObject (a tiny RGB image or a minimal JPEG is enough) and whose strings do not contain the term. `verify_pdf` returns `partial`, with risk `images_not_ocr`, and no findings. It must not return `pass`. `redact_pdf` on this file also returns `partial`. Assert the verdict with `== Verdict.PARTIAL` or `== "partial"`, not with a truthiness check.

**Incremental second revision.** Build a one-page file whose uncompressed content stream contains the term, save it, then append a second revision (pikepdf incremental save, or a hand-written second xref and `%%EOF`) that replaces the page content with an empty stream while leaving the first revision's bytes in the file. The raw file contains `%%EOF` twice and still contains the term in the first revision's uncompressed bytes. `verify_pdf` returns `fail` (residual `raw_bytes` or `content_stream`), and the report also includes `incremental_revisions` if the count is greater than one. After `redact_pdf`, the output has exactly one `%%EOF`, the input hash is unchanged, and verify returns `pass` provided the fixture has no image.

**Refusals.** `redact_pdf` with the same path for input and output raises `SamePathError` and does not modify the file. Two different path strings that resolve to one file do the same (a symlink is enough). An empty term list, an empty string inside the list, and a bare `str` that is not wrapped in a list raise `InvalidTermsError`. An encrypted fixture opened with `password=None` raises `EncryptedPdfError` and does not write an output file.

**Case sensitivity.** The simple `Tj` fixture searched for `secret` returns `pass` when the painted string is `SECRET` and `case_insensitive` is false, and returns `fail` when `case_insensitive` is true. This locks the default.

**Hashes and EOF.** For every successful `redact_pdf` call, read the input before and after and compare digests. Count `%%EOF` on the output. Assert `report.output_sha256` equals the digest of the output file and `report.input_sha256` equals the digest of the input. Assert `report.rewrite == "full"` on a redact report.

Use `tmp_path`. Do not write fixtures into the repository root. Do not use the input path as the output path "just for a quick check."

## 10. Phase 1 acceptance criteria

Phase 1 is done when all of the following are true in this repository.

- `proofredact.engine.redact.redact_pdf`, `proofredact.verify.scan.verify_pdf`, and `proofredact.verify.inspect.inspect_pdf` behave as specified in sections 3, 5, and 6.
- The four CLI commands behave as specified in section 8, including exit codes and JSON on stdout.
- The MCP server runs on stdio under the name `proofredact`, exposes the five tools, the `redact_and_prove` prompt, and the `proofredact://schema/report` resource, and enforces the path jail and the 100 MiB cap.
- A library call, a CLI invocation, and an MCP tool call can each redact a simple `Tj` fixture to a new file and verify `pass` on the output.
- The hostile black-rectangle fixture fails `verify`. It does not come back as `pass` or `partial`.
- The image-only fixture is `partial`, from the library, the CLI (exit 1), and MCP.
- The split-`TJ` fixture is redacted by the parser. The output verifies `pass`, and the test does not depend on the contiguous-byte fallback.
- Input bytes are unchanged by redaction. Redacted output contains a single `%%EOF`.
- Encrypted files without a password are refused. Identical input and output paths are refused. Empty terms are refused.
- This roadmap is in the repository, and the tests that lock the fixtures above are in the repository.
- The verifier's module does not import the engine. That can be checked with a test that imports `proofredact.verify.scan` and asserts `proofredact.engine` was not imported as a consequence, or with a source check. Either is fine if it actually fails when someone adds the import.

A `partial` result reported to a user, a calling agent, or a shell script as if it were success is a phase-1 defect even when the matching code is correct.

## 11. Later phases

Later phases do not weaken phase 1. A phase-1 `pass` remains a text proof. New capabilities get new report fields or new notes so an old client can still tell the two apart.

### Phase 2 — matching and region redaction

Case-insensitive matching grows up. Beside `str.casefold`, the comparer applies NFKC, strips zero-width characters (at least U+200B, U+200C, U+200D, U+FEFF), and treats the soft hyphen as empty for matching purposes. The report records which normalizations ran, in a new note or a new field, so a phase-1 client can see that this was not the old comparer. The default stays case-sensitive and un-normalized until the caller opts in. Adding normalization to the default would change which files `pass` without a visible switch.

Regular expressions become available behind an explicit flag, default off. They are not the default, because a term that contains `.` or `(` is a literal today and must remain a literal. Patterns are limited (no unbounded backtracking, a timeout or a step cap) so a hostile pattern cannot pin the process. The report lists the patterns the way it lists terms today.

Region redaction takes a page number and a rectangle in user space. The engine removes content that paints inside that rectangle: text-showing operators whose text matrix places them inside, and `Do` invocations of Form XObjects or images that are entirely inside. It does not draw a black rectangle, a white rectangle, or a redaction annotation appearance. If a text run intersects the rectangle but the run's string cannot be split safely, the whole run is blanked. Over-redaction is acceptable. The region is an additional way to choose content. The proof is still the verifier: after the rewrite, the terms the caller named are absent, or, when the caller asked to delete a region without naming terms, the text reconstructed from inside that rectangle is empty and the report says which rule was used. A region run that only painted a box is a test failure.

Signature handling becomes explicit. The CLI and MCP gain a warning that names the signature and states that the rewrite will invalidate it. A flag `--allow-signed-input` is required to proceed when a signature is present; without the flag the run refuses with an error rather than quietly producing an unsigned file. The note `signature_present` remains. Refusal is the new default once this phase ships, which is a behavior change and should land with a version bump.

### Phase 3 — scans and pixels, labeled separately

Optional OCR, local only, using a local Tesseract or an equivalent the operator installed. It is off unless the caller passes a flag. There is still no cloud OCR and no network call. OCR results are a separate claim from the text proof. The report grows a field, for example `image_scan: "none" | "ocr" | "pixels"`, and a `pass` with `image_scan` `none` continues to mean what phase 1 means. A file that went through OCR does not reuse a bare `pass` to imply the same thing as a text-only file. If OCR finds the term in a bitmap, the verdict is `fail` until the pixels are destroyed. If OCR runs and does not find the term, the image risk is replaced by a recorded OCR note that names the engine and the page, and the verdict rules for that mode are documented next to the phase-1 rules rather than overwriting them.

Pixel destruction, in this same phase, overwrites samples inside an image XObject (and inline images) that OCR marked, or inside a caller-supplied region. The rewrite replaces the image stream with a new stream whose samples no longer contain the painted word. It does not stack a rectangle over the image. Thumbnails are in scope for the same treatment. The output is still a full qpdf rewrite with one `%%EOF`, and the text verifier still runs. A pixel pass and a text pass are both reported, and neither is silently implied by the other.

### Phase 4 — local GUI

A desktop application, still local, with no account and no upload. It shows the page before and after using a renderer, the list of findings, the risk list, and the verdict. The verdict is a banner that cannot display success unless the report's `verdict` is `pass`. `partial` is rendered as a warning with the risk codes in words ("this file contains images; the text proof does not cover them"), not as a green state and not as a synonym for done. The GUI calls the same library. It does not grow its own redaction implementation. Opening a file does not overwrite it; saving always asks for a new path, and the same-path refusal stays in the library where the GUI cannot bypass it.

### Phase 5 — corpus, fuzzing, audit

Build a corpus of generated fixtures that reproduce published failure modes: overlay-only redaction, incremental revisions, metadata left behind, attachments, split `TJ`, UTF-16 Info strings, optional-content layers, and structure-tree ActualText. Generate them in-repo rather than committing copyrighted court filings. Each corpus file has an expected verdict checked in beside it.

Fuzz the parser and the rewrite. Mutate synthetic PDFs, run them through qpdf's repair where the mutation is still a PDF, then through `redact_pdf` and `verify_pdf`. The oracle is: no crash, no `pass` when a term is still in a decompressed stream the test planted, input bytes unchanged, and output either absent (operational error) or a single-`%%EOF` file. Keep the fuzzer local. A crash in qpdf is a bug to report upstream and a case our size cap and "do not pass" error path must survive.

Commission or perform an independent read of the verifier against this roadmap, by someone who does not patch the engine in the same change. The question for that review is whether a `pass` can be produced while a term remains in any carrier section 3 lists. Findings from that review become fixtures before they become code changes.

## 12. Security boundaries

Proofredact reads PDFs, which are untrusted input with a long history of parser bugs. The boundaries below are part of the product, not packaging.

No network. The library, the CLI, and the MCP server do not open sockets, do not fetch remote PDFs, and do not phone home with the terms or the hashes. A `path` is a local filesystem path inside the MCP root. It is not a URL.

No in-place overwrite. `redact_pdf` raises `SamePathError` when the output resolves to the input. The engine does not open the input with permission to replace it. A crash mid-save must leave the input intact; writing to a temporary file in the output directory and replacing the output (never the input) is the right shape if a writer wants crash safety. The input's digest before and after the call is the test.

MCP path jail. Tool arguments cannot escape the root by using `..`, an absolute path, or a symlink. The root is not a tool parameter. The 100 MiB cap is enforced before the file is read into the process that builds a report. The library itself does not enforce the cap in version 1; callers other than MCP may process larger files at their own risk. MCP must enforce it.

Encrypted PDFs are refused without a password. A password, when supplied, is used to decrypt for reading and is not copied into the output, the report, or logs. The output of a redaction is unencrypted. Operators who need the output encrypted have to do that outside version 1, with a tool that wraps the already-proven bytes, and then understand that this scanner would need the new password to verify the ciphertext again.

`partial` is never reported as `pass`. Not by the library, not by mapping exit codes, not by an MCP tool description that says "success" when the verdict is `partial`, and not by the `redact_and_prove` prompt. Exit code 0 is only `pass` (and inspect's successful summary). Agents and shells that only check for a zero exit status must not be taught a different convention later.

Terms appear in the report because the operator asked to redact those terms. They do not appear in debug logs, info logs, error strings, or MCP stderr. Passwords do not appear in any of those places or in the report. Page text appears in the inspect dictionary, capped, because inspect is explicitly a "show me the text" operation. It does not appear in logs.

PDF JavaScript is data. It is removed when it contains a term and otherwise left alone. It is never executed, never passed to a JavaScript engine, and never used to decide a path or a shell command.

Do not construct shell commands by concatenating paths or terms. pikepdf is an in-process library. If a future phase shells out to a local OCR binary, the arguments are a list, the binary is a fixed path the operator configured, and the term list is not placed on that command line.

Reports are sensitive. They contain the terms and short excerpts in `detail`. A `pass` report is still sensitive, because the term list itself may be the secret. Callers should treat the JSON the way they treat the source PDF.

Parser failure is `parse_error` and at best `partial`, or an exception if the file cannot be opened at all. A failure to understand the file is not evidence that the term is absent. That is the fail-closed rule, and it is the rule an audit should try to break first: feed a truncated stream, an unknown filter, and a second `%%EOF`, and confirm none of them come back as `pass`.
