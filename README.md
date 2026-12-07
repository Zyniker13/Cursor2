# Proofredact

Proofredact removes targeted strings from a PDF by deleting them from the file, then checks the file to prove those strings are gone. It does not draw black rectangles. A box painted over text leaves the text in the content stream, and this project exists to catch that failure.

After a `pass` result, the targeted strings are not recoverable from the places phase 1 knows how to read: decoded PDF strings, decompressed streams, reconstructed page text, metadata, annotations, outlines, forms, attachments, JavaScript, and the uncompressed bytes of the file. The rules and the limits are in [ROADMAP.md](ROADMAP.md). Read that before treating a result as proof.

Phase 1 does not OCR scans and does not redact pixels. A page that contains an image cannot receive `pass`. `partial` means "the strings were not found, and something we cannot prove is still in the file." That is not a clean bill of health.

## Install

Python 3.11 or newer. Parsing and saving use [pikepdf](https://pikepdf.readthedocs.io/) (qpdf).

```bash
pip install -e ".[dev]"
```

The console scripts are `proofredact` and `proofredact-mcp`.

## Command line

`plan`, `redact`, and `verify` write one JSON report to stdout and nothing else. They exit 0 when the verdict is `pass`, 1 when it is `fail` or `partial`, and 2 on usage or operational errors (missing file, encrypted PDF without a password, empty terms, output path identical to the input). `inspect` writes a JSON summary and exits 0 on success, 2 on error. It has no verdict.

Matching is a case-sensitive substring unless you pass `--ignore-case`. Repeat `--term` once per string. Over-redaction is acceptable. Leaving the string in the file is a defect.

```bash
proofredact inspect input.pdf

proofredact plan --term "Project Nightingale" input.pdf

proofredact redact --term "Project Nightingale" --term "Case 19-441" \
  input.pdf redacted.pdf

proofredact verify --term "Project Nightingale" --term "Case 19-441" \
  redacted.pdf
```

`redact` refuses to write when the output path resolves to the input path. Encrypted files need `--password`. The password is not written into the report. The redacted file is a full rewrite, saved without encryption.

Check the `verdict` field. A command that exits 1 has still written its report; if the command was `redact`, it may also have written an output file that is not clean. Do not ship that file.

## MCP server

`proofredact-mcp` serves the `proofredact` MCP server on stdio. Tools are `inspect_pdf`, `plan_redaction`, `redact_pdf`, `verify_pdf`, and `compare_pdf`. The prompt `redact_and_prove` tells an agent to plan, redact to a new path, then verify. The resource `proofredact://schema/report` is the JSON schema of the report.

Every path is resolved under a root, which is the server's working directory unless `PROOFREDACT_ROOT` is set. A path that escapes that root, including through a symlink, is rejected. Files larger than 100 MiB are rejected. The tools do not return PDF bytes.

```json
{
  "mcpServers": {
    "proofredact": {
      "command": "proofredact-mcp"
    }
  }
}
```

`verify_pdf` is a separate code path from the writer. Use it. Only `pass` means success. `partial` means images or other unproven content remain, and it must be reported that way.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `pass` | The terms were not found, no blocking risk remains, and the file has a single `%%EOF`. A redaction result is a full rewrite. |
| `fail` | A targeted term is still in decoded text, a decompressed stream, metadata, an annotation, an outline, a form, an attachment, JavaScript, or uncompressed bytes. |
| `partial` | The term was not found, but a blocking risk remains. Images without OCR, Type3 fonts, an unknown stream filter, more than one `%%EOF`, and a parse error all block `pass`. |

A black rectangle drawn over text that is still in the content stream is a `fail`, not a redaction.

## Tests

```bash
pytest
```

The verification section of [ROADMAP.md](ROADMAP.md) describes the fixtures: ordinary `Tj` text, a term split across a `TJ` array, hex strings, UTF-16 metadata, annotations, outlines, embedded files, a black rectangle over live text, an image-only page, and an incremental second revision.

## License

Apache License 2.0. See [LICENSE](LICENSE).
