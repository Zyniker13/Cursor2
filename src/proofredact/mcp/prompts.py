"""Prompt text for a redaction the agent has to prove, not merely paint over."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field


def redact_and_prove(
    path: Annotated[
        str,
        Field(
            description=(
                "PDF to redact. This source file must stay byte-for-byte unchanged. "
                "Pass it to the tools as path. It is confined to the path jail."
            )
        ),
    ],
    terms: Annotated[
        str,
        Field(
            description=(
                "Comma-separated terms to remove. Split on commas, strip whitespace, "
                "and pass the resulting list to the tools. Do not drop a term because "
                "it looks sensitive."
            )
        ),
    ],
) -> str:
    """Plan a local redaction, write a new file, and prove the strings are gone.

    Partial is incomplete. Fail means the strings are still recoverable.
    Only a verify_pdf verdict of pass is proof. Do not send the PDF anywhere.
    """
    parsed = [part.strip() for part in terms.split(",") if part.strip()]
    shown = ", ".join(parsed) if parsed else terms.strip()
    term_json = ", ".join(repr(part) for part in parsed) if parsed else repr(terms)
    return f"""Redact this PDF locally and prove the targeted strings are gone.

Source path: {path}
Terms (comma-separated): {shown}
Terms to pass as a JSON list: [{term_json}]

Follow this order. Do not skip ahead and do not deliver the file early.

1. Read the resource proofredact://schema/report so you know what verdict, findings, and risks mean.
2. Call plan_redaction on the source path with those terms. This only reads. It must not write a file.
   - fail: the terms are still present and redaction is required.
   - pass: the terms were not found and there are no blocking risks.
   - partial: the terms were not found as text, but the file is not clean.
3. Call redact_pdf with a NEW output_path inside the same root. output_path must differ from the source path. Never overwrite the source, never write in place, and never replace the source with a drawing.
4. Call verify_pdf on the output_path (the new file), with the same terms. Do not trust the redact tool's own verdict. The redact tool reporting pass is not proof.
5. Call compare_pdf on the source path and the output path. Confirm the source bytes are the file you started with and read the after-file verdict.

Verdict policy, which overrides any impression created by a black rectangle:
- Only a verify_pdf verdict of "pass" means the targeted strings are gone. That is the only result that may be described as proven.
- "partial" is incomplete. The terms were not found as text, but images, Type3 fonts, unknown filters, incremental revisions, or parse gaps remain. The file is not clean. Blocking risk codes: images_not_ocr, type3_font, unknown_stream_filter, incremental_revisions, parse_error.
- "fail" means the strings are still in the file and still recoverable. Do not tell the user the document is redacted. Do not deliver the file as redacted.
- ok true only means the tool ran. A fail or partial report is still ok true. Read verdict.
- A black box, black rectangle, or highlight drawn over text is not redaction. The text is still in the file when verify returns fail.

Stay inside the path jail. A path outside it raises UnsafePathError; do not retry with a wider root. Do not send the PDF, its bytes, or excerpts of the targeted strings to the network, to another service, or to a model endpoint. Do not claim the strings were removed from scanned pages or photographs: images are not read. Keep the password out of your final answer. If a tool returns ok false, or raises, stop and report that error instead of claiming the document was redacted.
"""
