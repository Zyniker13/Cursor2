"""stdio MCP server for Proofredact.

The installed mcp package is 2.x. FastMCP was renamed to MCPServer; importing
``mcp.server.fastmcp`` raises ModuleNotFoundError. Tools, the prompt, and the
report resource are registered with MCPServer's current decorators. The
functions themselves live in tools.py, prompts.py, and schema.py so tests can
call them without starting stdio.
"""

from __future__ import annotations

import inspect

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from proofredact.mcp.prompts import redact_and_prove
from proofredact.mcp.schema import report_schema
from proofredact.mcp.tools import (
    compare_pdf,
    inspect_pdf,
    plan_redaction,
    redact_pdf,
    verify_pdf,
)

_INSTRUCTIONS = """\
Proofredact removes targeted strings from a local PDF and checks that they are gone.
It never sends the PDF, its bytes, or the password to the network.

Workflow, in order: plan_redaction on the source, redact_pdf to a new file
(output_path must differ from the source; never overwrite the source), verify_pdf
on that output, then compare_pdf. Do not trust the redact tool's own verdict.
Only a verify_pdf verdict of "pass" means the strings are proven gone.
"partial" means the terms were not found as text but the file is not clean
(blocking risk codes: images_not_ocr, type3_font, unknown_stream_filter,
incremental_revisions, parse_error). "fail" means the strings are still
recoverable; do not deliver the file as redacted. ok true only means the tool
ran. A black rectangle over text is not redaction.
Read proofredact://schema/report before interpreting a report.
Paths outside the jail raise UnsafePathError. SamePathError, EncryptedPdfError,
InvalidTermsError, and files over 100MB return ok false and are not verdicts.
The jail root is the tool's root argument, or PROOFREDACT_ROOT, or the working directory.
"""

mcp = MCPServer(
    "proofredact",
    title="Proofredact",
    description="Local PDF redaction that proves targeted strings are gone.",
    instructions=_INSTRUCTIONS,
)
# Same object under either name. Tests and callers may import `mcp` or `server`.
server = mcp

_READ_ONLY = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
# Writes a new file. The source is never overwritten; an existing output path
# may be replaced, so the write is marked destructive for clients.
_WRITES_OUTPUT = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=True,
    open_world_hint=False,
)

_TITLES = {
    "inspect_pdf": "Inspect PDF",
    "plan_redaction": "Plan redaction",
    "redact_pdf": "Redact PDF",
    "verify_pdf": "Verify PDF",
    "compare_pdf": "Compare PDFs",
}


def _register(fn: object, annotations: ToolAnnotations) -> None:
    name = getattr(fn, "__name__", "")
    mcp.add_tool(
        fn,  # type: ignore[arg-type]
        title=_TITLES.get(name),
        description=inspect.cleandoc(getattr(fn, "__doc__", None) or ""),
        annotations=annotations,
    )


_register(inspect_pdf, _READ_ONLY)
_register(plan_redaction, _READ_ONLY)
_register(redact_pdf, _WRITES_OUTPUT)
_register(verify_pdf, _READ_ONLY)
_register(compare_pdf, _READ_ONLY)

mcp.prompt(
    title="Redact and prove",
    description=inspect.cleandoc(redact_and_prove.__doc__ or ""),
)(redact_and_prove)

mcp.resource(
    "proofredact://schema/report",
    name="report_schema",
    title="Redaction report schema",
    description=inspect.cleandoc(report_schema.__doc__ or ""),
    mime_type="application/json",
)(report_schema)


def main() -> None:
    """Run the Proofredact MCP server on stdio. Does not open a network port."""
    mcp.run(transport="stdio")
