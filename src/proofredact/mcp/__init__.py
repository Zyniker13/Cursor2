"""MCP tools for inspecting, redacting, and proving a local PDF.

The server process is ``proofredact.mcp.server:main`` (stdio). Importing this
package does not start it and does not import the redaction engine.
"""

from proofredact.mcp.paths import resolve_under_root
from proofredact.mcp.tools import (
    compare_pdf,
    inspect_pdf,
    plan_redaction,
    redact_pdf,
    verify_pdf,
)

__all__ = [
    "compare_pdf",
    "inspect_pdf",
    "plan_redaction",
    "redact_pdf",
    "resolve_under_root",
    "verify_pdf",
]
