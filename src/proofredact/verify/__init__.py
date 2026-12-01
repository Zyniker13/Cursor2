"""Independent verifier for Proofredact.

Given a PDF and a list of terms, decide whether those strings are still
recoverable from the file. Drawn rectangles are not evidence of removal.
This package does not import the redaction engine.
"""

from proofredact.verify.inspect import inspect_pdf
from proofredact.verify.scan import verify_pdf

__all__ = ["inspect_pdf", "verify_pdf"]
