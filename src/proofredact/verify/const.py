"""Shared limits for the verifier.

The scan refuses files larger than 100MB. Findings and page-text previews are
capped so a noisy document cannot turn a report into a dump of the file.
"""

from __future__ import annotations

MAX_PDF_BYTES = 100 * 1024 * 1024
MAX_FINDINGS = 50
MAX_PAGE_TEXT = 20_000
MAX_SNIPPET = 80
MAX_DETAIL = 160

# Encodings the scanner actually applies. Order is the public report order.
ENCODINGS_CHECKED = [
    "utf-8",
    "latin-1",
    "utf-16-be",
    "utf-16-le",
    "utf-16-be-bom",
    "utf-16-le-bom",
    "pdf-hex-decoded",
    "pdf-literal-decoded",
    "content-stream-reconstructed",
]

# Categories walked on every opened document, whether or not each one has hits.
CATEGORIES_CHECKED = [
    "content_streams",
    "strings",
    "metadata",
    "xmp",
    "annotations",
    "outlines",
    "forms",
    "embedded_files",
    "javascript",
    "structure",
    "raw_uncompressed",
    "images",
    "fonts",
]
