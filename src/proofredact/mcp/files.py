"""Local file checks for MCP tools. Nothing here opens a network connection."""

from __future__ import annotations

import hashlib
from pathlib import Path

from proofredact.mcp.policy import MAX_PDF_BYTES


class FileTooLargeError(Exception):
    """Raised when a PDF is over the 100MB tool limit."""

    def __init__(self, path: Path, size: int) -> None:
        self.path = path
        self.size = size
        super().__init__(
            f"{path} is {size} bytes, over the 100MB limit of {MAX_PDF_BYTES} bytes."
        )


class SourceModifiedError(Exception):
    """Raised when an operation changes the source PDF it was required to leave intact."""


class OutputMissingError(Exception):
    """Raised when redaction returns without creating the output file."""


def prepare_pdf(path: Path) -> None:
    """Require a regular file at or under the size limit. Do not read it yet."""
    if path.is_symlink() and not path.exists():
        raise FileNotFoundError(f"PDF not found: {path}")
    if path.is_dir():
        raise IsADirectoryError(f"path is a directory: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"PDF not found: {path}")
    size = path.stat().st_size
    if size > MAX_PDF_BYTES:
        raise FileTooLargeError(path, size)


def fingerprint(path: Path) -> dict[str, int | str]:
    """SHA-256, size, and ``%%EOF`` count. Refuses to read past the size limit."""
    prepare_pdf(path)
    digest = hashlib.sha256()
    marker = b"%%EOF"
    overlap = len(marker) - 1
    tail = b""
    eof_count = 0
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_PDF_BYTES:
                raise FileTooLargeError(path, size)
            digest.update(chunk)
            window = tail + chunk
            eof_count += window.count(marker)
            tail = window[-overlap:] if overlap else b""
    return {"sha256": digest.hexdigest(), "size": size, "eof_count": eof_count}


def begins_with(prefix: Path, host: Path) -> bool:
    """True when ``host`` starts with the full bytes of ``prefix``."""
    prefix_size = prefix.stat().st_size
    host_size = host.stat().st_size
    if host_size < prefix_size:
        return False
    remaining = prefix_size
    with prefix.open("rb") as left, host.open("rb") as right:
        while remaining:
            count = min(1024 * 1024, remaining)
            if left.read(count) != right.read(count):
                return False
            remaining -= count
    return True
