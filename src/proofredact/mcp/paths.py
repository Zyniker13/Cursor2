"""Path jail for Proofredact MCP tools.

Every PDF path an agent supplies is resolved under a root directory.
Relative paths join to that root. Absolute paths must still land inside
it. Symlinks are resolved, and a result outside the root is rejected.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import NoReturn


def resolve_under_root(path: str, root: str | None) -> Path:
    """Resolve ``path`` and require the result to stay inside ``root``.

    ``root`` defaults to the current working directory. Relative paths are
    joined to ``root``. Absolute paths are accepted only when the resolved
    path is still inside ``root``. Symlinks are resolved with
    ``Path.resolve()``. ``..`` components that escape ``root`` raise
    ``UnsafePathError``.

    The returned path may not exist yet (redaction outputs are created
    later). Existence is the caller's concern.
    """
    if root is None:
        # Optional process jail. A tool argument named root is still accepted
        # so tests can point at a fixture directory. Unset means the cwd.
        env_root = os.environ.get("PROOFREDACT_ROOT")
        if env_root:
            root = env_root
    path_text = _as_path_text(path, label="path")
    root_text = None if root is None else _as_path_text(root, label="root")
    if "\x00" in path_text or (root_text is not None and "\x00" in root_text):
        _raise_unsafe("path contains a NUL byte")
    if path_text.strip() == "":
        _raise_unsafe("path is empty")

    try:
        root_path = Path.cwd() if root_text is None else Path(root_text).expanduser()
        root_path = root_path.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        _raise_unsafe(f"root cannot be resolved: {root}", cause=exc)

    if not root_path.is_dir():
        _raise_unsafe(f"root is not a directory: {root_path}")

    try:
        candidate = Path(path_text).expanduser()
    except (OSError, RuntimeError, ValueError) as exc:
        _raise_unsafe(f"path cannot be parsed: {path_text}", cause=exc)

    # Joining an absolute path to root would discard the root. Absolute
    # inputs are checked against the jail after resolution instead.
    joined = candidate if candidate.is_absolute() else root_path / candidate
    try:
        resolved = joined.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        _raise_unsafe(f"path cannot be resolved: {path_text}", cause=exc)

    if not _is_inside(resolved, root_path):
        _raise_unsafe(
            f"path escapes root {root_path}: {path_text} resolves to {resolved}"
        )
    return resolved


def same_file(left: Path, right: Path) -> bool:
    """True when both paths are the same directory entry, including hard links."""
    if left == right:
        return True
    if not left.exists() or not right.exists():
        return False
    try:
        return os.path.samefile(left, right)
    except OSError:
        return False


def _is_inside(path: Path, root: Path) -> bool:
    """True when ``path`` is ``root`` or a descendant. Prefix strings are not used."""
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _as_path_text(value: str, *, label: str) -> str:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, str):
        return value
    try:
        text = os.fspath(value)
    except TypeError as exc:
        _raise_unsafe(f"{label} is not a path", cause=exc)
    if not isinstance(text, str):
        _raise_unsafe(f"{label} is not a text path")
    return text


def _raise_unsafe(message: str, *, cause: BaseException | None = None) -> NoReturn:
    """Raise the project ``UnsafePathError``, importing it at call time."""
    from proofredact.errors import UnsafePathError

    error = _build_unsafe(UnsafePathError, message)
    if cause is not None:
        raise error from cause
    raise error


def _build_unsafe(error_type: type[BaseException], message: str) -> BaseException:
    """Construct ``UnsafePathError`` from a message, adapting to its signature."""
    try:
        return error_type(message)
    except TypeError:
        return error_type(message, message)  # type: ignore[call-arg]
