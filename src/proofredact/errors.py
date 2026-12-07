"""Expected failures for the Proofredact library, CLI, and MCP server.

Operational failures raise these types. A PDF that still contains a targeted
string does not raise: the scan returns a report whose verdict is ``fail``.
"""


class ProofredactError(Exception):
    """Base class for expected Proofredact failures."""


class UnsafePathError(ProofredactError):
    """A path escaped the MCP root, contained a null, or was not usable.

    The library does not jail paths. The MCP layer raises this when a tool
    argument resolves outside the server root, including through a symlink.
    """


class EncryptedPdfError(ProofredactError):
    """The PDF is encrypted and no usable password was supplied.

    Also raised when a password was supplied and rejected. Callers must not
    treat this as a ``pass`` or ``partial`` verdict.
    """


class SamePathError(ProofredactError):
    """The output path is the same file as the input path.

    Redaction never overwrites its input, including when the two paths are
    different strings that resolve to one inode.
    """


class InvalidTermsError(ProofredactError):
    """The term list is missing, empty, or contains an empty string.

    A lone ``str`` is invalid too: it must be a list of terms, not one string
    to be iterated character by character.
    """
