class BitcoinLabError(Exception):
    """Base class for errors that should be shown cleanly by the CLI."""


class ParseError(BitcoinLabError):
    """Raised when serialized Bitcoin data is malformed or truncated."""


class RPCError(BitcoinLabError):
    """Raised when Bitcoin Core returns an RPC or transport error."""
