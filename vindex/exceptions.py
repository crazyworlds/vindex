"""Vindex base exceptions."""


class VindexError(Exception):
    """Base exception for all Vindex errors."""


class ConfigError(VindexError):
    """Raised when configuration is invalid or missing."""


class DatabaseError(VindexError):
    """Raised for database-layer failures."""


class RuleError(VindexError):
    """Raised for rule loading/compilation failures."""


class IOCError(VindexError):
    """Raised for IOC loading/matching failures."""


class OutputError(VindexError):
    """Raised for output handler failures."""


class SchemaVersionError(OutputError):
    """Raised when the unified DB schema is newer than or incompatible with vindex."""


class CheckpointError(VindexError):
    """Raised for checkpoint store failures."""
