"""Vindex — Database scanner with Sigma, YARA, and IOC support."""

__version__ = "0.1.0rc1"


def display_version() -> str:
    """Human-friendly SemVer-style version (PEP 440 stays canonical above)."""

    return __version__.replace("rc", "-rc", 1) if "rc" in __version__ else __version__
