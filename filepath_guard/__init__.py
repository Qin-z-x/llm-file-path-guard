"""filepath-guard: static scan of generated file operations for path abuse."""

from .core import (
    DEFAULT_EXTENSIONS,
    FIXES,
    Finding,
    VERSION,
    iter_files,
    scan_file,
    scan_paths,
    scan_text,
    summarize,
)

__version__ = VERSION
__all__ = [
    "DEFAULT_EXTENSIONS",
    "FIXES",
    "Finding",
    "VERSION",
    "iter_files",
    "scan_file",
    "scan_paths",
    "scan_text",
    "summarize",
    "__version__",
]
