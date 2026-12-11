from __future__ import annotations

from importlib import metadata as _metadata

_FALLBACK_VERSION = "0.1.0"


def _resolve_version() -> str:
    try:
        return _metadata.version("simbox")
    except _metadata.PackageNotFoundError:
        return _FALLBACK_VERSION


__version__: str = _resolve_version()

__all__ = ["__version__"]
