"""simbox CLI package with PEP 562 lazy attribute loading for fast startup."""

from __future__ import annotations

from typing import Any

from simbox.cli.app import build_parser, main
from simbox.cli.common import LAZY_ATTRS, resolve_attr


def __getattr__(name: str) -> Any:
    return resolve_attr(name)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(LAZY_ATTRS))


__all__ = ["build_parser", "main"]
