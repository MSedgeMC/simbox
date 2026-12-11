"""Centralized CLI logging configuration with verbosity levels and NO_COLOR support."""

from __future__ import annotations

import logging
import os
import sys
from typing import TextIO

_ANSI_RESET = "\033[0m"
_LEVEL_COLORS: dict[int, str] = {
    logging.DEBUG: "\033[36m",  # cyan
    logging.INFO: "\033[32m",  # green
    logging.WARNING: "\033[33m",  # yellow
    logging.ERROR: "\033[31m",  # red
    logging.CRITICAL: "\033[1;31m",  # bold red
}


def should_use_color(stream: TextIO | None = None) -> bool:
    """Return True if ANSI color output is permitted for stream (honors NO_COLOR)."""
    if os.environ.get("NO_COLOR", "") != "":
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    target = sys.stderr if stream is None else stream
    isatty = getattr(target, "isatty", None)
    if callable(isatty):
        try:
            return bool(isatty())
        except OSError:
            return False
    return False


class _SimboxFormatter(logging.Formatter):
    """Compact log formatter optionally coloring level prefixes."""

    def __init__(self, *, use_color: bool) -> None:
        super().__init__("%(levelname)s [%(name)s] %(message)s")
        self._use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        if not self._use_color:
            return rendered
        color = _LEVEL_COLORS.get(record.levelno)
        if not color:
            return rendered
        return f"{color}{rendered}{_ANSI_RESET}"


def resolve_log_level(*, verbose: int = 0, debug: bool = False, quiet: bool = False) -> int:
    """Map CLI verbosity flags (-v/-vv/--debug/-q) to a Python logging level."""
    if debug or verbose >= 2:
        return logging.DEBUG
    if verbose == 1:
        return logging.INFO
    if quiet:
        return logging.ERROR
    return logging.WARNING


def configure_logging(
    *,
    verbose: int = 0,
    debug: bool = False,
    quiet: bool = False,
    stream: TextIO | None = None,
) -> int:
    """Configure the ``simbox`` package logger idempotently and return the effective level."""
    level = resolve_log_level(verbose=verbose, debug=debug, quiet=quiet)
    target_stream = sys.stderr if stream is None else stream
    use_color = should_use_color(target_stream)

    root_logger = logging.getLogger("simbox")
    root_logger.setLevel(level)

    # Replace any previously attached simbox CLI handler so repeated main() calls stay clean.
    for existing in list(root_logger.handlers):
        if getattr(existing, "_simbox_cli_handler", False):
            root_logger.removeHandler(existing)

    handler = logging.StreamHandler(target_stream)
    handler.setLevel(level)
    handler.setFormatter(_SimboxFormatter(use_color=use_color))
    handler._simbox_cli_handler = True  # type: ignore[attr-defined]
    root_logger.addHandler(handler)
    return level


__all__ = [
    "configure_logging",
    "resolve_log_level",
    "should_use_color",
]
