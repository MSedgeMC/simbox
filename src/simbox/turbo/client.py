"""Unified NativeTurboClient composed from pool, automation, dev, and runtime domains."""

from __future__ import annotations

from simbox.turbo.automation import TurboAutomationMixin
from simbox.turbo.dev import TurboDevMixin
from simbox.turbo.pool import TurboPoolMixin


class NativeTurboClient(TurboPoolMixin, TurboAutomationMixin, TurboDevMixin):
    """Portable, zero-fork speed/dev/automation client wrapping x86sim."""


__all__ = ["NativeTurboClient"]
