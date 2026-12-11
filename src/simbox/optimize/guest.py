"""macOS guest optimization script resolution and structured output parsing."""

from __future__ import annotations

import contextlib
import importlib.resources
import re
from collections.abc import Iterator
from pathlib import Path

from simbox.errors import SimboxError
from simbox.optimize.lock import VmManagerProtocol


def _parse_guest_optimize_summary(guest_out: str) -> tuple[str, str]:
    """Parse debloat-macos.sh summary into `(step_status, concise_detail)`."""
    lines = guest_out.splitlines()
    start_idx = 0
    for idx, raw_line in enumerate(lines):
        if raw_line.strip() == "=== simbox macOS debloat summary ===":
            start_idx = idx + 1
            break
    summary_lines = lines[start_idx:]

    applied_idx: int | None = None
    applied_header = ""
    applied_header_count: int | None = None
    for idx, raw_line in enumerate(summary_lines):
        stripped = raw_line.strip()
        m = re.match(r"^Applied\s*\(([0-9]{1,9})\)\s*:$", stripped)
        if m:
            applied_idx = idx
            applied_header = stripped
            applied_header_count = int(m.group(1))
            break
    if applied_idx is None:
        for idx, raw_line in enumerate(summary_lines):
            stripped = raw_line.strip()
            if stripped.startswith("Applied"):
                applied_idx = idx
                applied_header = stripped
                break
    if applied_idx is None:
        return ("applied", "Completed guest optimization")

    applied_items: list[str] = []
    skipped_idx: int | None = None
    skipped_header_count: int | None = None
    for idx, raw_line in enumerate(summary_lines[applied_idx + 1 :], start=applied_idx + 1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        m_skip = re.match(r"^Skipped/Warnings\s*\(([0-9]{1,9})\)\s*:$", stripped)
        if m_skip:
            skipped_idx = idx
            skipped_header_count = int(m_skip.group(1))
            break
        if stripped.startswith("+ "):
            item = stripped[2:].strip()
            if item:
                applied_items.append(item)
            continue
        break

    skipped_items: list[str] = []
    if skipped_idx is None:
        for idx, raw_line in enumerate(summary_lines[applied_idx + 1 :], start=applied_idx + 1):
            stripped = raw_line.strip()
            m_skip = re.match(r"^Skipped/Warnings\s*\(([0-9]{1,9})\)\s*:$", stripped)
            if m_skip:
                skipped_idx = idx
                skipped_header_count = int(m_skip.group(1))
                break
    if skipped_idx is not None:
        for raw_line in summary_lines[skipped_idx + 1 :]:
            stripped = raw_line.strip()
            if not stripped:
                continue
            if stripped.startswith("- "):
                item = stripped[2:].strip()
                if item:
                    skipped_items.append(item)
                continue
            break

    skipped_count = len(skipped_items) if skipped_items else (skipped_header_count or 0)
    skip_suffix = f" ({skipped_count} skipped/warning(s))" if skipped_count > 0 else ""

    if applied_items:
        preview = ", ".join(applied_items[:6])
        if len(applied_items) > 6:
            preview = f"{preview} (+{len(applied_items) - 6} more)"
        return ("applied", f"Applied {len(applied_items)} optimization(s): {preview}{skip_suffix}")

    if applied_header_count is not None:
        if applied_header_count == 0:
            status = "skipped" if skipped_count > 0 else "applied"
            return (status, f"Applied 0 optimizations{skip_suffix}")
        return ("applied", f"Applied {applied_header_count} optimization(s){skip_suffix}")

    if applied_header.endswith(":"):
        cleaned = applied_header.rstrip(":").strip() or "Completed guest optimization"
        return ("applied", f"{cleaned}{skip_suffix}")
    return ("applied", f"{applied_header}{skip_suffix}")


def _summarize_guest_optimize_output(guest_out: str) -> str:
    """Summarize debloat-macos.sh stdout into a concise single-line OptimizeStep detail."""
    _, detail = _parse_guest_optimize_summary(guest_out)
    return detail


@contextlib.contextmanager
def _resolve_debloat_script(vm_manager: VmManagerProtocol) -> Iterator[Path]:

    override = vm_manager.paths.home / "guest" / "debloat-macos.sh"
    if override.is_file():
        yield override
        return
    resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
    if not resource.is_file():
        raise SimboxError(
            "Packaged guest script 'debloat-macos.sh' not found",
            hint=f"Reinstall simbox or provide an override at {override}.",
        )
    with importlib.resources.as_file(resource) as resolved:
        yield resolved


parse_guest_optimize_summary = _parse_guest_optimize_summary
summarize_guest_optimize_output = _summarize_guest_optimize_output
resolve_debloat_script = _resolve_debloat_script
