# simbox — Agent & Engineering Guidelines

## Mission
Build a fast, reliable, end-to-end testable Virtual iPhone & macOS 27 Simulator engine on Linux (`x86_64` AMD Ryzen + Radeon Vega + Linux 7.2+ + `/dev/kvm` + `/dev/udmabuf`) powered by `reims-vgpu`, QEMU, Ambrosia, custom driver overlays, live snapshots, and SSH/`simctl` automation.

## Stack & Code Quality
- **Mandatory pre-read:** Before writing or modifying any code, read [COMMON_ISSUES.md](COMMON_ISSUES.md) and ensure none of those past review/CodeRabbit findings are repeated.
- **Python 3.14+** (`src/simbox/` package layout, `pyproject.toml`, stdlib-first with zero unnecessary heavy dependencies).
- **Strict typing** (full type annotations, `from __future__ import annotations`, dataclasses/TypedDicts/Enums).
- **Testing & Linting:** Every PR MUST pass `ruff check .`, `ruff format --check .`, and `pytest -v`.
- **Safe subprocesses:** Never use `shell=True` with untrusted/interpolated input. Always pass argv lists, explicit timeouts, and structured error types.
- **No secrets or binaries in git:** Never commit tokens, Apple IDs, `.qcow2`, `.ipsw`, `.xip`, or large downloaded archives. Store all runtime artifacts under `SIMBOX_HOME` (default `~/.local/share/simbox`).
- **Verification discipline:** Verify every host interaction defensively (SHA-256 checksums on downloaded release archives, atomic file writes via temp+rename, explicit disk-space guards before allocating/downloading large images).
