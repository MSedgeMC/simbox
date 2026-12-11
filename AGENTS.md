# simbox — Agent & Engineering Guidelines

## Mission
Build a fast, reliable, end-to-end testable, non-commercial Linux orchestrator for Apple's ecosystem across `x86_64` and `aarch64` Linux hosts (NVIDIA, AMD RADV, Intel ANV, and CPU `lavapipe`) unifying:
- **Zero-VM Apple 27.2 Simulators & Mac-free Dev Loop** (`iOS`, `iPadOS`, `watchOS`, `tvOS`, `visionOS`, foldable `iPhone Duo`) powered by `x86sim`, rootless Darling, Swift/`xtool`, and cgroup freeze/thaw; and
- **Instant-On macOS 26 & 27 VMs** powered by `reims-vgpu`, QEMU/KVM/TCG, Ambrosia `vmapple`, QMP zero-CPU standby/wake, custom driver overlays, live snapshots, and SSH/`simctl` automation.

## Licensing & Legal Boundary
- **Keep the Non-Commercial license intact:** `LICENSE`, `NOTICE.md`, `license = "LicenseRef-NonCommercial"`, and the non-commercial description in `pyproject.toml` and `README.md` are binding. Never commit Apple binaries, IPSWs, `Xcode.xip`, SDKs, `SimulatorHID`, `CoreSimulatorBridge`, `*.usdz`, credentials, or tokens.

## Stack & Code Quality
- **Mandatory pre-read:** Before writing or modifying any code, read [COMMON_ISSUES.md](COMMON_ISSUES.md) and [ARCHITECTURE.md](ARCHITECTURE.md), and ensure none of those past review/CodeRabbit findings or DAG boundaries are violated.
- **Python 3.12+** (`src/simbox/` package layout, `pyproject.toml`, stdlib-first with zero runtime third-party dependencies).
- **Strict typing:** Full type annotations, `from __future__ import annotations`, dataclasses/TypedDicts/Enums, `py.typed`, and clean `mypy src/simbox`.
- **Testing & Linting:** Every PR MUST pass `ruff check .`, `ruff format --check .`, `mypy src/simbox`, `shellcheck src/simbox/guest/*.sh`, `bash -O compat32 -n src/simbox/guest/*.sh`, and `pytest -v`.
- **Modular DAG discipline:** Keep shared low-level infrastructure in `src/simbox/core/`, avoid cross-module `_private` imports and circular imports, and preserve PEP 562 lazy loading in `simbox.cli`.
- **Safe subprocesses:** Never use `shell=True` with untrusted/interpolated input. Always pass argv lists, explicit timeouts, `LC_ALL=C` when parsing output, and structured error types.
- **No secrets or binaries in git:** Store all runtime artifacts under `SIMBOX_HOME` (default `~/.local/share/simbox`).
- **Verification discipline:** Verify every host interaction defensively (SHA-256 checksums on downloaded release archives, atomic file writes via temp+rename, `dir_fd` anchoring where applicable, and explicit disk-space guards before allocating/downloading large images).
