from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SIMBOX_HOME_ENV = "SIMBOX_HOME"
XDG_DATA_HOME_ENV = "XDG_DATA_HOME"
_OPT_REIMS_DIR = Path("/opt/reims-vgpu")

_QEMU_ARCH_ALIASES: dict[str, str] = {
    "x86_64": "x86_64",
    "x64": "x86_64",
    "amd64": "x86_64",
    "arm64": "aarch64",
    "aarch64": "aarch64",
}


def xdg_data_home() -> Path:
    """Return $XDG_DATA_HOME if non-empty, otherwise ~/.local/share."""
    env_xdg = os.environ.get(XDG_DATA_HOME_ENV, "").strip()
    if env_xdg:
        return Path(env_xdg).expanduser()
    return Path.home() / ".local" / "share"


def _default_simbox_home() -> Path:
    env_home = os.environ.get(SIMBOX_HOME_ENV, "").strip()
    if env_home:
        return Path(env_home).expanduser()
    return xdg_data_home() / "simbox"


def is_generic_system_root(root: Path) -> bool:
    """Return True for shared system/toolchain prefixes (/, /usr, /usr/local, ~/.cargo)."""
    try:
        resolved = root.resolve()
    except OSError:
        resolved = root
    generic_roots = {
        Path("/"),
        Path("/usr"),
        Path("/usr/local"),
        (Path.home() / ".cargo").resolve(),
    }
    return resolved in generic_roots


@dataclass(frozen=True)
class SimboxPaths:
    """Resolved runtime paths under SIMBOX_HOME (default ~/.local/share/simbox)."""

    home: Path = field(default_factory=_default_simbox_home)

    def __post_init__(self) -> None:
        normalized = Path(self.home).expanduser()
        object.__setattr__(self, "home", normalized)

    @classmethod
    def resolve(cls, home: Path | str | None = None) -> SimboxPaths:
        if home is None:
            return cls()
        return cls(home=Path(home))

    @property
    def engine_dir(self) -> Path:
        return self.home / "engine"

    @property
    def engine_releases_dir(self) -> Path:
        return self.engine_dir / "releases"

    @property
    def engine_current_link(self) -> Path:
        return self.engine_dir / "current"

    @property
    def engine_source_dir(self) -> Path:
        return self.engine_dir / "src" / "reims-vgpu"

    @property
    def vms_dir(self) -> Path:
        return self.home / "vms"

    @property
    def downloads_dir(self) -> Path:
        return self.home / "downloads"

    @property
    def snapshots_dir(self) -> Path:
        return self.home / "snapshots"

    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"

    @property
    def state_file(self) -> Path:
        return self.home / "state.json"

    def ensure_dirs(self) -> None:
        for directory in (
            self.home,
            self.engine_dir,
            self.engine_releases_dir,
            self.vms_dir,
            self.downloads_dir,
            self.snapshots_dir,
            self.logs_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


def _is_executable_file(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def _append_unique(items: list[Path], candidate: Path) -> None:
    if candidate not in items:
        items.append(candidate)


def _reims_ctl_qemu_current_dir() -> Path:
    return xdg_data_home() / "reims-ctl" / "qemu" / "current"


def find_reims_ctl(paths: SimboxPaths | None = None) -> Path | None:
    """Locate the reims-ctl binary across managed, cargo, system, and PATH locations."""
    resolved_paths = paths or SimboxPaths()
    candidates = [
        resolved_paths.engine_current_link / "bin" / "reims-ctl",
        Path.home() / ".cargo" / "bin" / "reims-ctl",
        _OPT_REIMS_DIR / "bin" / "reims-ctl",
    ]
    for candidate in candidates:
        if _is_executable_file(candidate):
            return candidate

    which_hit = shutil.which("reims-ctl")
    if which_hit:
        return Path(which_hit)
    return None


def _non_generic_reims_ctl_roots(resolved_paths: SimboxPaths) -> list[Path]:
    roots: list[Path] = []
    reims_ctl = find_reims_ctl(resolved_paths)
    if reims_ctl is None:
        return roots
    for ctl_path in (reims_ctl, reims_ctl.resolve()):
        root = ctl_path.parent.parent
        if not is_generic_system_root(root):
            _append_unique(roots, root)
    return roots


def find_qemu_binary(arch: str, paths: SimboxPaths | None = None) -> Path | None:
    """Locate qemu-system-<arch> under engine qemu/bin, reims-ctl XDG cache, bin, or PATH."""
    normalized_arch = _QEMU_ARCH_ALIASES.get(arch.strip().lower())
    if normalized_arch is None:
        raise ValueError(f"Unsupported QEMU architecture: {arch!r}")

    binary_name = f"qemu-system-{normalized_arch}"
    resolved_paths = paths or SimboxPaths()
    ctl_roots = _non_generic_reims_ctl_roots(resolved_paths)
    reims_qemu_current = _reims_ctl_qemu_current_dir()

    candidates: list[Path] = []

    # 1. Managed engine_current_link/qemu/bin (and legacy qemu/)
    _append_unique(candidates, resolved_paths.engine_current_link / "qemu" / "bin" / binary_name)
    _append_unique(candidates, resolved_paths.engine_current_link / "qemu" / binary_name)

    # 2. Sibling qemu/bin of discovered reims-ctl (skipping generic system roots)
    for root in ctl_roots:
        _append_unique(candidates, root / "qemu" / "bin" / binary_name)
        _append_unique(candidates, root / "qemu" / binary_name)

    # 3. Source-built / reims-ctl managed QEMU under $XDG_DATA_HOME/reims-ctl/qemu/current
    _append_unique(candidates, reims_qemu_current / "bin" / binary_name)
    _append_unique(candidates, reims_qemu_current / binary_name)

    # 4. System /opt/reims-vgpu/qemu/bin
    _append_unique(candidates, _OPT_REIMS_DIR / "qemu" / "bin" / binary_name)
    _append_unique(candidates, _OPT_REIMS_DIR / "qemu" / binary_name)

    # 5. Fallback generic root/bin under managed / non-generic engine roots
    _append_unique(candidates, resolved_paths.engine_current_link / "bin" / binary_name)
    for root in ctl_roots:
        _append_unique(candidates, root / "bin" / binary_name)

    for candidate in candidates:
        if _is_executable_file(candidate):
            return candidate

    which_hit = shutil.which(binary_name)
    if which_hit:
        return Path(which_hit)
    return None


def find_engine_tool(tool_name: str, paths: SimboxPaths | None = None) -> Path | None:
    """Locate a companion reims-vgpu executable (e.g. reims-vgpu-compile, reims-restore)."""
    resolved_paths = paths or SimboxPaths()
    candidates: list[Path] = [
        resolved_paths.engine_current_link / "bin" / tool_name,
        resolved_paths.engine_current_link / "qemu" / "bin" / tool_name,
        resolved_paths.engine_current_link / "qemu" / tool_name,
    ]

    reims_ctl = find_reims_ctl(resolved_paths)
    if reims_ctl is not None:
        for ctl_path in (reims_ctl, reims_ctl.resolve()):
            _append_unique(candidates, ctl_path.parent / tool_name)
            root = ctl_path.parent.parent
            if not is_generic_system_root(root):
                _append_unique(candidates, root / "qemu" / "bin" / tool_name)
                _append_unique(candidates, root / "qemu" / tool_name)

    reims_qemu_current = _reims_ctl_qemu_current_dir()
    _append_unique(candidates, reims_qemu_current / "bin" / tool_name)
    _append_unique(candidates, reims_qemu_current / tool_name)

    # Check parent directories of discovered QEMU binaries (where reims-vgpu-compile lives).
    for arch in ("x86_64", "aarch64"):
        qemu_bin = find_qemu_binary(arch, resolved_paths)
        if qemu_bin is not None:
            _append_unique(candidates, qemu_bin.parent / tool_name)
            _append_unique(candidates, qemu_bin.resolve().parent / tool_name)

    _append_unique(candidates, Path.home() / ".cargo" / "bin" / tool_name)
    _append_unique(candidates, _OPT_REIMS_DIR / "bin" / tool_name)
    _append_unique(candidates, _OPT_REIMS_DIR / "qemu" / "bin" / tool_name)

    for candidate in candidates:
        if _is_executable_file(candidate):
            return candidate

    which_hit = shutil.which(tool_name)
    if which_hit:
        return Path(which_hit)
    return None


def _fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def atomic_write_text(
    path: Path,
    content: str,
    *,
    encoding: str = "utf-8",
    mode: int | None = None,
) -> None:
    """Atomically write UTF-8 text via a same-directory temp file and os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    effective_mode = mode
    if effective_mode is None:
        try:
            effective_mode = stat.S_IMODE(target.stat().st_mode)
        except FileNotFoundError:
            effective_mode = None

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding=encoding,
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if effective_mode is not None:
            os.chmod(tmp_path, effective_mode)
        os.replace(tmp_path, target)
        tmp_path = None
        _fsync_dir(target.parent)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def atomic_write_json(
    path: Path,
    payload: Any,
    *,
    indent: int = 2,
    mode: int | None = None,
) -> None:
    """Atomically serialize payload as formatted JSON and write it to path."""
    serialized = json.dumps(payload, indent=indent, sort_keys=True, allow_nan=False) + "\n"
    atomic_write_text(path, serialized, mode=mode)
