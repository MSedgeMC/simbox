from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from simbox.errors import SimboxError

SIMBOX_HOME_ENV = "SIMBOX_HOME"
SIMBOX_X86SIM_BIN_ENV = "SIMBOX_X86SIM_BIN"
XDG_DATA_HOME_ENV = "XDG_DATA_HOME"
XDG_CONFIG_HOME_ENV = "XDG_CONFIG_HOME"
XDG_RUNTIME_DIR_ENV = "XDG_RUNTIME_DIR"
REIMS_CTL_DATA_DIR_ENV = "REIMS_CTL_DATA_DIR"
REIMS_CTL_CONFIG_DIR_ENV = "REIMS_CTL_CONFIG_DIR"
_OPT_REIMS_DIR = Path("/opt/reims-vgpu")

_QEMU_ARCH_ALIASES: dict[str, str] = {
    "x86_64": "x86_64",
    "x64": "x86_64",
    "amd64": "x86_64",
    "arm64": "aarch64",
    "aarch64": "aarch64",
}


def _safe_home() -> Path | None:
    """Return Path.home(), or None if the user's home directory cannot be determined."""
    try:
        return Path.home()
    except (RuntimeError, OSError):
        return None


def _safe_reims_data_dir() -> Path | None:
    """Return reims_data_dir(), or None if override is invalid or HOME cannot be resolved."""
    try:
        return reims_data_dir()
    except (ValueError, RuntimeError, OSError):
        return None


def xdg_data_home() -> Path:
    """Return $XDG_DATA_HOME if absolute and non-empty, otherwise ~/.local/share."""
    env_xdg = os.environ.get(XDG_DATA_HOME_ENV, "").strip()
    if env_xdg:
        candidate = Path(env_xdg)
        if candidate.is_absolute():
            return candidate
    return Path.home() / ".local" / "share"


def xdg_config_home() -> Path:
    """Return $XDG_CONFIG_HOME if absolute and non-empty, otherwise ~/.config."""
    env_xdg = os.environ.get(XDG_CONFIG_HOME_ENV, "").strip()
    if env_xdg:
        candidate = Path(env_xdg)
        if candidate.is_absolute():
            return candidate
    return Path.home() / ".config"


def _safe_expanduser(raw: str) -> Path | None:
    """Expand leading ``~`` safely, returning None when ``~user`` cannot be expanded."""
    path = Path(raw)
    try:
        return path.expanduser()
    except (RuntimeError, ValueError, OSError):
        return None


def reims_data_dir() -> Path:
    """Return reims-ctl's data directory (REIMS_CTL_DATA_DIR, else $XDG_DATA_HOME/reims-ctl)."""
    env_dir = os.environ.get(REIMS_CTL_DATA_DIR_ENV, "").strip()
    if env_dir:
        expanded = _safe_expanduser(env_dir)
        if expanded is None:
            raise ValueError(f"Invalid {REIMS_CTL_DATA_DIR_ENV} override: {env_dir!r}")
        return expanded
    return xdg_data_home() / "reims-ctl"


def reims_config_dir() -> Path:
    """Return reims-ctl's config directory (REIMS_CTL_CONFIG_DIR -> XDG_CONFIG_HOME/reims-ctl)."""
    env_dir = os.environ.get(REIMS_CTL_CONFIG_DIR_ENV, "").strip()
    if env_dir:
        expanded = _safe_expanduser(env_dir)
        if expanded is None:
            raise ValueError(f"Invalid {REIMS_CTL_CONFIG_DIR_ENV} override: {env_dir!r}")
        return expanded
    return xdg_config_home() / "reims-ctl"


def reims_runtime_dirs() -> list[Path]:
    """Return ordered deduplicated runtime directories reims-ctl uses for QMP sockets."""
    dirs: list[Path] = []
    uid = os.getuid()

    env_runtime = os.environ.get(XDG_RUNTIME_DIR_ENV, "").strip()
    if env_runtime:
        rt_path = Path(env_runtime)
        if rt_path.is_absolute():
            _append_unique(dirs, rt_path / "reims-ctl")

    env_tmp = os.environ.get("TMPDIR", "").strip()
    if env_tmp:
        _append_unique(dirs, Path(env_tmp) / f"reims-ctl-{uid}")

    _append_unique(dirs, Path(f"/tmp/reims-ctl-{uid}"))
    return dirs


def lookup_reims_vm_dir(
    vm_name: str,
    *,
    config_dir: Path | None = None,
    data_dir: Path | None = None,
) -> Path:
    """Resolve a VM's directory from vms.toml, falling back to <data_dir>/vms/<name>."""
    cfg_root = Path(config_dir).expanduser() if config_dir is not None else reims_config_dir()
    registry_path = cfg_root / "vms.toml"
    if registry_path.is_file():
        doc = tomllib.loads(registry_path.read_text(encoding="utf-8"))
        raw_vms = doc.get("vm", [])
        if isinstance(raw_vms, list):
            for entry in raw_vms:
                if not isinstance(entry, dict) or entry.get("name") != vm_name:
                    continue
                raw_dir = entry.get("dir")
                if isinstance(raw_dir, str) and bool(raw_dir.strip()):
                    return Path(raw_dir).expanduser()

    data_root = Path(data_dir).expanduser() if data_dir is not None else reims_data_dir()
    return data_root / "vms" / vm_name


def _default_simbox_home() -> Path:
    env_home = os.environ.get(SIMBOX_HOME_ENV, "").strip()
    if env_home:
        expanded = _safe_expanduser(env_home)
        if expanded is None:
            raise SimboxError(
                f"Invalid {SIMBOX_HOME_ENV} override: {env_home!r}",
                hint=(
                    "Set SIMBOX_HOME to an absolute path whose leading ~ can be expanded, "
                    "or unset it to use $XDG_DATA_HOME/simbox."
                ),
            )
        return expanded
    return xdg_data_home() / "simbox"


def is_generic_system_root(root: Path) -> bool:
    """Return True for shared system/toolchain prefixes (/, /usr, /usr/local, ~/.cargo)."""
    try:
        resolved = root.resolve()
    except (OSError, RuntimeError):
        resolved = root
    generic_roots = {
        Path("/"),
        Path("/usr"),
        Path("/usr/local"),
    }
    home = _safe_home()
    if home is not None:
        cargo_root = home / ".cargo"
        try:
            generic_roots.add(cargo_root.resolve())
        except (OSError, RuntimeError):
            generic_roots.add(cargo_root)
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
    def x86sim_dir(self) -> Path:
        return self.engine_dir / "x86sim"

    @property
    def x86sim_releases_dir(self) -> Path:
        return self.x86sim_dir / "releases"

    @property
    def x86sim_current_link(self) -> Path:
        return self.x86sim_dir / "current"

    @property
    def x86sim_manifest_file(self) -> Path:
        return self.x86sim_dir / "install-manifest.json"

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
    def native_freeze_dir(self) -> Path:
        return self.home / "native-freeze"

    @property
    def app_aot_cache_dir(self) -> Path:
        return self.home / "app-aot-cache"

    @property
    def shader_cache_dir(self) -> Path:
        return self.home / "shader-cache"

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


def _reims_ctl_qemu_current_dir() -> Path | None:
    reims_data = _safe_reims_data_dir()
    if reims_data is None:
        return None
    return reims_data / "qemu" / "current"


def find_reims_ctl(paths: SimboxPaths | None = None) -> Path | None:
    """Locate the reims-ctl binary across managed, cargo, system, and PATH locations."""
    resolved_paths = paths or SimboxPaths()
    candidates = [
        resolved_paths.engine_current_link / "bin" / "reims-ctl",
    ]
    home = _safe_home()
    if home is not None:
        candidates.append(home / ".cargo" / "bin" / "reims-ctl")
    candidates.append(_OPT_REIMS_DIR / "bin" / "reims-ctl")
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

    # 3. Source-built / reims-ctl managed QEMU under $REIMS_CTL_DATA_DIR or $XDG_DATA_HOME/reims-ctl
    if reims_qemu_current is not None:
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
    if reims_qemu_current is not None:
        _append_unique(candidates, reims_qemu_current / "bin" / tool_name)
        _append_unique(candidates, reims_qemu_current / tool_name)

    # Check parent directories of discovered QEMU binaries (where reims-vgpu-compile lives).
    for arch in ("x86_64", "aarch64"):
        qemu_bin = find_qemu_binary(arch, resolved_paths)
        if qemu_bin is not None:
            _append_unique(candidates, qemu_bin.parent / tool_name)
            _append_unique(candidates, qemu_bin.resolve().parent / tool_name)

    home = _safe_home()
    if home is not None:
        _append_unique(candidates, home / ".cargo" / "bin" / tool_name)
    _append_unique(candidates, _OPT_REIMS_DIR / "bin" / tool_name)
    _append_unique(candidates, _OPT_REIMS_DIR / "qemu" / "bin" / tool_name)

    for candidate in candidates:
        if _is_executable_file(candidate):
            return candidate

    which_hit = shutil.which(tool_name)
    if which_hit:
        return Path(which_hit)
    return None


def find_x86sim_binary(paths: SimboxPaths | None = None) -> Path | None:
    """Locate the managed or system `x86sim` binary / AppImage.

    When ``SIMBOX_X86SIM_BIN`` is explicitly set to a non-empty value, it is treated
    authoritatively (never silently falling back to another binary if the configured
    path is invalid, missing, or non-executable).
    """
    raw_env_bin = os.environ.get(SIMBOX_X86SIM_BIN_ENV)
    if raw_env_bin is not None:
        env_bin = raw_env_bin.strip()
        if env_bin:
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in env_bin):
                return None
            expanded = _safe_expanduser(env_bin)
            if expanded is not None and _is_executable_file(expanded):
                return expanded
            return None

    resolved_paths = paths or SimboxPaths()
    candidates: list[Path] = [
        resolved_paths.x86sim_current_link / "x86sim.AppImage",
        resolved_paths.x86sim_current_link / "x86sim",
    ]
    for candidate in candidates:
        if _is_executable_file(candidate):
            return candidate

    which_hit = shutil.which("x86sim")
    if which_hit:
        candidate = Path(which_hit)
        if _is_executable_file(candidate):
            return candidate

    try:
        xdg_candidate = xdg_data_home() / "x86sim" / "x86sim.AppImage"
    except (RuntimeError, OSError):
        xdg_candidate = None
    if xdg_candidate is not None and _is_executable_file(xdg_candidate):
        return xdg_candidate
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
