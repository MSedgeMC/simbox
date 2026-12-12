"""Xcode system resources extraction (local .xip/.app/.pkg or from macOS VM via SSH)."""

from __future__ import annotations

import contextlib
import os
import secrets
import shlex
import shutil
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.core.fs import fsync_dir
from simbox.core.validate import has_control_chars
from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError
from simbox.native.models import (
    MAX_USDZ_BYTES,
    MAX_XCODE_PKG_BYTES,
    resolve_x86sim_binary,
    run_x86sim,
    validate_path,
    validate_timeout,
)
from simbox.paths import SimboxPaths, xdg_data_home

if TYPE_CHECKING:
    from simbox.ssh import GuestSshClient

_fsync_dir = fsync_dir
_has_control_chars = has_control_chars
_validate_path = validate_path
_validate_timeout = validate_timeout
_run_x86sim = run_x86sim


def _merged_x86sim_env(env_overrides: Mapping[str, str] | None = None) -> dict[str, str]:
    merged = dict(os.environ)
    if env_overrides:
        merged.update(env_overrides)
    return merged


def _open_dir_fd_no_follow(directory: Path) -> int:
    """Open directory step-by-step from '/' using O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC."""
    abs_dir = directory.absolute()
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in abs_dir.parts[1:]:
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


def _x86sim_data_dir(env_overrides: Mapping[str, str] | None = None) -> Path:
    """Resolve x86sim data dir using the merged child env and AppRun precedence rules."""
    merged = _merged_x86sim_env(env_overrides)
    env_data = merged.get("X86SIM_DATA", "").strip()
    if env_data:
        return _validate_path(env_data, "X86SIM_DATA")
    env_xdg = merged.get("XDG_DATA_HOME", "").strip()
    if env_xdg:
        return _validate_path(env_xdg, "XDG_DATA_HOME") / "x86sim"
    env_home = merged.get("HOME", "").strip()
    if env_home:
        return _validate_path(env_home, "HOME") / ".local" / "share" / "x86sim"
    try:
        return xdg_data_home() / "x86sim"
    except (RuntimeError, ValueError, OSError) as exc:
        raise HostCheckError(f"Failed to resolve x86sim data directory: {exc}") from exc


def _x86sim_devicemodels_dir(env_overrides: Mapping[str, str] | None = None) -> Path:
    """Resolve x86sim devicemodels dir independently of X86SIM_DATA (matching devicemodel.rs)."""
    merged = _merged_x86sim_env(env_overrides)
    env_dm = merged.get("X86SIM_DEVICEMODELS", "").strip()
    if env_dm:
        return _validate_path(env_dm, "X86SIM_DEVICEMODELS")
    env_xdg = merged.get("XDG_DATA_HOME", "").strip()
    if env_xdg:
        return _validate_path(env_xdg, "XDG_DATA_HOME") / "x86sim" / "devicemodels"
    env_home = merged.get("HOME", "").strip()
    if env_home:
        return _validate_path(env_home, "HOME") / ".local" / "share" / "x86sim" / "devicemodels"
    try:
        return xdg_data_home() / "x86sim" / "devicemodels"
    except (RuntimeError, ValueError, OSError) as exc:
        raise HostCheckError(f"Failed to resolve x86sim devicemodels directory: {exc}") from exc


_SWIFT_TOOLCHAIN_REL = Path("x86sim-dev") / "swift" / "usr" / "bin"


def _which_in_path(cmd: str, path: str | None) -> str | None:
    """Resolve a command via ``shutil.which``, supporting 1-arg test stubs."""
    which_fn = shutil.which
    if path is None:
        return which_fn(cmd)
    if path == "":
        return None
    try:
        return which_fn(cmd, path=path)
    except TypeError:
        return which_fn(cmd)


def _x86sim_dev_data_root(env_overrides: Mapping[str, str] | None = None) -> Path:
    """Resolve the x86sim dev toolchain data root from the merged child env."""
    merged = _merged_x86sim_env(env_overrides)
    env_xdg = merged.get("XDG_DATA_HOME", "").strip()
    if env_xdg:
        candidate = _validate_path(env_xdg, "XDG_DATA_HOME")
        if candidate.is_absolute():
            return candidate
    env_home = merged.get("HOME", "").strip()
    if env_home:
        return _validate_path(env_home, "HOME") / ".local" / "share"
    return xdg_data_home()


def _executable_file(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and os.access(path, os.X_OK)


def _managed_swift_bin_dir(env_overrides: Mapping[str, str] | None = None) -> Path:
    """Return the Swift bin dir installed by ``x86sim dev setup``/``simbox dev setup``."""
    return _x86sim_dev_data_root(env_overrides) / _SWIFT_TOOLCHAIN_REL


def resolve_swift_binary(env_overrides: Mapping[str, str] | None = None) -> Path | None:
    """Return Swift from the child PATH or x86sim's user-only toolchain, if executable."""
    merged = _merged_x86sim_env(env_overrides)
    on_path = _which_in_path("swift", merged.get("PATH"))
    if on_path:
        return Path(on_path)
    managed = _managed_swift_bin_dir(env_overrides) / "swift"
    return managed if _executable_file(managed) else None


def env_with_swift_on_path(
    env_overrides: Mapping[str, str] | None = None,
) -> dict[str, str] | None:
    """Prepend x86sim's managed Swift bin dir when Swift is missing from PATH."""
    merged = _merged_x86sim_env(env_overrides)
    if _which_in_path("swift", merged.get("PATH")) is not None:
        return dict(env_overrides) if env_overrides else None
    bin_dir = _managed_swift_bin_dir(env_overrides)
    if not _executable_file(bin_dir / "swift"):
        return dict(env_overrides) if env_overrides else None
    updated = dict(env_overrides or {})
    existing = merged.get("PATH", "")
    updated["PATH"] = f"{bin_dir}{os.pathsep}{existing}" if existing else str(bin_dir)
    return updated


def _nearest_existing_ancestor(path: Path) -> Path:
    """Walk upward to the nearest existing ancestor directory for disk-space probing."""
    probe = path.absolute()
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    return probe


def setup_x86sim_xcode_parts(
    source_path: Path | str,
    *,
    include_3d_models: bool = False,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = 600.0,
    env_overrides: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Extract Apple simulator parts from a user-supplied Xcode.xip, Xcode.app, or .pkg."""
    clean_timeout = _validate_timeout(timeout)
    src = _validate_path(source_path, "Xcode source")
    try:
        resolved_src = src.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IphoneBridgeError(
            f"Xcode source path does not exist: {src}",
            hint="Pass a valid path to Xcode.xip, Xcode.app, or XcodeSystemResources.pkg.",
        ) from exc

    resolved_bin = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved_bin,
        ["ctl", "xip", "applesim", str(resolved_src)],
        timeout=clean_timeout,
        env_overrides=env_overrides,
    )
    models_extracted: list[str] = []
    models_warning: str | None = None
    if include_3d_models:
        try:
            dm_proc = _run_x86sim(
                resolved_bin,
                ["ctl", "xip", "devicemodels", str(resolved_src)],
                timeout=clean_timeout,
                env_overrides=env_overrides,
            )
            models_extracted = [
                line.strip() for line in dm_proc.stdout.splitlines() if line.strip()
            ]
        except SimboxError as exc:
            models_warning = exc.message

    return {
        "source": str(resolved_src),
        "applesim_output": proc.stdout.strip(),
        "models_extracted": models_extracted,
        "models_warning": models_warning,
    }


def setup_x86sim_xcode_parts_from_vm(
    ssh_client: GuestSshClient,
    *,
    include_3d_models: bool = True,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = 600.0,
    env_overrides: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Copy XcodeSystemResources.pkg (+ optional V68.usdz) read-only from a simbox macOS VM."""
    clean_timeout = _validate_timeout(timeout)
    resolved_bin = resolve_x86sim_binary(binary_path, paths=paths)
    # Bash 3.2-safe read-only probe locating Xcode.app on the macOS guest (CDPATH-hygienic).
    pkg_rel = "Contents/Resources/Packages/XcodeSystemResources.pkg"
    probe_script = (
        "CDPATH=; "
        "XDP=$(xcode-select -p 2>/dev/null || true); "
        'XAPP=""; '
        'if [ -n "$XDP" ] && [ -f "$XDP/../Resources/Packages/XcodeSystemResources.pkg" ]; then '
        'XAPP="$XDP/../.."; '
        f'elif [ -f "/Applications/Xcode.app/{pkg_rel}" ]; then '
        'XAPP="/Applications/Xcode.app"; '
        "fi; "
        'if [ -z "$XAPP" ]; then echo "NOT_FOUND"; exit 1; fi; '
        'XAPP=$(CDPATH= cd -- "$XAPP" && pwd -P); '
        'PKG=$(CDPATH= cd -- "$XAPP/Contents/Resources/Packages" && pwd -P)'
        "/XcodeSystemResources.pkg; "
        'printf "PKG=%s\\n" "$PKG"; '
        'V68=""; '
        "for CAND in "
        '"$XAPP/Contents/Developer/Platforms/iPhoneOS.platform/Library/Developer/'
        "CoreSimulator/Profiles/DeviceTypes/iPhone 18 Duo.simdevicetype/Contents/"
        'Resources/V68.usdz" '
        '"$XAPP/Contents/SharedFrameworks/DeviceKit.framework/Versions/A/Resources/'
        'V68.usdz"; do '
        'if [ -f "$CAND" ]; then V68="$CAND"; break; fi; '
        "done; "
        'if [ -z "$V68" ]; then '
        'V68=$(find "$XAPP/Contents" -maxdepth 12 -name "V68.usdz" '
        "-type f 2>/dev/null | head -n 1 || true); "
        "fi; "
        'if [ -n "$V68" ]; then printf "V68=%s\\n" "$V68"; fi'
    )
    probe_cmd = f"bash -c {shlex.quote(probe_script)}"
    probe = ssh_client.run(probe_cmd, timeout=min(clean_timeout, 30.0), retry_on_stale_mux=True)
    if probe.returncode != 0:
        raise IphoneBridgeError(
            "Could not locate XcodeSystemResources.pkg inside the macOS VM",
            hint=(
                "Ensure Xcode is installed in the VM, or use "
                "'simbox native setup-xcode --xip <Xcode.xip>' directly on Linux."
            ),
        )

    pkg_remote: str | None = None
    v68_remote: str | None = None
    for line in probe.stdout.splitlines():
        if line.startswith("PKG="):
            pkg_remote = line.removeprefix("PKG=").strip()
        elif line.startswith("V68="):
            v68_remote = line.removeprefix("V68=").strip()

    if not pkg_remote or _has_control_chars(pkg_remote):
        raise IphoneBridgeError(
            "macOS VM probe did not return a valid XcodeSystemResources.pkg path"
        )

    try:
        tmp_dir = Path(tempfile.mkdtemp(prefix="simbox-xcode-parts-"))
    except OSError as exc:
        raise IphoneBridgeError(
            f"Failed to create temporary directory for Xcode parts: {exc}"
        ) from exc
    try:
        local_pkg = tmp_dir / "XcodeSystemResources.pkg"
        pkg_size = ssh_client.run_stdout_to_file(
            f"cat -- {shlex.quote(pkg_remote)}",
            local_pkg,
            max_bytes=MAX_XCODE_PKG_BYTES,
            timeout=min(clean_timeout, 300.0),
        )
        if pkg_size <= 0:
            raise IphoneBridgeError(
                f"Downloaded XcodeSystemResources.pkg is empty ({pkg_size} bytes)"
            )

        proc = _run_x86sim(
            resolved_bin,
            ["ctl", "xip", "applesim", str(local_pkg)],
            timeout=clean_timeout,
            env_overrides=env_overrides,
        )

        models_extracted: list[str] = []
        models_warning: str | None = None
        if include_3d_models and v68_remote and not _has_control_chars(v68_remote):
            try:
                local_v68 = tmp_dir / "V68.usdz"
                v68_size = ssh_client.run_stdout_to_file(
                    f"cat -- {shlex.quote(v68_remote)}",
                    local_v68,
                    max_bytes=MAX_USDZ_BYTES,
                    timeout=min(clean_timeout, 180.0),
                )
                if v68_size > 0:
                    dm_dir = _x86sim_devicemodels_dir(env_overrides)
                    dm_dir.mkdir(parents=True, exist_ok=True)
                    dest_v68 = dm_dir / "V68.usdz"
                    try:
                        dest_st = os.lstat(dest_v68)
                    except FileNotFoundError:
                        dest_st = None
                    if dest_st is not None and not stat.S_ISREG(dest_st.st_mode):
                        raise OSError(
                            f"Refusing to overwrite non-regular file or symlink at {dest_v68}"
                        )
                    stage_v68 = dm_dir / f".V68.{secrets.token_hex(6)}.tmp"
                    try:
                        with local_v68.open("rb") as src_f, stage_v68.open("wb") as dst_f:
                            shutil.copyfileobj(src_f, dst_f)
                            dst_f.flush()
                            os.fsync(dst_f.fileno())
                        os.chmod(stage_v68, 0o644)
                        os.replace(stage_v68, dest_v68)
                        _fsync_dir(dm_dir)
                        models_extracted.append(str(dest_v68))
                    finally:
                        with contextlib.suppress(OSError):
                            stage_v68.unlink(missing_ok=True)
                else:
                    models_warning = "Skipped empty V68.usdz from VM"
            except (SimboxError, OSError, RuntimeError) as exc:
                models_warning = f"Optional V68.usdz copy skipped: {exc}"

        return {
            "source": f"vm:{pkg_remote}",
            "applesim_output": proc.stdout.strip(),
            "models_extracted": models_extracted,
            "models_warning": models_warning,
        }
    finally:
        with contextlib.suppress(OSError):
            shutil.rmtree(tmp_dir)


merged_x86sim_env = _merged_x86sim_env
open_dir_fd_no_follow = _open_dir_fd_no_follow
x86sim_data_dir = _x86sim_data_dir
x86sim_devicemodels_dir = _x86sim_devicemodels_dir
nearest_existing_ancestor = _nearest_existing_ancestor
