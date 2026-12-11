"""Native source build installer for reims-vgpu (QEMU + reims-ctl)."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import logging
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
from collections.abc import Iterator, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from simbox.core.fs import (
    atomic_write_json,
    atomic_write_text,
    ensure_free_disk_space,
    remove_path_force,
)
from simbox.engine.libs import should_disable_spice_for_source_build
from simbox.engine.models import (
    DEFAULT_TCG_TB_SIZE_MB,
    MAX_SOURCE_PATCH_FILE_BYTES,
    MIN_INSTALL_FREE_BYTES,
    MIN_TCG_TB_2G_RAM_BYTES,
    REIMS_REPO_URL,
    EngineStatus,
)
from simbox.engine.patches import (
    MIN_LIBURING_VERSION,
    append_native_encoded_rustflags,
    append_native_rustflags,
    configure_has_march,
    configure_tri_state_flag,
    derive_native_cpu,
    detect_host_ram_bytes,
    detect_install_ctl_host_key,
    find_qemu_configure_block,
    normalize_pkg_config_env,
    patch_install_ctl_disable_spice,
    patch_install_ctl_perf_flags,
    patch_reims_ctl_qemu_rs,
    patch_reims_ctl_tcg_tb_size,
    pkg_config_exists,
    rust_env_targets_native_cpu,
    tokenize_configure_block,
)
from simbox.engine.status import (
    get_engine_status,
    hash_regular_file_sha256,
    resolve_cargo_install_root,
    resolve_cargo_target_dir,
    resolve_source_installed_qemu_binary,
    resolve_source_installed_qemu_cache_root,
    resolve_source_installed_qemu_data_root,
    resolve_source_installed_reims_ctl,
    source_manifest_path,
)
from simbox.errors import EngineInstallError, SubprocessError
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.engine")

_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_MAX_SOURCE_PATCH_FILE_BYTES = MAX_SOURCE_PATCH_FILE_BYTES
_MIN_TCG_TB_2G_RAM_BYTES = MIN_TCG_TB_2G_RAM_BYTES
_DEFAULT_TCG_TB_SIZE_MB = DEFAULT_TCG_TB_SIZE_MB
_SOURCE_INSTALL_LOCK_NAME = ".source-install.lock"
_SHARED_SOURCE_INSTALL_LOCK_NAME = ".simbox-source-install.lock"

_remove_path_force = remove_path_force
_MIN_LIBURING_VERSION = MIN_LIBURING_VERSION
_detect_install_ctl_host_key = detect_install_ctl_host_key
_find_qemu_configure_block = find_qemu_configure_block
_tokenize_configure_block = tokenize_configure_block
_configure_tri_state_flag = configure_tri_state_flag
_configure_has_march = configure_has_march
_detect_host_ram_bytes = detect_host_ram_bytes
_pkg_config_exists = pkg_config_exists
_patch_install_ctl_disable_spice = patch_install_ctl_disable_spice
_patch_install_ctl_perf_flags = patch_install_ctl_perf_flags
_patch_reims_ctl_tcg_tb_size = patch_reims_ctl_tcg_tb_size
_patch_reims_ctl_qemu_rs = patch_reims_ctl_qemu_rs
_normalize_pkg_config_env = normalize_pkg_config_env
_derive_native_cpu = derive_native_cpu
_rust_env_targets_native_cpu = rust_env_targets_native_cpu
_append_native_rustflags = append_native_rustflags
_append_native_encoded_rustflags = append_native_encoded_rustflags
_hash_regular_file_sha256 = hash_regular_file_sha256
_resolve_cargo_install_root = resolve_cargo_install_root
_resolve_cargo_target_dir = resolve_cargo_target_dir
_resolve_source_installed_qemu_binary = resolve_source_installed_qemu_binary
_resolve_source_installed_qemu_cache_root = resolve_source_installed_qemu_cache_root
_resolve_source_installed_qemu_data_root = resolve_source_installed_qemu_data_root
_resolve_source_installed_reims_ctl = resolve_source_installed_reims_ctl
_source_manifest_path = source_manifest_path


def _ensure_free_disk_space(target_dir: Path, min_bytes: int) -> None:
    ensure_free_disk_space(target_dir, min_bytes)


def _validate_git_ref(ref: str) -> str:
    """Validate a git branch, tag, or commit SHA to block git option/ref injection."""
    if not isinstance(ref, str) or not ref or not _GIT_REF_RE.match(ref):
        raise EngineInstallError(
            f"Invalid git ref: {ref!r}",
            hint="Use a valid branch name, tag, or commit SHA (e.g. master, v1.0.0).",
        )
    if (
        ".." in ref
        or "//" in ref
        or "@{" in ref
        or ref.endswith(".")
        or ref.endswith(".lock")
        or ref.endswith("/")
    ):
        raise EngineInstallError(
            f"Invalid git ref: {ref!r}",
            hint="Use a valid branch name, tag, or commit SHA (e.g. master, v1.0.0).",
        )
    for part in ref.split("/"):
        if not part or part.startswith(".") or part.endswith(".") or part.endswith(".lock"):
            raise EngineInstallError(
                f"Invalid git ref component in {ref!r}",
                hint="Use a valid branch name, tag, or commit SHA (e.g. master, v1.0.0).",
            )
    return ref


@contextlib.contextmanager
def _acquire_dir_lock(
    lock_dir: Path,
    lock_name: str,
    *,
    reject_dir_symlink: bool,
    optional_dir: bool,
) -> Iterator[None]:
    """Acquire an exclusive non-blocking advisory lock file inside ``lock_dir``."""
    lock_path = lock_dir / lock_name
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    if reject_dir_symlink:
        dir_flags |= getattr(os, "O_NOFOLLOW", 0)
    lock_flags = (
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    dir_fd = -1
    fd = -1
    acquired = False
    try:
        try:
            dir_fd = os.open(lock_dir, dir_flags)
        except OSError as exc:
            if reject_dir_symlink:
                is_symlink = False
                if exc.errno == errno.ENOTDIR:
                    with contextlib.suppress(OSError):
                        is_symlink = lock_dir.is_symlink()
                if exc.errno == errno.ELOOP or is_symlink:
                    raise EngineInstallError(
                        f"Refusing symlinked engine directory: {lock_dir}",
                        hint="Use a regular directory for SIMBOX_HOME/engine.",
                    ) from exc
            if optional_dir:
                logger.debug("Skipping optional source install lock for %s: %s", lock_dir, exc)
            else:
                raise EngineInstallError(
                    f"Failed to open engine directory {lock_dir} for lock: {exc}",
                    hint="Verify permissions and ensure SIMBOX_HOME/engine is a regular directory.",
                ) from exc

        if dir_fd >= 0:
            try:
                fd = os.open(lock_name, lock_flags, 0o600, dir_fd=dir_fd)
            except OSError as exc:
                if optional_dir and exc.errno not in (errno.ELOOP, errno.EISDIR):
                    logger.debug(
                        "Skipping optional source install lock file %s: %s", lock_path, exc
                    )
                else:
                    raise EngineInstallError(
                        f"Failed to acquire engine source install lock {lock_path}: {exc}",
                        hint=(
                            "Verify permissions and ensure the lock path is not a symlink "
                            "or directory."
                        ),
                    ) from exc
            finally:
                os.close(dir_fd)
                dir_fd = -1

        if fd >= 0:
            try:
                st = os.fstat(fd)
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to acquire engine source install lock {lock_path}: {exc}",
                    hint="Verify permissions and ensure the lock path is not a symlink.",
                ) from exc
            if not stat.S_ISREG(st.st_mode):
                raise EngineInstallError(
                    f"Refusing non-regular engine source install lock file: {lock_path}",
                    hint="Remove the unexpected non-regular lock file and retry.",
                )
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if isinstance(exc, BlockingIOError) or exc.errno in (
                    errno.EAGAIN,
                    errno.EWOULDBLOCK,
                ):
                    raise EngineInstallError(
                        f"Another engine source install is already in progress ({lock_path})",
                        hint="Wait for the concurrent 'simbox engine install --from-source' "
                        "to finish and retry.",
                    ) from exc
                raise EngineInstallError(
                    f"Failed to acquire engine source install lock {lock_path}: {exc}",
                    hint="Verify filesystem lock support and permissions.",
                ) from exc
            acquired = True
    except BaseException:
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise

    try:
        yield
    finally:
        if acquired:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


@contextlib.contextmanager
def _source_install_locks(
    paths: SimboxPaths,
    lock_dirs: Sequence[Path] = (),
) -> Iterator[None]:
    """Acquire exclusive non-blocking locks on engine_dir and shared output dirs in sorted order."""
    engine_dir = paths.engine_dir
    try:
        engine_key = (
            str(engine_dir.absolute()) if engine_dir.is_symlink() else str(engine_dir.resolve())
        )
    except (OSError, RuntimeError, ValueError):
        engine_key = str(engine_dir.absolute())

    targets_by_key: dict[tuple[str, str], tuple[Path, str, bool, bool]] = {
        (engine_key, _SOURCE_INSTALL_LOCK_NAME): (
            engine_dir,
            _SOURCE_INSTALL_LOCK_NAME,
            True,
            False,
        ),
    }

    for extra_dir in lock_dirs:
        try:
            lock_root = extra_dir.resolve(strict=False)
            lock_root.mkdir(parents=True, exist_ok=True)
            resolved_extra = lock_root.resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            logger.debug("Skipping unavailable source install lock root %s: %s", extra_dir, exc)
            continue
        extra_key = (str(resolved_extra), _SHARED_SOURCE_INSTALL_LOCK_NAME)
        if extra_key not in targets_by_key:
            targets_by_key[extra_key] = (
                resolved_extra,
                _SHARED_SOURCE_INSTALL_LOCK_NAME,
                False,
                True,
            )

    ordered_targets = sorted(targets_by_key.items(), key=lambda item: item[0])
    with contextlib.ExitStack() as stack:
        for _, (target_dir, lock_name, reject_dir_symlink, optional_dir) in ordered_targets:
            stack.enter_context(
                _acquire_dir_lock(
                    target_dir,
                    lock_name,
                    reject_dir_symlink=reject_dir_symlink,
                    optional_dir=optional_dir,
                )
            )
        yield


@contextlib.contextmanager
def _source_install_lock(paths: SimboxPaths) -> Iterator[None]:
    """Acquire an exclusive non-blocking lock serializing concurrent source installs."""
    with _source_install_locks(paths):
        yield


def _read_repo_source_text(
    path: Path,
    src_dir: Path,
    *,
    max_bytes: int = _MAX_SOURCE_PATCH_FILE_BYTES,
) -> tuple[str, int]:
    """Read a regular, non-symlinked text file strictly contained inside src_dir.

    Returns ``(text, orig_mode)`` where ``orig_mode`` is ``stat.S_IMODE(st.st_mode)``.
    """
    if path.is_symlink():
        raise EngineInstallError(
            f"Refusing to read or patch symlinked source file: {path}",
            hint="Verify the reims-vgpu source checkout has not been tampered with.",
        )

    try:
        rel_parts = path.relative_to(src_dir).parts
    except ValueError as exc:
        raise EngineInstallError(f"Source file {path} is not inside checkout {src_dir}") from exc

    cur = src_dir
    for part in rel_parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise EngineInstallError(
                f"Refusing symlinked directory in source checkout: {cur}",
                hint="Verify no parent directories inside the source checkout are symlinks.",
            )

    try:
        resolved_root = src_dir.resolve()
        resolved_path = path.resolve()
    except OSError as exc:
        raise EngineInstallError(f"Cannot resolve source file {path}: {exc}") from exc

    if not resolved_path.is_relative_to(resolved_root):
        raise EngineInstallError(
            f"Refusing source file escaping checkout {resolved_root}: {path}",
            hint="Verify no parent directories inside the source checkout are symlinks.",
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to read {path}: {exc}",
            hint="Check read permissions on the cloned reims-vgpu source directory.",
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EngineInstallError(f"Refusing non-regular source file: {path}")
        orig_mode = stat.S_IMODE(st.st_mode)
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(max_bytes + 1)
    except EngineInstallError:
        raise
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to read {path}: {exc}",
            hint="Check read permissions on the cloned reims-vgpu source directory.",
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)

    if len(data) > max_bytes:
        raise EngineInstallError(
            f"Source file {path} exceeds maximum readable size ({max_bytes} bytes)"
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EngineInstallError(
            f"Failed to read {path}: {exc}",
            hint="Verify the cloned reims-vgpu checkout is intact.",
        ) from exc
    return text, orig_mode


def _run_checked(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 300.0,
) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SubprocessError(
            f"Command timed out after {timeout:.0f}s: {' '.join(cmd)}",
            cmd=cmd,
        ) from exc
    except OSError as exc:
        raise SubprocessError(
            f"Failed to launch command {' '.join(cmd)}: {exc}",
            cmd=cmd,
        ) from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "no output"
        raise SubprocessError(
            f"Command failed (exit {proc.returncode}): {' '.join(cmd)}\n{detail}",
            cmd=cmd,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    return proc


def _check_source_dir_symlinks(paths: SimboxPaths, src_dir: Path) -> None:
    """Reject symlinked source parent or checkout directories before/after locking."""
    if (
        src_dir.parent != paths.engine_dir
        and os.path.lexists(src_dir.parent)
        and src_dir.parent.is_symlink()
    ):
        raise EngineInstallError(
            f"Refusing symlinked source parent directory: {src_dir.parent}",
            hint="Remove the symlinked directory under SIMBOX_HOME/engine and retry.",
        )
    if os.path.lexists(src_dir) and src_dir.is_symlink():
        raise EngineInstallError(
            f"Refusing symlinked source checkout directory: {src_dir}",
            hint="Remove the symlinked source checkout and retry.",
        )


def _is_path_within(candidate: Path, root: Path) -> bool:
    """Return True if candidate is at or beneath root by normalized or resolved path."""
    try:
        norm_candidate = Path(os.path.normpath(candidate.absolute()))
        norm_root = Path(os.path.normpath(root.absolute()))
        if norm_candidate.is_relative_to(norm_root):
            return True
    except (OSError, ValueError):
        pass
    try:
        resolved_candidate = candidate.resolve(strict=False)
        resolved_root = root.resolve(strict=False)
        if resolved_candidate.is_relative_to(resolved_root):
            return True
    except (OSError, RuntimeError, ValueError):
        pass
    return False


def install_engine_from_source(  # noqa: C901
    paths: SimboxPaths,
    ref: str = "master",
    disable_spice: bool | None = None,
    *,
    optimize_tcg: bool = True,
    native_cpu: bool = False,
) -> EngineStatus:
    """Shallow-clone reims-vgpu (no --recursive) and run scripts/install-ctl.sh --yes.

    When ``optimize_tcg=True``, ``PKG_CONFIG`` (when it resolves to a space-free
    absolute executable via relative path or ``PATH`` lookup) and relative entries
    in ``PKG_CONFIG_PATH`` and ``PKG_CONFIG_LIBDIR`` are resolved once against the
    invoking working directory so both the ``liburing`` probe and
    ``scripts/install-ctl.sh`` (which runs with ``cwd=src_dir``) observe
    identical ``pkg-config`` settings. When ``optimize_tcg=False``, those
    environment variables are passed through unmodified.
    """
    validated_ref = _validate_git_ref(ref)
    if disable_spice is not None and not isinstance(disable_spice, bool):
        raise EngineInstallError(
            f"disable_spice must be True, False, or None, got {disable_spice!r}"
        )
    if not isinstance(optimize_tcg, bool):
        raise EngineInstallError(f"optimize_tcg must be a bool, got {optimize_tcg!r}")
    if not isinstance(native_cpu, bool):
        raise EngineInstallError(f"native_cpu must be a bool, got {native_cpu!r}")
    _ensure_free_disk_space(paths.home, MIN_INSTALL_FREE_BYTES)
    if os.path.lexists(paths.engine_dir) and paths.engine_dir.is_symlink():
        raise EngineInstallError(
            f"Refusing symlinked engine directory: {paths.engine_dir}",
            hint="Use a regular directory for SIMBOX_HOME/engine.",
        )
    try:
        paths.ensure_dirs()
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare simbox directories under {paths.home}: {exc}",
            hint="Check directory permissions or set SIMBOX_HOME to a writable path.",
        ) from exc

    git_bin = shutil.which("git")
    if git_bin is None:
        raise EngineInstallError(
            "git is required to build reims-vgpu from source",
            hint="Install git and retry 'simbox engine install --from-source'.",
        )
    bash_bin = shutil.which("bash")
    if bash_bin is None:
        raise EngineInstallError(
            "bash is required to run reims-vgpu's scripts/install-ctl.sh",
            hint="Install bash and retry 'simbox engine install --from-source'.",
        )

    cleanup_warnings: list[str] = []
    src_dir = paths.engine_source_dir
    _check_source_dir_symlinks(paths, src_dir)
    env = dict(os.environ)
    if optimize_tcg:
        _normalize_pkg_config_env(env)
    env["REIMS_INSTALL_SKIP_HOST_CHECKS"] = "1"
    resolved_cargo_root = _resolve_cargo_install_root(env, src_dir)
    if not env.get("CARGO_INSTALL_ROOT") and resolved_cargo_root is not None:
        env["CARGO_INSTALL_ROOT"] = str(resolved_cargo_root)
    if native_cpu:
        if "CARGO_ENCODED_RUSTFLAGS" in env:
            env["CARGO_ENCODED_RUSTFLAGS"] = _append_native_encoded_rustflags(
                env["CARGO_ENCODED_RUSTFLAGS"]
            )
        else:
            env["RUSTFLAGS"] = _append_native_rustflags(env.get("RUSTFLAGS"))
    rust_native_cpu = _rust_env_targets_native_cpu(env)

    qemu_data_root = _resolve_source_installed_qemu_data_root(env, src_dir)
    qemu_cache_root = _resolve_source_installed_qemu_cache_root(env, src_dir)
    cargo_target_root = _resolve_cargo_target_dir(env, src_dir)
    if cargo_target_root is not None and not Path(env["CARGO_TARGET_DIR"]).is_absolute():
        env["CARGO_TARGET_DIR"] = str(cargo_target_root)
    shared_lock_dirs: list[Path] = []
    src_has_git = (src_dir / ".git").exists()
    for dest_root in (resolved_cargo_root, qemu_data_root, qemu_cache_root, cargo_target_root):
        if dest_root is None:
            continue
        inside_uncloned_src = not src_has_git and _is_path_within(dest_root, src_dir)
        if not inside_uncloned_src:
            shared_lock_dirs.append(dest_root)

    with _source_install_locks(paths, shared_lock_dirs):
        _check_source_dir_symlinks(paths, src_dir)
        if (src_dir / ".git").exists():
            _run_checked(
                [
                    git_bin,
                    "-C",
                    str(src_dir),
                    "fetch",
                    "--depth",
                    "1",
                    "origin",
                    "--",
                    validated_ref,
                ]
            )
            _run_checked([git_bin, "-C", str(src_dir), "checkout", "--force", "FETCH_HEAD"])
        else:
            src_dir.parent.mkdir(parents=True, exist_ok=True)
            if os.path.lexists(src_dir):
                _remove_path_force(src_dir)
            if _FULL_SHA_RE.match(validated_ref):
                src_dir.mkdir(parents=True, exist_ok=True)
                _run_checked([git_bin, "-C", str(src_dir), "init"])
                _run_checked(
                    [git_bin, "-C", str(src_dir), "remote", "add", "origin", "--", REIMS_REPO_URL]
                )
                _run_checked(
                    [
                        git_bin,
                        "-C",
                        str(src_dir),
                        "fetch",
                        "--depth",
                        "1",
                        "origin",
                        "--",
                        validated_ref,
                    ]
                )
                _run_checked([git_bin, "-C", str(src_dir), "checkout", "--force", "FETCH_HEAD"])
            else:
                _run_checked(
                    [
                        git_bin,
                        "clone",
                        "--depth",
                        "1",
                        "--branch",
                        validated_ref,
                        "--",
                        REIMS_REPO_URL,
                        str(src_dir),
                    ]
                )

        install_script = src_dir / "scripts" / "install-ctl.sh"
        if (src_dir / "scripts").is_symlink():
            raise EngineInstallError(
                f"Refusing symlinked directory in source checkout: {src_dir / 'scripts'}",
                hint="Verify no parent directories inside the source checkout are symlinks.",
            )
        if not os.path.lexists(install_script):
            raise EngineInstallError(
                f"Source installer script not found at {install_script}",
                hint="Verify the selected git ref contains scripts/install-ctl.sh.",
            )

        effective_disable_spice = (
            should_disable_spice_for_source_build() if disable_spice is None else disable_spice
        )
        want_disable_qom_cast_debug = optimize_tcg
        want_io_uring = (
            optimize_tcg
            and platform.system() == "Linux"
            and _pkg_config_exists("liburing", min_version=_MIN_LIBURING_VERSION, env=env)
        )
        host_ram_bytes = _detect_host_ram_bytes() if optimize_tcg else None
        want_tcg_tb_2g = (
            optimize_tcg
            and host_ram_bytes is not None
            and host_ram_bytes >= _MIN_TCG_TB_2G_RAM_BYTES
        )

        host_rs = src_dir / "crates" / "reims-ctl" / "src" / "host.rs"
        qemu_rs = src_dir / "crates" / "reims-ctl" / "src" / "qemu.rs"
        original_script: str | None = None
        script_mode: int | None = None
        script_patched = False
        original_host_rs: str | None = None
        host_rs_mode: int | None = None
        host_rs_patched = False
        original_qemu_rs: str | None = None
        qemu_rs_mode: int | None = None
        qemu_rs_patched = False
        applied_tcg_tb_size_mb: int | None = None
        applied_qemu_storage_tuned: bool | None = None
        applied_virtio_io_uring_patched: bool | None = None
        applied_vmapple_iothread_patched: bool | None = None
        applied_legacy_hda_gated: bool | None = None
        qom_cast_debug_disabled: bool | None = None
        io_uring_enabled: bool | None = None
        io_uring_state: str | None = None
        qemu_native_march: bool | None = None
        host_key = _detect_install_ctl_host_key()

        try:
            original_script, script_mode = _read_repo_source_text(install_script, src_dir)

            working_script = original_script
            if effective_disable_spice:
                working_script, _ = _patch_install_ctl_disable_spice(
                    working_script,
                    host_key=host_key,
                )

            if want_disable_qom_cast_debug or want_io_uring or native_cpu:
                working_script, _ = _patch_install_ctl_perf_flags(
                    working_script,
                    disable_qom_cast_debug=want_disable_qom_cast_debug,
                    enable_io_uring=want_io_uring,
                    native_march=native_cpu,
                    host_key=host_key,
                )

            if working_script != original_script:
                script_patched = True
                try:
                    atomic_write_text(install_script, working_script, mode=script_mode)
                except OSError as exc:
                    raise EngineInstallError(
                        f"Failed to patch {install_script}: {exc}",
                        hint="Check write permissions on the cloned reims-vgpu source directory.",
                    ) from exc

            final_match = _find_qemu_configure_block(working_script, host_key=host_key)
            if final_match is not None:
                final_tokens = _tokenize_configure_block(final_match.group(2))
                qom_cast_debug_disabled = (
                    _configure_tri_state_flag(
                        final_tokens,
                        "--disable-qom-cast-debug",
                        "--enable-qom-cast-debug",
                    )
                    is True
                )
                io_uring_enabled = _configure_tri_state_flag(
                    final_tokens,
                    "--enable-linux-io-uring",
                    "--disable-linux-io-uring",
                )
                io_uring_state = (
                    "enabled"
                    if io_uring_enabled is True
                    else ("disabled" if io_uring_enabled is False else "auto")
                )
                qemu_native_march = _configure_has_march(final_tokens, native_only=True)
            elif host_key is None:
                logger.warning(
                    "Unsupported build host %s/%s for scripts/install-ctl.sh QEMU_CONFIGURE=(...) "
                    "in %s; QEMU build flags will not be modified or recorded",
                    platform.system(),
                    platform.machine(),
                    install_script,
                )
            else:
                logger.warning(
                    "Could not locate %s QEMU_CONFIGURE=(...) block in %s; "
                    "QEMU build flags will not be modified or recorded",
                    host_key,
                    install_script,
                )

            if want_tcg_tb_2g or optimize_tcg:
                for parent_dir in (
                    src_dir / "crates",
                    src_dir / "crates" / "reims-ctl",
                    src_dir / "crates" / "reims-ctl" / "src",
                ):
                    if parent_dir.is_symlink():
                        raise EngineInstallError(
                            f"Refusing symlinked directory in source checkout: {parent_dir}",
                            hint=(
                                "Verify no parent directories inside the source checkout are "
                                "symlinks."
                            ),
                        )

            if want_tcg_tb_2g and os.path.lexists(host_rs):
                original_host_rs, host_rs_mode = _read_repo_source_text(host_rs, src_dir)
                patched_host_rs, host_changed = _patch_reims_ctl_tcg_tb_size(
                    original_host_rs,
                    tb_size_mb=_DEFAULT_TCG_TB_SIZE_MB,
                )
                if host_changed:
                    host_rs_patched = True
                    try:
                        atomic_write_text(host_rs, patched_host_rs, mode=host_rs_mode)
                    except OSError as exc:
                        raise EngineInstallError(
                            f"Failed to patch {host_rs} for TCG TB cache size: {exc}",
                            hint="Check permissions on the cloned reims-vgpu source directory.",
                        ) from exc
                    applied_tcg_tb_size_mb = _DEFAULT_TCG_TB_SIZE_MB
                elif (
                    f'(Profile::VmappleArm64, "tcg") => '
                    f'"tcg,thread=multi,tb-size={_DEFAULT_TCG_TB_SIZE_MB}",'
                ) in original_host_rs:
                    applied_tcg_tb_size_mb = _DEFAULT_TCG_TB_SIZE_MB

            if optimize_tcg and os.path.lexists(qemu_rs):
                original_qemu_rs, qemu_rs_mode = _read_repo_source_text(qemu_rs, src_dir)
                qemu_patch = _patch_reims_ctl_qemu_rs(
                    original_qemu_rs,
                    io_uring_enabled=(io_uring_enabled is True),
                )
                if qemu_patch.changed:
                    try:
                        atomic_write_text(qemu_rs, qemu_patch.patched_text, mode=qemu_rs_mode)
                    except OSError as exc:
                        raise EngineInstallError(
                            f"Failed to patch {qemu_rs} for QEMU storage/HDA tuning: {exc}",
                            hint="Check permissions on the cloned reims-vgpu source directory.",
                        ) from exc
                    qemu_rs_patched = True
                applied_qemu_storage_tuned = qemu_patch.qemu_storage_tuned
                applied_virtio_io_uring_patched = qemu_patch.virtio_io_uring_patched
                applied_vmapple_iothread_patched = qemu_patch.vmapple_iothread_patched
                applied_legacy_hda_gated = qemu_patch.legacy_hda_gated

            _run_checked(
                [bash_bin, str(install_script), "--yes"],
                cwd=src_dir,
                env=env,
                timeout=1800.0,
            )
        finally:
            if script_patched and original_script is not None:
                try:
                    atomic_write_text(install_script, original_script, mode=script_mode)
                except OSError as exc:
                    rel_script = install_script.relative_to(src_dir).as_posix()
                    warn_msg = (
                        f"Failed to restore original {install_script} after build ({exc}); "
                        f"recover with: git -C {shlex.quote(str(src_dir))} "
                        f"checkout -- {shlex.quote(rel_script)}"
                    )
                    logger.warning("%s", warn_msg)
                    cleanup_warnings.append(warn_msg)
            if host_rs_patched and original_host_rs is not None:
                try:
                    atomic_write_text(host_rs, original_host_rs, mode=host_rs_mode)
                except OSError as exc:
                    rel_host_rs = host_rs.relative_to(src_dir).as_posix()
                    warn_msg = (
                        f"Failed to restore original {host_rs} after build ({exc}); "
                        f"recover with: git -C {shlex.quote(str(src_dir))} "
                        f"checkout -- {shlex.quote(rel_host_rs)}"
                    )
                    logger.warning("%s", warn_msg)
                    cleanup_warnings.append(warn_msg)
            if qemu_rs_patched and original_qemu_rs is not None:
                try:
                    atomic_write_text(qemu_rs, original_qemu_rs, mode=qemu_rs_mode)
                except OSError as exc:
                    rel_qemu_rs = qemu_rs.relative_to(src_dir).as_posix()
                    warn_msg = (
                        f"Failed to restore original {qemu_rs} after build ({exc}); "
                        f"recover with: git -C {shlex.quote(str(src_dir))} "
                        f"checkout -- {shlex.quote(rel_qemu_rs)}"
                    )
                    logger.warning("%s", warn_msg)
                    cleanup_warnings.append(warn_msg)

        # Remove stale prebuilt symlink so find_reims_ctl() resolves the freshly built binary.
        if os.path.lexists(paths.engine_current_link):
            _remove_path_force(paths.engine_current_link)

        binary_sha256: dict[str, str] = {}
        installed_reims_ctl = _resolve_source_installed_reims_ctl(env, src_dir)
        ctl_digest = (
            _hash_regular_file_sha256(installed_reims_ctl)
            if installed_reims_ctl is not None
            else None
        )
        if ctl_digest is not None:
            binary_sha256["reims_ctl"] = ctl_digest
        else:
            applied_tcg_tb_size_mb = None
            rust_native_cpu = None
            applied_qemu_storage_tuned = None
            applied_virtio_io_uring_patched = None
            applied_vmapple_iothread_patched = None
            applied_legacy_hda_gated = None

        qemu_targets: tuple[tuple[str, str], ...] = (
            (("qemu_aarch64", "aarch64"),)
            if host_key in ("Linux/aarch64", "Darwin/arm64")
            else (("qemu_x86_64", "x86_64"), ("qemu_aarch64", "aarch64"))
        )
        qemu_hash_failed = False
        for bin_key, qemu_arch in qemu_targets:
            bin_path = _resolve_source_installed_qemu_binary(qemu_arch, env, src_dir)
            if bin_path is not None:
                digest = _hash_regular_file_sha256(bin_path)
                if digest is not None:
                    binary_sha256[bin_key] = digest
                else:
                    qemu_hash_failed = True

        has_qemu_digest = any(k in binary_sha256 for k in ("qemu_x86_64", "qemu_aarch64"))
        qemu_digests_valid = has_qemu_digest and not qemu_hash_failed
        manifest_spice_disabled: bool | None = (
            effective_disable_spice if qemu_digests_valid else None
        )
        if not qemu_digests_valid:
            for qkey in ("qemu_x86_64", "qemu_aarch64"):
                binary_sha256.pop(qkey, None)
            applied_tcg_tb_size_mb = None
            qemu_native_march = None
            qom_cast_debug_disabled = None
            io_uring_enabled = None
            io_uring_state = None
            applied_virtio_io_uring_patched = None
        elif "qemu_aarch64" not in binary_sha256:
            applied_tcg_tb_size_mb = None

        atomic_write_json(
            _source_manifest_path(paths),
            {
                "source": "source",
                "tag": validated_ref,
                "version": None,
                "spice_disabled": manifest_spice_disabled,
                "tcg_tb_size_mb": applied_tcg_tb_size_mb,
                "native_cpu": _derive_native_cpu(qemu_native_march, rust_native_cpu),
                "qemu_native_march": qemu_native_march,
                "rust_native_cpu": rust_native_cpu,
                "qom_cast_debug_disabled": qom_cast_debug_disabled,
                "io_uring_enabled": io_uring_enabled,
                "io_uring_state": io_uring_state,
                "qemu_storage_tuned": applied_qemu_storage_tuned,
                "virtio_io_uring_patched": applied_virtio_io_uring_patched,
                "vmapple_iothread_patched": applied_vmapple_iothread_patched,
                "legacy_hda_gated": applied_legacy_hda_gated,
                "binary_sha256": binary_sha256,
                "installed_at": datetime.now(UTC).isoformat(),
            },
        )
        status = get_engine_status(paths)

    if cleanup_warnings:
        status = replace(status, warnings=tuple(cleanup_warnings))
    return status
