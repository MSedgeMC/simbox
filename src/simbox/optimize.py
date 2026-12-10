from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import json
import math
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tomllib
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.errors import DiskSpaceError, SimboxError, VmError
from simbox.paths import atomic_write_text

if TYPE_CHECKING:
    from simbox.iphone import SshConfig
    from simbox.qmp import QmpClient
    from simbox.vm import VmManager

OPTIMAL_REIMS_VGPU_LOG_LEVEL = (
    "warn,reims_vgpu_vulkan::rt_platform=info,reims_vgpu_vulkan::device_choice=info"
)
RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE = "4G"
RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE = "4294967296"
_SYS_PCI_DEVICES_ROOT = Path("/sys/bus/pci/devices")
_PCI_DISPLAY_CLASS_PREFIX = "0x03"
_PCI_VENDOR_MAP: dict[str, str] = {
    "0x10de": "nvidia",
    "0x1002": "amd",
    "0x8086": "intel",
}
DEFAULT_Q35_CPU_FLAGS = "+ssse3,+sse4.2,+popcnt,+avx,+aes,+xsave,+xsaveopt,check"
SAFE_X86_EXTRA_CPU_FLAGS: tuple[tuple[str, str], ...] = (
    ("clflushopt", "+clflushopt"),
    ("fsrm", "+fsrm"),
    ("rdpid", "+rdpid"),
    ("xsavec", "+xsavec"),
    ("xgetbv1", "+xgetbv1"),
)
VALID_DISK_CONTROLLERS: frozenset[str] = frozenset({"nvme", "virtio", "ahci"})

# Linux <linux/fs.h>:
#   FS_IOC_GETFLAGS = _IOR('f', 1, long)
#   FS_NOCOMP_FL    = 0x00000400
_IOC_READ = 2
_FS_IOC_GETFLAGS = (_IOC_READ << 30) | (ctypes.sizeof(ctypes.c_long) << 16) | (ord("f") << 8) | 1
_FS_NOCOMP_FL = 0x00000400

_BYTES_PER_GIB = 1024**3
_MAX_PID_FILE_BYTES = 64
_MAX_PROC_STAT_BYTES = 64 * 1024
_MAX_CMDLINE_BYTES = 1024 * 1024
_MAX_TOML_BYTES = 2 * 1024 * 1024
_MAX_CPUINFO_BYTES = 4 * 1024 * 1024
_MAX_MOUNTS_BYTES = 4 * 1024 * 1024
_MAX_SYSFS_BYTES = 64
_VM_LIFECYCLE_LOCK_NAME = ".simbox-vm.lock"
MAX_VM_CPUS = 1024
MAX_VM_MEMORY_GB = 4096

_TOML_CPU_FLAGS_LINE_RE = re.compile(
    r'^([ \t]*(?:cpu_flags|"cpu_flags"|\'cpu_flags\')[ \t]*=[ \t]*)'
    r'(?:"(?:\\.|[^"\\])*"|\'[^\']*\')'
    r"([ \t]*(?:#.*)?)\Z"
)
_CPU_FLAG_TOKEN_RE = re.compile(r"^(?:[+-][A-Za-z0-9_.-]+|[A-Za-z0-9_.-]+(?:=[A-Za-z0-9_.-]+)?)\Z")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")

_JEMALLOC_SONAME = "libjemalloc.so.2"
_JEMALLOC_MACHINE_ABI_QUALIFIER: dict[str, str] = {
    "x86_64": "x86-64",
    "amd64": "x86-64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}
_JEMALLOC_ELF_MACHINE: dict[str, int] = {
    "x86_64": 62,  # EM_X86_64
    "amd64": 62,  # EM_X86_64
    "aarch64": 183,  # EM_AARCH64
    "arm64": 183,  # EM_AARCH64
}
_JEMALLOC_LDCONFIG_LEFT_RE = re.compile(r"^\s*([^\s(]+)\s*\(([^)]*)\)\s*$")
_JEMALLOC_LDCONFIG_FALLBACK_PATHS: tuple[Path, ...] = (
    Path("/sbin/ldconfig"),
    Path("/usr/sbin/ldconfig"),
)
_JEMALLOC_FALLBACK_CANDIDATES_BY_ARCH: dict[str, tuple[Path, ...]] = {
    "x86_64": (
        Path("/usr/lib64/libjemalloc.so.2"),
        Path("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"),
        Path("/usr/lib/libjemalloc.so.2"),
    ),
    "amd64": (
        Path("/usr/lib64/libjemalloc.so.2"),
        Path("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"),
        Path("/usr/lib/libjemalloc.so.2"),
    ),
    "aarch64": (
        Path("/usr/lib64/libjemalloc.so.2"),
        Path("/usr/lib/aarch64-linux-gnu/libjemalloc.so.2"),
        Path("/usr/lib/libjemalloc.so.2"),
    ),
    "arm64": (
        Path("/usr/lib64/libjemalloc.so.2"),
        Path("/usr/lib/aarch64-linux-gnu/libjemalloc.so.2"),
        Path("/usr/lib/libjemalloc.so.2"),
    ),
}
_JEMALLOC_FALLBACK_CANDIDATES: tuple[Path, ...] | None = None
_TRUSTED_SYSTEM_LIB_ROOTS: tuple[Path, ...] = (
    Path("/usr/lib"),
    Path("/usr/lib64"),
    Path("/lib"),
    Path("/lib64"),
)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _has_surrogates(value: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def _validate_path_value(path: Path | str, label: str) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw or _has_control_chars(raw):
        raise VmError(f"Invalid {label} path: {raw!r}")
    return Path(raw)


def _validate_bounded_int(
    value: int,
    label: str,
    *,
    minimum: int = 1,
    maximum: int,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise VmError(
            f"{label} must be an integer between {minimum} and {maximum}, "
            f"got {type(value).__name__}"
        )
    if value < minimum or value > maximum:
        raise VmError(f"{label} must be an integer between {minimum} and {maximum}")
    return value


def _validate_positive_timeout(value: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise VmError(f"{label} must be a finite number > 0, got {type(value).__name__}")
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise VmError(f"{label} is too large to represent as a finite float") from exc
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise VmError(f"{label} must be a finite number > 0, got {numeric!r}")
    return numeric


def _read_bounded_proc_bytes(path: Path, max_bytes: int) -> bytes:
    with path.open("rb") as fh:
        return fh.read(max_bytes)


def _read_bounded_regular_bytes_with_mode(
    path: Path, max_bytes: int, *, follow_symlinks: bool = False
) -> tuple[bytes, int]:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Not a regular file: {path}")
        if st.st_size > max_bytes:
            raise OSError(errno.EFBIG, f"File exceeds {max_bytes} bytes: {path}")
        mode = stat.S_IMODE(st.st_mode)
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise OSError(errno.EFBIG, f"File exceeds {max_bytes} bytes: {path}")
        return data, mode
    finally:
        if fd >= 0:
            os.close(fd)


def _read_bounded_regular_bytes(
    path: Path, max_bytes: int, *, follow_symlinks: bool = False
) -> bytes:
    return _read_bounded_regular_bytes_with_mode(path, max_bytes, follow_symlinks=follow_symlinks)[
        0
    ]


@contextlib.contextmanager
def vm_lifecycle_lock(vm_dir: Path, *, action: str) -> Iterator[None]:
    """Acquire a non-blocking exclusive advisory lock guarding VM start/--defrag concurrency."""
    lock_path = vm_dir / _VM_LIFECYCLE_LOCK_NAME
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = -1
    try:
        fd = os.open(lock_path, flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VmError(
                f"Refusing to use non-regular VM lifecycle lock file {lock_path}",
                hint="Remove the unexpected non-regular lock file and retry.",
            )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise VmError(
                f"Cannot {action}: another VM lifecycle operation (such as start or --defrag) "
                f"is currently in progress for {vm_dir.name!r}",
                hint="Wait for the concurrent operation to finish and retry.",
            ) from exc
    except OSError as exc:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
            raise VmError(
                f"Cannot {action}: another VM lifecycle operation (such as start or --defrag) "
                f"is currently in progress for {vm_dir.name!r}",
                hint="Wait for the concurrent operation to finish and retry.",
            ) from exc
        raise VmError(f"Failed to acquire VM lifecycle lock {lock_path}: {exc}") from exc
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise

    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def detect_btrfs_nocomp(path: Path) -> bool | None:
    """Return True if FS_NOCOMP_FL is set on regular file ``path``, False if unset, None if N/A."""
    if not sys.platform.startswith("linux"):
        return None
    raw = str(path)
    if not raw or _has_control_chars(raw):
        return None

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        buf = bytearray(max(ctypes.sizeof(ctypes.c_long), 4))
        fcntl.ioctl(fd, _FS_IOC_GETFLAGS, buf, True)
        flags_val = struct.unpack_from("@I", buf, 0)[0]
        return bool(flags_val & _FS_NOCOMP_FL)
    except OSError:
        return None
    finally:
        os.close(fd)


def set_btrfs_compression_none(path: Path) -> bool:
    """Disable transparent btrfs compression on a regular disk file (never uses chattr +C)."""
    clean_path = _validate_path_value(path, "disk")
    try:
        st = os.lstat(clean_path)
    except OSError as exc:
        raise VmError(f"Cannot inspect disk image {clean_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise VmError(f"Refusing to set btrfs compression property on symlink: {clean_path}")
    if not stat.S_ISREG(st.st_mode):
        raise VmError(
            f"Refusing to set btrfs compression property on non-regular file: {clean_path}"
        )

    btrfs_bin = shutil.which("btrfs")
    if not btrfs_bin:
        raise VmError(
            "btrfs command not found in PATH",
            hint="Install btrfs-progs (e.g. Arch: sudo pacman -S btrfs-progs).",
        )

    try:
        proc = subprocess.run(
            [btrfs_bin, "property", "set", "--", str(clean_path), "compression", "none"],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=30.0,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise VmError(
            f"Timed out setting btrfs compression=none on {clean_path}",
            hint="Check host storage I/O load and retry.",
        ) from exc
    except OSError as exc:
        raise VmError(f"Failed to execute btrfs for {clean_path}: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise VmError(f"btrfs property set failed for {clean_path}: {detail}")
    return True


def has_external_disk_snapshots(vm_dir: Path) -> bool:
    """Return True if <vm_dir>/snapshots/<snap>/disks/ has external disk snapshots (fail-closed)."""
    snapshots_dir = vm_dir / "snapshots"
    try:
        st = os.lstat(snapshots_dir)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if not stat.S_ISDIR(st.st_mode):
        return False

    try:
        snap_entries = list(snapshots_dir.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True

    for entry in snap_entries:
        try:
            entry_st = os.lstat(entry)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return True
        if stat.S_ISLNK(entry_st.st_mode):
            return True
        if not stat.S_ISDIR(entry_st.st_mode):
            continue

        disks_dir = entry / "disks"
        try:
            disks_st = os.lstat(disks_dir)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return True
        if stat.S_ISLNK(disks_st.st_mode):
            return True
        if not stat.S_ISDIR(disks_st.st_mode):
            continue

        try:
            if any(disks_dir.iterdir()):
                return True
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return True
    return False


def discover_physical_core_cpus(
    allowed_cpus: set[int] | None = None,
    *,
    sysfs_cpu_root: Path = Path("/sys/devices/system/cpu"),
) -> tuple[list[int], list[int]]:
    """Split allowed logical CPUs into primary physical cores and SMT sibling CPUs."""
    if allowed_cpus is None:
        try:
            allowed: set[int] = set(os.sched_getaffinity(0))
        except (AttributeError, OSError):
            allowed = set(range(os.cpu_count() or 1))
    else:
        allowed = set()
        for cpu in allowed_cpus:
            if isinstance(cpu, bool) or not isinstance(cpu, int) or cpu < 0:
                raise VmError(f"allowed_cpus entries must be integers >= 0, got {cpu!r}")
            allowed.add(cpu)

    sorted_allowed = sorted(allowed)
    if not sorted_allowed:
        return [], []

    groups: dict[tuple[int, int, int], list[int]] = {}
    for cpu_id in sorted_allowed:
        topo_dir = sysfs_cpu_root / f"cpu{cpu_id}" / "topology"
        try:
            pkg_raw = (
                _read_bounded_proc_bytes(topo_dir / "physical_package_id", _MAX_SYSFS_BYTES)
                .decode("utf-8")
                .strip()
            )
            core_raw = (
                _read_bounded_proc_bytes(topo_dir / "core_id", _MAX_SYSFS_BYTES)
                .decode("utf-8")
                .strip()
            )
            pkg_id = int(pkg_raw)
            core_id = int(core_raw)
        except (OSError, UnicodeDecodeError, ValueError):
            return sorted_allowed, []

        die_id = 0
        try:
            die_raw = (
                _read_bounded_proc_bytes(topo_dir / "die_id", _MAX_SYSFS_BYTES)
                .decode("utf-8")
                .strip()
            )
            if die_raw:
                die_id = int(die_raw)
        except (OSError, UnicodeDecodeError, ValueError):
            die_id = 0

        groups.setdefault((pkg_id, die_id, core_id), []).append(cpu_id)

    primary: list[int] = []
    secondary: list[int] = []
    sorted_groups = sorted(
        groups.items(),
        key=lambda item: (item[0][0], item[0][1], item[0][2], item[1][0]),
    )
    for _key, members in sorted_groups:
        members.sort()
        primary.append(members[0])
        secondary.extend(members[1:])
    return primary, secondary


def _arg_references_pidfile(arg: str, pid_strs: set[str]) -> bool:
    for pid_str in pid_strs:
        if (
            arg == pid_str
            or arg.endswith(f"={pid_str}")
            or arg.startswith(f"{pid_str},")
            or f"={pid_str}," in arg
        ):
            return True
    return False


def resolve_live_vm_pid(vm_dir: Path, *, proc_root: Path = Path("/proc")) -> int | None:
    """Return the live QEMU PID for vm_dir if qemu.pid points to a verified live QEMU process."""
    pid_file = vm_dir / "qemu.pid"
    try:
        raw_bytes = _read_bounded_regular_bytes(pid_file, _MAX_PID_FILE_BYTES)
        raw_pid = raw_bytes.decode("ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None

    if not raw_pid or not raw_pid.isdigit():
        return None
    pid = int(raw_pid)
    if pid <= 0:
        return None

    if proc_root == Path("/proc"):
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError, OSError):
            return None

    stat_path = proc_root / str(pid) / "stat"
    try:
        stat_text = _read_bounded_proc_bytes(stat_path, _MAX_PROC_STAT_BYTES).decode(
            "utf-8", errors="replace"
        )
    except OSError:
        return None
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return None
    after = stat_text[rparen + 1 :].lstrip()
    if not after or after[0] in ("Z", "X"):
        return None

    cmdline_path = proc_root / str(pid) / "cmdline"
    try:
        raw_cmdline = _read_bounded_proc_bytes(cmdline_path, _MAX_CMDLINE_BYTES)
    except OSError:
        return None
    if not raw_cmdline:
        return None

    argv = [part.decode("utf-8", errors="replace") for part in raw_cmdline.split(b"\x00") if part]
    if not argv or "qemu" not in Path(argv[0]).name.lower():
        return None

    pid_strs = {str(pid_file)}
    with contextlib.suppress(OSError, RuntimeError):
        pid_strs.add(str(pid_file.resolve()))
    with contextlib.suppress(OSError, RuntimeError):
        pid_strs.add(str(vm_dir.resolve() / "qemu.pid"))

    if any(_arg_references_pidfile(arg, pid_strs) for arg in argv):
        return pid
    return None


@dataclass(frozen=True)
class PinResult:
    """Result of 1:1 physical-core pinning for a live QEMU VM."""

    vm_name: str
    pid: int
    vcpu_pin_map: dict[int, int]
    other_threads_pinned: int
    io_cpus: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "vm_name": self.vm_name,
            "pid": self.pid,
            "vcpu_pin_map": dict(sorted(self.vcpu_pin_map.items())),
            "other_threads_pinned": self.other_threads_pinned,
            "io_cpus": list(self.io_cpus),
        }


def pin_vm_threads(
    vm_manager: VmManager,
    name: str,
    *,
    sysfs_cpu_root: Path = Path("/sys/devices/system/cpu"),
    proc_root: Path = Path("/proc"),
    qmp: QmpClient | None = None,
    qmp_timeout: float | None = None,
) -> PinResult:
    """Pin guest vCPU threads 1:1 to physical host cores and isolate helper threads."""
    from simbox.vm import validate_vm_name

    clean_name = validate_vm_name(name)
    clean_qmp_timeout = (
        _validate_positive_timeout(qmp_timeout, "qmp_timeout") if qmp_timeout is not None else None
    )
    vm_dir = vm_manager.vm_dir(clean_name)
    pid = resolve_live_vm_pid(vm_dir, proc_root=proc_root)
    if pid is None:
        raise VmError(
            f"VM {clean_name!r} is not running",
            hint=f"Start the VM first ('simbox vm start {clean_name}') before pinning threads.",
        )

    if qmp is not None:
        prev_timeout = getattr(qmp, "timeout", None)
        restore_timeout = False
        if (
            clean_qmp_timeout is not None
            and isinstance(prev_timeout, (int, float))
            and not isinstance(prev_timeout, bool)
        ):
            qmp.timeout = min(float(prev_timeout), clean_qmp_timeout)
            restore_timeout = True
        try:
            cpus_info = qmp.query_cpus()
        finally:
            if restore_timeout and isinstance(prev_timeout, (int, float)):
                qmp.timeout = prev_timeout
    else:
        session_kwargs: dict[str, Any] = {}
        if clean_qmp_timeout is not None:
            session_kwargs["timeout"] = clean_qmp_timeout
        with vm_manager.qmp_session(clean_name, **session_kwargs) as session:
            cpus_info = session.query_cpus()

    if not cpus_info:
        raise VmError(f"QMP query-cpus-fast returned no guest vCPUs for VM {clean_name!r}")

    sorted_vcpus = sorted(cpus_info, key=lambda entry: int(entry["cpu-index"]))
    vcpu_pairs: list[tuple[int, int]] = []
    for entry in sorted_vcpus:
        cpu_idx = int(entry["cpu-index"])
        tid = entry.get("thread-id")
        if tid is None:
            raise VmError(
                f"QMP query-cpus-fast did not report a thread-id for vCPU {cpu_idx} "
                f"of VM {clean_name!r}"
            )
        vcpu_pairs.append((cpu_idx, int(tid)))

    task_dir = proc_root / str(pid) / "task"
    try:
        task_entries = list(task_dir.iterdir())
    except OSError as exc:
        raise VmError(f"Failed to enumerate QEMU threads under {task_dir}: {exc}") from exc

    # Re-verify PID ownership after QMP query and task enumeration to close TOCTOU windows.
    if resolve_live_vm_pid(vm_dir, proc_root=proc_root) != pid:
        raise VmError(
            f"VM {clean_name!r} PID {pid} exited or changed while preparing vCPU pinning",
            hint=f"Retry 'simbox vm pin {clean_name}' once the VM is stably running.",
        )

    task_tids: set[int] = set()
    for entry in task_entries:
        if entry.name.isascii() and entry.name.isdigit():
            task_tids.add(int(entry.name))

    for cpu_idx, tid in vcpu_pairs:
        if tid not in task_tids:
            raise VmError(
                f"QMP reported vCPU {cpu_idx} thread-id {tid} does not belong to "
                f"QEMU PID {pid} of VM {clean_name!r}"
            )

    primary_phys_cpus, secondary_cpus = discover_physical_core_cpus(sysfs_cpu_root=sysfs_cpu_root)
    all_ordered = primary_phys_cpus + secondary_cpus
    if not all_ordered:
        raise VmError("No allowed host CPUs available for thread pinning")

    unique_vcpu_tids = list(dict.fromkeys(tid for _, tid in vcpu_pairs))
    dedicated_pool = (
        primary_phys_cpus if len(unique_vcpu_tids) <= len(primary_phys_cpus) else all_ordered
    )

    vcpu_pin_map: dict[int, int] = {}
    tid_to_cpu: dict[int, int] = {}
    used_vcpu_cpus: set[int] = set()
    next_pool_idx = 0

    for cpu_idx, tid in vcpu_pairs:
        if tid in tid_to_cpu:
            vcpu_pin_map[cpu_idx] = tid_to_cpu[tid]
            continue
        target_cpu = dedicated_pool[next_pool_idx % len(dedicated_pool)]
        next_pool_idx += 1
        try:
            os.sched_setaffinity(tid, {target_cpu})
        except (AttributeError, OSError) as exc:
            raise VmError(
                f"Failed to pin guest vCPU {cpu_idx} (tid={tid}) of VM {clean_name!r} "
                f"to CPU {target_cpu}: {exc}"
            ) from exc
        tid_to_cpu[tid] = target_cpu
        vcpu_pin_map[cpu_idx] = target_cpu
        used_vcpu_cpus.add(target_cpu)

    vcpu_tids = set(tid_to_cpu)
    io_cpus = [c for c in primary_phys_cpus if c not in used_vcpu_cpus]
    if not io_cpus:
        io_cpus = [c for c in all_ordered if c not in used_vcpu_cpus]
    if not io_cpus:
        io_cpus = list(all_ordered)

    io_cpu_set = set(io_cpus)
    other_threads_pinned = 0
    for tid in sorted(task_tids):
        if tid in vcpu_tids:
            continue
        try:
            os.sched_setaffinity(tid, io_cpu_set)
            other_threads_pinned += 1
        except ProcessLookupError:
            continue
        except (AttributeError, OSError) as exc:
            if isinstance(exc, OSError) and exc.errno == errno.ESRCH:
                continue
            raise VmError(
                f"Failed to pin QEMU helper thread tid={tid} of VM {clean_name!r}: {exc}"
            ) from exc

    return PinResult(
        vm_name=clean_name,
        pid=pid,
        vcpu_pin_map=vcpu_pin_map,
        other_threads_pinned=other_threads_pinned,
        io_cpus=tuple(io_cpus),
    )


def detect_host_gpu_vendors(
    *,
    pci_root: Path | None = None,
) -> tuple[str, ...]:
    """Detect installed PCI display GPU vendors ('amd', 'intel', 'nvidia') without subprocesses."""
    root = _SYS_PCI_DEVICES_ROOT if pci_root is None else pci_root
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return ()

    vendors: list[str] = []
    seen: set[str] = set()
    for dev_dir in entries:
        try:
            cls_raw = (
                _read_bounded_proc_bytes(dev_dir / "class", _MAX_SYSFS_BYTES)
                .decode("ascii", errors="ignore")
                .strip()
                .lower()
            )
            if not cls_raw.startswith(_PCI_DISPLAY_CLASS_PREFIX):
                continue
            ven_raw = (
                _read_bounded_proc_bytes(dev_dir / "vendor", _MAX_SYSFS_BYTES)
                .decode("ascii", errors="ignore")
                .strip()
                .lower()
            )
        except OSError:
            continue
        vendor = _PCI_VENDOR_MAP.get(ven_raw)
        if vendor is not None and vendor not in seen:
            seen.add(vendor)
            vendors.append(vendor)
    return tuple(vendors)


def read_host_cpuinfo_flags(cpuinfo_path: Path = Path("/proc/cpuinfo")) -> set[str]:
    """Parse the first `flags` line from /proc/cpuinfo into a lowercase set of CPU features."""
    try:
        raw = _read_bounded_proc_bytes(cpuinfo_path, _MAX_CPUINFO_BYTES).decode(
            "utf-8", errors="replace"
        )
    except OSError:
        return set()

    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key.strip().lower() == "flags":
            return {token.strip().lower() for token in value.split() if token.strip()}
    return set()


def _cpu_flag_feature_name(token: str) -> str:
    clean = token.strip()
    if clean.startswith(("+", "-")):
        clean = clean[1:]
    if "=" in clean:
        return clean.split("=", 1)[0].lower()
    return clean.lower()


def _advance_toml_state(
    body: str,
    multiline_delim: str | None,
    bracket_depth: int,
) -> tuple[str | None, int]:
    """Advance TOML multi-line string and array bracket nesting state across one line."""
    i = 0
    n = len(body)
    while i < n:
        if multiline_delim == '"""':
            if body[i] == "\\":
                i += 2
            elif body.startswith('"""', i):
                end = i + 3
                while end < n and end - i < 5 and body[end] == '"':
                    end += 1
                multiline_delim = None
                i = end
            else:
                i += 1
        elif multiline_delim == "'''":
            if body.startswith("'''", i):
                end = i + 3
                while end < n and end - i < 5 and body[end] == "'":
                    end += 1
                multiline_delim = None
                i = end
            else:
                i += 1
        else:
            ch = body[i]
            if ch == "#":
                break
            if body.startswith('"""', i):
                multiline_delim = '"""'
                i += 3
            elif body.startswith("'''", i):
                multiline_delim = "'''"
                i += 3
            elif ch == '"':
                i += 1
                while i < n:
                    if body[i] == "\\":
                        i += 2
                    elif body[i] == '"':
                        i += 1
                        break
                    else:
                        i += 1
            elif ch == "'":
                i += 1
                while i < n:
                    if body[i] == "'":
                        i += 1
                        break
                    i += 1
            elif ch == "[":
                bracket_depth += 1
                i += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
                i += 1
            else:
                i += 1
    return multiline_delim, bracket_depth


def _classify_toml_table_header_name(body: str) -> tuple[bool, str | None]:
    """Return (is_table_header, single_table_name_or_None) for a top-level TOML line."""
    stripped = body.lstrip(" \t")
    if not stripped.startswith("["):
        return False, None
    if stripped.startswith("[["):
        return True, None
    try:
        parsed = tomllib.loads(f"{body}\n")
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return False, None
    if not isinstance(parsed, dict) or len(parsed) != 1:
        return False, None
    key, val = next(iter(parsed.items()))
    if val == {}:
        return True, key
    return True, None


def _classify_toml_table_header(body: str) -> tuple[bool, bool]:
    """Return (is_table_header, is_q35_table) for a top-level TOML line."""
    is_header, table_name = _classify_toml_table_header_name(body)
    return is_header, (is_header and table_name == "q35")


def _parse_ldconfig_jemalloc_paths(output: str, *, machine: str | None = None) -> list[Path]:
    """Extract native 64-bit libjemalloc.so.2 candidate paths from `ldconfig -p` output."""
    arch = (machine if machine is not None else platform.machine()).strip().lower()
    required_abi = _JEMALLOC_MACHINE_ABI_QUALIFIER.get(arch)
    paths: list[Path] = []
    seen: set[str] = set()
    for line in output.splitlines():
        if "=>" not in line:
            continue
        left, right = line.split("=>", 1)
        lib_path = right.strip()
        if not lib_path or "/lib32/" in lib_path or "/i386-linux-gnu/" in lib_path:
            continue
        match = _JEMALLOC_LDCONFIG_LEFT_RE.match(left)
        if not match:
            continue
        soname = match.group(1)
        if soname != _JEMALLOC_SONAME:
            continue
        abi_tokens = {token.strip().lower() for token in match.group(2).split(",")}
        if required_abi is not None and required_abi not in abi_tokens:
            continue
        if lib_path not in seen:
            seen.add(lib_path)
            paths.append(Path(lib_path))
    return paths


def _get_jemalloc_fallback_candidates() -> tuple[Path, ...]:
    if _JEMALLOC_FALLBACK_CANDIDATES is not None:
        return _JEMALLOC_FALLBACK_CANDIDATES
    return _JEMALLOC_FALLBACK_CANDIDATES_BY_ARCH.get(platform.machine().lower(), ())


def _read_exact_fd(fd: int, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = os.read(fd, size - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _verify_trusted_shared_lib(
    candidate: Path,
    *,
    trusted_roots: Sequence[Path],
) -> Path | None:
    """Verify candidate is a readable native 64-bit ET_DYN ELF under trusted system roots."""
    expected_machine = _JEMALLOC_ELF_MACHINE.get(platform.machine().lower())
    if expected_machine is None or not trusted_roots:
        return None
    raw = str(candidate)
    if not raw or _has_control_chars(raw):
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return None
    if _has_control_chars(str(resolved)):
        return None

    in_trusted_root = False
    for root in trusted_roots:
        try:
            if resolved.is_relative_to(root):
                in_trusted_root = True
                break
        except ValueError:
            pass
        try:
            resolved_root = root.resolve(strict=False)
            if resolved.is_relative_to(resolved_root):
                in_trusted_root = True
                break
        except (OSError, RuntimeError, ValueError):
            continue
    if not in_trusted_root:
        return None

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = -1
    try:
        fd = os.open(resolved, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if (st.st_mode & 0o002) != 0:
            return None
        hdr = _read_exact_fd(fd, 20)
    except OSError:
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)

    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return None
    if hdr[4] != 2 or hdr[5] != 1:  # ELFCLASS64, ELFDATA2LSB
        return None
    e_type, e_machine = struct.unpack_from("<HH", hdr, 16)
    if e_type != 3 or e_machine != expected_machine:  # ET_DYN, native machine
        return None
    return resolved


def detect_host_jemalloc() -> Path | None:
    """Probe native 64-bit libjemalloc.so.2 under trusted system library roots on Linux."""
    if not sys.platform.startswith("linux"):
        return None
    if _JEMALLOC_ELF_MACHINE.get(platform.machine().lower()) is None:
        return None
    if not _TRUSTED_SYSTEM_LIB_ROOTS:
        return None

    ldconfig_bin = shutil.which("ldconfig")
    if ldconfig_bin is None:
        for fallback in _JEMALLOC_LDCONFIG_FALLBACK_PATHS:
            try:
                if fallback.is_file():
                    ldconfig_bin = str(fallback)
                    break
            except OSError:
                continue

    if ldconfig_bin is not None:
        try:
            proc = subprocess.run(
                [ldconfig_bin, "-p"],
                capture_output=True,
                text=True,
                env={**os.environ, "LC_ALL": "C"},
                timeout=15,
                check=False,
            )
            if proc.returncode == 0:
                for cand in _parse_ldconfig_jemalloc_paths(proc.stdout):
                    verified = _verify_trusted_shared_lib(
                        cand, trusted_roots=_TRUSTED_SYSTEM_LIB_ROOTS
                    )
                    if verified is not None:
                        return verified
        except (OSError, subprocess.TimeoutExpired):
            pass

    for candidate in _get_jemalloc_fallback_candidates():
        verified = _verify_trusted_shared_lib(candidate, trusted_roots=_TRUSTED_SYSTEM_LIB_ROOTS)
        if verified is not None:
            return verified
    return None


def _is_jemalloc_preload(value: object) -> bool:
    """Return True if an existing LD_PRELOAD value points strictly to libjemalloc.so*."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return True
    if any(ch.isspace() for ch in stripped) or ":" in stripped:
        return False
    return Path(stripped).name.startswith("libjemalloc.so")


def _update_vm_toml_extra_env_locked(
    vm_dir: Path,
    validated_updates: dict[str, str],
    *,
    preserve_set: set[str],
) -> dict[str, str]:
    toml_path = vm_dir / "vm.toml"
    try:
        raw_bytes, toml_mode = _read_bounded_regular_bytes_with_mode(toml_path, _MAX_TOML_BYTES)
        raw_text = raw_bytes.decode("utf-8")
        doc = tomllib.loads(raw_text)
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise VmError(f"Failed to read or parse {toml_path}: {exc}") from exc

    raw_extra = doc.get("extra_env")
    if raw_extra is None:
        existing_extra: dict[str, Any] = {}
    elif isinstance(raw_extra, dict):
        existing_extra = raw_extra
    else:
        raise VmError(f"Malformed [extra_env] table in {toml_path}: expected table")

    effective_updates: dict[str, str] = {}
    for key, val in validated_updates.items():
        if key in existing_extra:
            if existing_extra[key] == val:
                continue
            if key in preserve_set:
                continue
        effective_updates[key] = val

    if not effective_updates:
        return {}

    key_patterns = {
        key: re.compile(
            rf'^([ \t]*(?:{re.escape(key)}|"{re.escape(key)}"|\'{re.escape(key)}\')[ \t]*=[ \t]*)'
            r'(?:"(?:\\.|[^"\\])*"|\'[^\']*\')'
            r"([ \t]*(?:#.*)?)\Z"
        )
        for key in effective_updates
    }

    lines = raw_text.splitlines(keepends=True)
    default_nl = "\r\n" if "\r\n" in raw_text else "\n"
    in_extra_env = False
    extra_env_header_idx: int | None = None
    extra_env_insert_idx: int | None = None
    replaced_keys: set[str] = set()
    multiline_delim: str | None = None
    bracket_depth = 0

    new_lines: list[str] = []
    for line in lines:
        line_nl = ""
        body = line
        if body.endswith("\r\n"):
            line_nl = "\r\n"
            body = body[:-2]
        elif body.endswith("\n"):
            line_nl = "\n"
            body = body[:-1]

        top_level = multiline_delim is None and bracket_depth == 0
        if top_level:
            is_header, table_name = _classify_toml_table_header_name(body)
            if is_header:
                if in_extra_env and extra_env_insert_idx is None:
                    extra_env_insert_idx = len(new_lines)
                in_extra_env = table_name == "extra_env"
                if in_extra_env and extra_env_header_idx is None:
                    extra_env_header_idx = len(new_lines)
                new_lines.append(line)
                multiline_delim, bracket_depth = _advance_toml_state(
                    body, multiline_delim, bracket_depth
                )
                continue

            if in_extra_env:
                matched_key: str | None = None
                for key, pat in key_patterns.items():
                    if key in replaced_keys:
                        continue
                    key_match = pat.match(body)
                    if key_match:
                        prefix, suffix = key_match.groups()
                        encoded = json.dumps(effective_updates[key], ensure_ascii=False)
                        new_lines.append(f"{prefix}{encoded}{suffix}{line_nl}")
                        replaced_keys.add(key)
                        matched_key = key
                        break
                if matched_key is not None:
                    multiline_delim, bracket_depth = _advance_toml_state(
                        body, multiline_delim, bracket_depth
                    )
                    continue

        new_lines.append(line)
        multiline_delim, bracket_depth = _advance_toml_state(body, multiline_delim, bracket_depth)

    missing_existing = [
        key for key in effective_updates if key in existing_extra and key not in replaced_keys
    ]
    if missing_existing:
        raise VmError(
            f"Could not locate single-line [extra_env].{missing_existing[0]} assignment "
            f"in {toml_path}"
        )

    to_insert = [
        f"{key} = {json.dumps(val, ensure_ascii=False)}{default_nl}"
        for key, val in effective_updates.items()
        if key not in replaced_keys
    ]
    if to_insert:
        if extra_env_header_idx is not None:
            insert_at = extra_env_insert_idx if extra_env_insert_idx is not None else len(new_lines)
            while insert_at > extra_env_header_idx + 1 and not new_lines[insert_at - 1].strip():
                insert_at -= 1
            if insert_at > 0 and not new_lines[insert_at - 1].endswith(("\n", "\r\n")):
                new_lines[insert_at - 1] += default_nl
            for offset, entry_line in enumerate(to_insert):
                new_lines.insert(insert_at + offset, entry_line)
        else:
            if "extra_env" in doc:
                raise VmError(
                    f"Cannot append [extra_env] table to {toml_path}: inline or dotted "
                    "extra_env definition already exists"
                )
            if new_lines and not new_lines[-1].endswith(("\n", "\r\n")):
                new_lines[-1] += default_nl
            if new_lines and new_lines[-1].strip():
                new_lines.append(default_nl)
            new_lines.append(f"[extra_env]{default_nl}")
            new_lines.extend(to_insert)

    new_text = "".join(new_lines)
    try:
        reparsed = tomllib.loads(new_text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        raise VmError(f"Refusing to write invalid TOML to {toml_path}: {exc}") from exc

    reparsed_extra = reparsed.get("extra_env")
    if not isinstance(reparsed_extra, dict):
        raise VmError(f"TOML validation mismatch after updating [extra_env] in {toml_path}")
    for key, val in effective_updates.items():
        if reparsed_extra.get(key) != val:
            raise VmError(
                f"TOML validation mismatch after updating [extra_env].{key} in {toml_path}"
            )
    for key, orig_val in existing_extra.items():
        if key not in effective_updates and reparsed_extra.get(key) != orig_val:
            raise VmError(f"TOML validation unexpectedly altered [extra_env].{key} in {toml_path}")

    try:
        atomic_write_text(toml_path, new_text, mode=toml_mode)
    except OSError as exc:
        raise VmError(f"Failed to write updated {toml_path}: {exc}") from exc

    return effective_updates


def update_vm_toml_extra_env(
    vm_dir: Path,
    updates: Mapping[str, str],
    *,
    preserve_existing_keys: Collection[str] = (),
    _locked: bool = False,
) -> dict[str, str]:
    """Atomically upsert string entries in `[extra_env]` of `<vm_dir>/vm.toml`.

    Preserves comments, unrelated tables, file mode, and any existing keys listed in
    ``preserve_existing_keys``. Acquires ``vm_lifecycle_lock(vm_dir)`` unless ``_locked=True``.
    Returns a dict of keys/values actually written.
    """
    if not isinstance(updates, Mapping):
        raise VmError("updates must be a mapping of environment variable names to strings")
    if isinstance(preserve_existing_keys, (str, bytes)):
        raise VmError("preserve_existing_keys must be a collection of key names, not a bare string")

    validated_updates: dict[str, str] = {}
    for key, val in updates.items():
        if not isinstance(key, str) or _has_surrogates(key) or not _ENV_KEY_RE.match(key):
            raise VmError(f"Invalid [extra_env] variable name: {key!r}")
        if not isinstance(val, str) or _has_control_chars(val):
            raise VmError(f"Invalid [extra_env] value for {key!r}: control characters not allowed")
        if _has_surrogates(val):
            raise VmError(f"Invalid [extra_env] value for {key!r}: lone surrogates not allowed")
        validated_updates[key] = val

    preserve_set: set[str] = set()
    for pkey in preserve_existing_keys:
        if not isinstance(pkey, str) or _has_surrogates(pkey) or not _ENV_KEY_RE.match(pkey):
            raise VmError(f"Invalid preserve_existing_keys entry: {pkey!r}")
        preserve_set.add(pkey)

    lock_ctx = (
        contextlib.nullcontext()
        if _locked
        else vm_lifecycle_lock(vm_dir, action=f"update [extra_env] in {vm_dir.name!r}")
    )
    with lock_ctx:
        return _update_vm_toml_extra_env_locked(
            vm_dir,
            validated_updates,
            preserve_set=preserve_set,
        )


def update_vm_toml_cpu_flags(
    vm_dir: Path,
    extra_flags: Sequence[str],
) -> tuple[bool, list[str]]:
    """Append missing QEMU CPUID flags to [q35].cpu_flags in <vm_dir>/vm.toml atomically."""
    if isinstance(extra_flags, (str, bytes)):
        raise VmError("extra_flags must be a sequence of flag strings, not a bare string or bytes")

    toml_path = vm_dir / "vm.toml"
    try:
        raw_bytes, toml_mode = _read_bounded_regular_bytes_with_mode(toml_path, _MAX_TOML_BYTES)
        raw_text = raw_bytes.decode("utf-8")
        doc = tomllib.loads(raw_text)
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise VmError(f"Failed to read or parse {toml_path}: {exc}") from exc

    if doc.get("profile") != "q35-x86_64":
        return False, []
    q35 = doc.get("q35")
    if not isinstance(q35, dict):
        return False, []

    validated_extra: list[str] = []
    for flag in extra_flags:
        if not isinstance(flag, str) or not _CPU_FLAG_TOKEN_RE.match(flag):
            raise VmError(f"Invalid QEMU CPU flag token: {flag!r}")
        validated_extra.append(flag)

    cpu_flags_present = "cpu_flags" in q35
    if not cpu_flags_present:
        raw_existing: Any = DEFAULT_Q35_CPU_FLAGS
    else:
        raw_existing = q35["cpu_flags"]
    if isinstance(raw_existing, str):
        existing_tokens = [tok.strip() for tok in raw_existing.split(",") if tok.strip()]
    else:
        raise VmError(f"Malformed [q35].cpu_flags in {toml_path}: expected string")

    existing_features = {_cpu_flag_feature_name(tok) for tok in existing_tokens}
    has_trailing_check = bool(existing_tokens) and existing_tokens[-1].lower() == "check"
    updated_tokens = existing_tokens[:-1] if has_trailing_check else list(existing_tokens)

    added_flags: list[str] = []
    for flag in validated_extra:
        feat = _cpu_flag_feature_name(flag)
        if feat not in existing_features:
            updated_tokens.append(flag)
            added_flags.append(flag)
            existing_features.add(feat)

    if not added_flags:
        return False, []

    if has_trailing_check:
        updated_tokens.append("check")
    new_cpu_flags = ",".join(updated_tokens)
    encoded_value = json.dumps(new_cpu_flags)

    lines = raw_text.splitlines(keepends=True)
    default_nl = "\r\n" if "\r\n" in raw_text else "\n"
    in_q35 = False
    q35_header_idx: int | None = None
    replaced = False
    multiline_delim: str | None = None
    bracket_depth = 0

    new_lines: list[str] = []
    for line in lines:
        line_nl = ""
        body = line
        if body.endswith("\r\n"):
            line_nl = "\r\n"
            body = body[:-2]
        elif body.endswith("\n"):
            line_nl = "\n"
            body = body[:-1]

        top_level = multiline_delim is None and bracket_depth == 0
        if top_level:
            is_header, is_q35_header = _classify_toml_table_header(body)
            if is_header:
                in_q35 = is_q35_header
                if is_q35_header and q35_header_idx is None:
                    q35_header_idx = len(new_lines)
                new_lines.append(line)
                multiline_delim, bracket_depth = _advance_toml_state(
                    body, multiline_delim, bracket_depth
                )
                continue

            if in_q35 and not replaced:
                flag_match = _TOML_CPU_FLAGS_LINE_RE.match(body)
                if flag_match:
                    prefix, suffix = flag_match.groups()
                    new_lines.append(f"{prefix}{encoded_value}{suffix}{line_nl}")
                    replaced = True
                    multiline_delim, bracket_depth = _advance_toml_state(
                        body, multiline_delim, bracket_depth
                    )
                    continue

        new_lines.append(line)
        multiline_delim, bracket_depth = _advance_toml_state(body, multiline_delim, bracket_depth)

    if not replaced:
        if cpu_flags_present:
            raise VmError(f"Could not locate single-line [q35].cpu_flags assignment in {toml_path}")
        if q35_header_idx is None:
            raise VmError(f"Could not locate [q35] table header in {toml_path}")
        if not new_lines[q35_header_idx].endswith(("\n", "\r\n")):
            new_lines[q35_header_idx] += default_nl
        new_lines.insert(q35_header_idx + 1, f"cpu_flags = {encoded_value}{default_nl}")

    new_text = "".join(new_lines)
    try:
        reparsed = tomllib.loads(new_text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        raise VmError(f"Refusing to write invalid TOML to {toml_path}: {exc}") from exc

    reparsed_q35 = reparsed.get("q35")
    if not isinstance(reparsed_q35, dict) or reparsed_q35.get("cpu_flags") != new_cpu_flags:
        raise VmError(f"TOML validation mismatch after updating [q35].cpu_flags in {toml_path}")

    try:
        atomic_write_text(toml_path, new_text, mode=toml_mode)
    except OSError as exc:
        raise VmError(f"Failed to write updated {toml_path}: {exc}") from exc

    return True, added_flags


@dataclass(frozen=True)
class OptimizeStep:
    """Single optimization step outcome."""

    name: str
    status: str  # "applied", "already_optimal", "skipped", "failed"
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class OptimizeReport:
    """Structured report returned by optimize_vm."""

    vm_name: str
    vm_dir: Path
    profile: str
    running: bool
    steps: tuple[OptimizeStep, ...]
    pin_result: PinResult | None = None
    notes: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not any(step.status == "failed" for step in self.steps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "vm_name": self.vm_name,
            "vm_dir": str(self.vm_dir),
            "profile": self.profile,
            "running": self.running,
            "steps": [step.to_dict() for step in self.steps],
            "pin_result": self.pin_result.to_dict() if self.pin_result is not None else None,
            "notes": list(self.notes),
        }


def _resolve_vm_toml_file_path(
    raw_value: Any,
    vm_dir: Path,
    resolved_vm_dir: Path,
    toml_path: Path,
    label: str,
) -> tuple[Path | None, bool]:
    """Validate and resolve a file path configured in vm.toml, returning (path, is_relative)."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        return None, False
    if _has_control_chars(raw_value):
        raise VmError(f"Invalid {label} path in {toml_path}: {raw_value!r}")
    if raw_value.endswith("/") or (os.sep != "/" and raw_value.endswith(os.sep)):
        raise VmError(f"Invalid {label} path in {toml_path}: {raw_value!r} must refer to a file")
    raw_p = Path(raw_value)
    if (
        raw_p.name in {"", ".", ".."}
        or raw_value in {".", ".."}
        or raw_value.endswith(("/.", "/.."))
    ):
        raise VmError(f"Invalid {label} path in {toml_path}: {raw_value!r} must refer to a file")
    if raw_p.is_absolute():
        return raw_p, False
    if ".." in raw_p.parts:
        raise VmError(
            f"Refusing relative {label} path containing '..' in {toml_path}: {raw_value!r}"
        )
    candidate = vm_dir / raw_p
    cur_ancestor = vm_dir
    for part in raw_p.parent.parts:
        cur_ancestor = cur_ancestor / part
        try:
            resolved_ancestor = cur_ancestor.resolve()
        except (OSError, RuntimeError) as exc:
            raise VmError(f"Cannot resolve {label} path {candidate}: {exc}") from exc
        if not resolved_ancestor.is_relative_to(resolved_vm_dir):
            raise VmError(
                f"Refusing relative {label} path with ancestor escaping VM directory "
                f"{resolved_vm_dir}: {raw_value!r}"
            )
    try:
        resolved_candidate = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        raise VmError(f"Cannot resolve {label} path {candidate}: {exc}") from exc
    if not resolved_candidate.is_relative_to(resolved_vm_dir):
        raise VmError(
            f"Refusing relative {label} path escaping VM directory {resolved_vm_dir}: {raw_value!r}"
        )
    if resolved_candidate == resolved_vm_dir:
        raise VmError(
            f"Invalid {label} path in {toml_path}: {raw_value!r} resolves to the VM directory"
        )
    return resolved_vm_dir / raw_p, True


def _detect_path_fstype(target_path: Path, mounts_path: Path) -> str | None:
    from simbox.doctor import parse_mount_fstype

    try:
        mounts_text = _read_bounded_proc_bytes(mounts_path, _MAX_MOUNTS_BYTES).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    try:
        resolved = target_path.resolve()
    except (OSError, RuntimeError):
        resolved = target_path
    return parse_mount_fstype(mounts_text, resolved)


def _defrag_btrfs_disk(vm_dir: Path, vm_name: str, disk_path: Path, fstype: str | None) -> None:
    if fstype != "btrfs":
        raise VmError(
            f"--defrag is only supported on btrfs filesystems (detected {fstype or 'unknown'})",
            hint="Omit --defrag on non-btrfs volumes.",
        )

    try:
        st = os.lstat(disk_path)
    except OSError as exc:
        raise VmError(f"Cannot inspect disk image {disk_path} for defragmentation: {exc}") from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise VmError(f"Refusing to defragment symlink or non-regular file: {disk_path}")

    try:
        resolved_vm_dir = vm_dir.resolve()
        resolved_disk = disk_path.resolve()
    except (OSError, RuntimeError) as exc:
        raise VmError(f"Cannot resolve disk image {disk_path} for defragmentation: {exc}") from exc

    if not resolved_disk.is_relative_to(resolved_vm_dir):
        raise VmError(
            f"Refusing to defragment disk image outside VM directory {resolved_vm_dir}: "
            f"{disk_path}",
            hint=(
                "Cannot guard external btrfs reflink snapshots for disk images stored outside "
                "the VM directory."
            ),
        )

    if has_external_disk_snapshots(vm_dir):
        raise VmError(
            f"Refusing to defragment {disk_path.name}: VM {vm_name!r} has external btrfs "
            f"reflink snapshots under {vm_dir / 'snapshots'}",
            hint=(
                "Defragmenting a raw disk with btrfs reflink snapshots would unshare extents "
                "and duplicate disk space. Delete external snapshots first or omit --defrag."
            ),
        )

    allocated_size = max(0, int(st.st_blocks) * 512)
    required_bytes = max(2 * _BYTES_PER_GIB, allocated_size + 2 * _BYTES_PER_GIB)
    try:
        usage = shutil.disk_usage(disk_path.parent)
    except OSError as exc:
        raise VmError(
            f"Unable to check free disk space before defragmenting {disk_path}: {exc}"
        ) from exc

    if usage.free < required_bytes:
        avail_gib = usage.free / _BYTES_PER_GIB
        req_gib = required_bytes / _BYTES_PER_GIB
        raise DiskSpaceError(
            f"Insufficient free disk space to defragment {disk_path.name}: "
            f"{avail_gib:.1f} GiB available, need at least {req_gib:.1f} GiB",
            path=disk_path.parent,
            required_bytes=required_bytes,
            available_bytes=usage.free,
            hint="Free up disk space on the btrfs volume before running --defrag.",
        )

    btrfs_bin = shutil.which("btrfs")
    if not btrfs_bin:
        raise VmError(
            "btrfs command not found in PATH",
            hint="Install btrfs-progs (e.g. Arch: sudo pacman -S btrfs-progs).",
        )

    try:
        proc = subprocess.run(
            [btrfs_bin, "filesystem", "defragment", "--", str(disk_path)],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=600.0,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise VmError(
            f"Timed out defragmenting {disk_path} after 600s",
            hint="Check host storage I/O load and retry.",
        ) from exc
    except OSError as exc:
        raise VmError(f"Failed to execute btrfs defragment for {disk_path}: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise VmError(f"btrfs filesystem defragment failed for {disk_path}: {detail}")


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
def _resolve_debloat_script(vm_manager: VmManager) -> Iterator[Path]:
    import importlib.resources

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


def optimize_vm(
    vm_manager: VmManager,
    name: str,
    *,
    cpus: int | None = None,
    memory_gb: int | None = None,
    disk_controller: str | None = None,
    defrag: bool = False,
    live_only: bool = False,
    pin: bool = True,
    cpuid: bool = True,
    tune_log_level: bool = True,
    shader_cache: bool = True,
    enable_jemalloc: bool = True,
    disable_legacy_hda: bool = True,
    guest: bool = False,
    minimal_ui: bool = False,
    sim_tune: bool = True,
    ssh_config: SshConfig | None = None,
    mounts_path: Path = Path("/proc/mounts"),
    cpuinfo_path: Path = Path("/proc/cpuinfo"),
    sysfs_cpu_root: Path = Path("/sys/devices/system/cpu"),
    proc_root: Path = Path("/proc"),
) -> OptimizeReport:
    """Apply lossless host, storage, config, pinning, and optional guest optimizations to a VM."""
    from simbox.iphone import GuestSshClient, IphoneBridge
    from simbox.vm import validate_vm_name

    clean_name = validate_vm_name(name)
    if not isinstance(enable_jemalloc, bool):
        raise VmError(f"enable_jemalloc must be a bool, got {type(enable_jemalloc).__name__}")
    if not isinstance(disable_legacy_hda, bool):
        raise VmError(f"disable_legacy_hda must be a bool, got {type(disable_legacy_hda).__name__}")
    if cpus is not None:
        _validate_bounded_int(cpus, "cpus", minimum=1, maximum=MAX_VM_CPUS)
    if memory_gb is not None:
        _validate_bounded_int(memory_gb, "memory_gb", minimum=1, maximum=MAX_VM_MEMORY_GB)
    if disk_controller is not None and (
        not isinstance(disk_controller, str) or disk_controller not in VALID_DISK_CONTROLLERS
    ):
        raise VmError(
            f"Invalid disk_controller {disk_controller!r}; "
            f"expected one of {sorted(VALID_DISK_CONTROLLERS)}"
        )
    if not guest:
        guest_only_opts: list[str] = []
        if minimal_ui:
            guest_only_opts.append("--minimal-ui")
        if not sim_tune:
            guest_only_opts.append("--no-sim-tune")
        if guest_only_opts:
            raise VmError(
                f"{', '.join(guest_only_opts)} can only be used with --guest",
                hint="Pass --guest to apply macOS guest optimization options.",
            )

    vm_dir = vm_manager.vm_dir(clean_name)
    toml_path = vm_dir / "vm.toml"
    if not vm_dir.is_dir() or not toml_path.is_file():
        raise VmError(
            f"VM directory or vm.toml not found for {clean_name!r}: {vm_dir}",
            hint=f"Verify VM {clean_name!r} exists with 'simbox vm list'.",
        )

    try:
        raw_toml = _read_bounded_regular_bytes(toml_path, _MAX_TOML_BYTES).decode("utf-8")
        doc = tomllib.loads(raw_toml)
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise VmError(f"Failed to read or parse {toml_path}: {exc}") from exc

    profile = str(doc.get("profile") or "unknown")
    try:
        resolved_vm_dir = vm_dir.resolve()
    except (OSError, RuntimeError) as exc:
        raise VmError(f"Cannot resolve VM directory {vm_dir}: {exc}") from exc
    disk_path, _ = _resolve_vm_toml_file_path(
        doc.get("disk"), vm_dir, resolved_vm_dir, toml_path, "disk"
    )

    aux_path: Path | None = None
    aux_is_relative = False
    if profile == "vmapple-arm64":
        vmapple_tbl = doc.get("vmapple") if isinstance(doc.get("vmapple"), dict) else {}
        aux_path, aux_is_relative = _resolve_vm_toml_file_path(
            vmapple_tbl.get("aux"), vm_dir, resolved_vm_dir, toml_path, "aux"
        )

    logs_tbl = doc.get("logs") if isinstance(doc.get("logs"), dict) else {}
    cur_log_level = logs_tbl.get("level")
    extra_env_tbl = doc.get("extra_env") if isinstance(doc.get("extra_env"), dict) else {}
    cur_shader_cache = extra_env_tbl.get("MESA_SHADER_CACHE_MAX_SIZE")

    running = resolve_live_vm_pid(vm_dir, proc_root=proc_root) is not None

    offline_flags: list[str] = []
    if defrag:
        offline_flags.append("--defrag")
    if cpus is not None:
        offline_flags.append("--cpus")
    if memory_gb is not None:
        offline_flags.append("--memory")
    if disk_controller is not None:
        offline_flags.append("--disk-controller")

    if offline_flags and live_only:
        raise VmError(
            f"Cannot combine {', '.join(offline_flags)} with --live-only",
            hint="Omit --live-only while the VM is stopped to apply offline configuration changes.",
        )

    if disk_controller is not None and profile != "q35-x86_64":
        raise VmError(
            f"--disk-controller is only supported for q35-x86_64 VMs "
            f"(VM {clean_name!r} uses profile {profile!r})"
        )

    if offline_flags and running:
        raise VmError(
            f"Cannot apply {', '.join(offline_flags)} while VM {clean_name!r} is running",
            hint=(
                f"Stop the VM first ('simbox vm stop {clean_name}') or run with "
                "--live-only for live-safe optimizations."
            ),
        )

    if guest:
        if not running:
            raise VmError(
                f"--guest optimization requires VM {clean_name!r} to be running",
                hint=(
                    f"Start the VM first ('simbox vm start {clean_name}') and re-run with --guest."
                ),
            )
        if ssh_config is None:
            raise VmError("--guest optimization requires an SshConfig")

    steps: list[OptimizeStep] = []
    notes: list[str] = []
    pin_result: PinResult | None = None

    # Step 1: Host btrfs storage (safe both stopped and running).
    fstype: str | None = None
    if disk_path is None or not os.path.lexists(disk_path):
        steps.append(
            OptimizeStep(
                name="btrfs_compression",
                status="skipped",
                detail="VM disk image path not found",
            )
        )
    else:
        fstype = _detect_path_fstype(disk_path, mounts_path)
        if fstype != "btrfs":
            steps.append(
                OptimizeStep(
                    name="btrfs_compression",
                    status="skipped",
                    detail=f"Filesystem is {fstype or 'unknown'} (not btrfs)",
                )
            )
        else:
            nocomp = detect_btrfs_nocomp(disk_path)
            if nocomp is True:
                steps.append(
                    OptimizeStep(
                        name="btrfs_compression",
                        status="already_optimal",
                        detail=f"{disk_path.name} already has btrfs compression=none",
                    )
                )
            elif nocomp is False:
                set_btrfs_compression_none(disk_path)
                steps.append(
                    OptimizeStep(
                        name="btrfs_compression",
                        status="applied",
                        detail=f"Set btrfs compression=none on {disk_path.name}",
                    )
                )
            else:
                steps.append(
                    OptimizeStep(
                        name="btrfs_compression",
                        status="skipped",
                        detail=f"Could not query btrfs inode flags on {disk_path.name}",
                    )
                )

    # Step 1b: vmapple-arm64 auxiliary image(s) (aux.img / aux.img.trimmed) btrfs compression=none.
    if profile == "vmapple-arm64" and aux_path is not None:
        aux_applied: list[str] = []
        aux_optimal: list[str] = []
        aux_unverified: list[str] = []
        aux_failed: list[str] = []
        trimmed_deferred: str | None = None

        def _tune_regular_aux(aux_file: Path) -> None:
            if _detect_path_fstype(aux_file, mounts_path) != "btrfs":
                return
            aux_nocomp = detect_btrfs_nocomp(aux_file)
            if aux_nocomp is True:
                aux_optimal.append(aux_file.name)
            elif aux_nocomp is False:
                try:
                    set_btrfs_compression_none(aux_file)
                except (VmError, OSError) as exc:
                    aux_failed.append(f"{aux_file.name} ({exc})")
                else:
                    aux_applied.append(aux_file.name)
            else:
                aux_unverified.append(aux_file.name)

        try:
            aux_st = os.lstat(aux_path)
        except OSError:
            aux_st = None
        aux_is_regular = (
            aux_st is not None and not stat.S_ISLNK(aux_st.st_mode) and stat.S_ISREG(aux_st.st_mode)
        )
        if aux_is_regular:
            _tune_regular_aux(aux_path)

        trimmed_candidate = aux_path.with_name(f"{aux_path.name}.trimmed")
        try:
            trimmed_st = os.lstat(trimmed_candidate)
        except FileNotFoundError:
            trimmed_st = None
            aux_backs_regular = aux_is_regular
            if not aux_backs_regular and aux_st is not None and stat.S_ISLNK(aux_st.st_mode):
                try:
                    aux_target_st = os.stat(aux_path)
                except OSError:
                    aux_target_st = None
                aux_backs_regular = aux_target_st is not None and stat.S_ISREG(
                    aux_target_st.st_mode
                )
            if (
                aux_backs_regular
                and _detect_path_fstype(trimmed_candidate.parent, mounts_path) == "btrfs"
            ):
                trimmed_deferred = trimmed_candidate.name
        except OSError as exc:
            trimmed_st = None
            aux_failed.append(f"{trimmed_candidate.name} ({exc})")

        if trimmed_st is not None:
            ancestor_escaped_reason: str | None = None
            if aux_is_relative:
                try:
                    rel_parent_parts = trimmed_candidate.relative_to(resolved_vm_dir).parent.parts
                    cur_ancestor = resolved_vm_dir
                    for part in rel_parent_parts:
                        cur_ancestor = cur_ancestor / part
                        if not cur_ancestor.resolve(strict=True).is_relative_to(resolved_vm_dir):
                            ancestor_escaped_reason = (
                                "refusing relative trimmed aux path with ancestor escaping "
                                f"VM directory {resolved_vm_dir}"
                            )
                            break
                except (OSError, RuntimeError, ValueError) as exc:
                    ancestor_escaped_reason = f"cannot resolve path: {exc}"

            if ancestor_escaped_reason is not None:
                aux_failed.append(f"{trimmed_candidate.name} ({ancestor_escaped_reason})")
            elif stat.S_ISLNK(trimmed_st.st_mode):
                if aux_is_relative:
                    try:
                        try:
                            resolved_trimmed = trimmed_candidate.resolve(strict=True)
                        except FileNotFoundError:
                            resolved_trimmed = trimmed_candidate.resolve(strict=False)
                    except (OSError, RuntimeError) as exc:
                        aux_failed.append(
                            f"{trimmed_candidate.name} (cannot resolve symlink: {exc})"
                        )
                    else:
                        if (
                            not resolved_trimmed.is_relative_to(resolved_vm_dir)
                            or resolved_trimmed == resolved_vm_dir
                        ):
                            aux_failed.append(
                                f"{trimmed_candidate.name} "
                                f"(refusing relative trimmed aux path escaping VM directory "
                                f"{resolved_vm_dir})"
                            )
            elif stat.S_ISREG(trimmed_st.st_mode):
                if aux_is_relative:
                    escaped_reason: str | None = None
                    resolved_trimmed_reg: Path | None = None
                    try:
                        resolved_trimmed_reg = trimmed_candidate.resolve(strict=True)
                        if (
                            not resolved_trimmed_reg.is_relative_to(resolved_vm_dir)
                            or resolved_trimmed_reg == resolved_vm_dir
                        ):
                            escaped_reason = (
                                f"refusing relative trimmed aux path escaping VM directory "
                                f"{resolved_vm_dir}"
                            )
                    except (OSError, RuntimeError, ValueError) as exc:
                        escaped_reason = f"cannot resolve path: {exc}"

                    if escaped_reason is not None or resolved_trimmed_reg is None:
                        aux_failed.append(
                            f"{trimmed_candidate.name} ({escaped_reason or 'invalid path'})"
                        )
                    else:
                        try:
                            final_st = os.lstat(resolved_trimmed_reg)
                        except OSError as exc:
                            aux_failed.append(f"{trimmed_candidate.name} ({exc})")
                        else:
                            if not stat.S_ISLNK(final_st.st_mode) and stat.S_ISREG(
                                final_st.st_mode
                            ):
                                _tune_regular_aux(resolved_trimmed_reg)
                else:
                    _tune_regular_aux(trimmed_candidate)

        deferred_suffix = (
            f" ({trimmed_deferred} not yet created; rerun after first start)"
            if trimmed_deferred is not None
            else ""
        )

        if aux_failed:
            detail_parts = [f"Failed to set btrfs compression=none on {', '.join(aux_failed)}"]
            if aux_applied:
                detail_parts.append(f"applied: {', '.join(aux_applied)}")
            if aux_optimal:
                detail_parts.append(f"already optimal: {', '.join(aux_optimal)}")
            if aux_unverified:
                detail_parts.append(f"unverified: {', '.join(aux_unverified)}")
            steps.append(
                OptimizeStep(
                    name="btrfs_aux_compression",
                    status="failed",
                    detail="; ".join(detail_parts) + deferred_suffix,
                )
            )
            notes.append(
                "Failed to disable btrfs compression on auxiliary image(s): "
                f"{', '.join(aux_failed)}"
            )
        elif aux_applied:
            detail_parts = [f"Set btrfs compression=none on {', '.join(aux_applied)}"]
            if aux_optimal:
                detail_parts.append(f"already optimal: {', '.join(aux_optimal)}")
            if aux_unverified:
                detail_parts.append(f"unverified: {', '.join(aux_unverified)}")
            steps.append(
                OptimizeStep(
                    name="btrfs_aux_compression",
                    status="applied",
                    detail="; ".join(detail_parts) + deferred_suffix,
                )
            )
        elif aux_optimal and not aux_unverified:
            steps.append(
                OptimizeStep(
                    name="btrfs_aux_compression",
                    status="already_optimal",
                    detail=(
                        f"{', '.join(aux_optimal)} already has btrfs compression=none"
                        + deferred_suffix
                    ),
                )
            )
        elif aux_optimal or aux_unverified:
            detail_parts = []
            if aux_optimal:
                detail_parts.append(f"{', '.join(aux_optimal)} already has btrfs compression=none")
            if aux_unverified:
                detail_parts.append(
                    f"could not query btrfs inode flags on {', '.join(aux_unverified)}"
                )
            steps.append(
                OptimizeStep(
                    name="btrfs_aux_compression",
                    status="skipped",
                    detail="; ".join(detail_parts) + deferred_suffix,
                )
            )
        elif trimmed_deferred is not None:
            steps.append(
                OptimizeStep(
                    name="btrfs_aux_compression",
                    status="skipped",
                    detail=f"{trimmed_deferred} not yet created; rerun after first start",
                )
            )

        if trimmed_deferred is not None:
            notes.append(
                f"{trimmed_deferred} does not exist yet; run 'simbox vm optimize {clean_name}' "
                "after first start to apply btrfs compression=none once created."
            )

    # Step 2: Optional btrfs defragmentation (stopped only).
    if defrag:
        if disk_path is None or not os.path.lexists(disk_path):
            raise VmError(f"Cannot defragment: disk image not found for VM {clean_name!r}")
        with vm_lifecycle_lock(vm_dir, action=f"defragment VM {clean_name!r}"):
            if resolve_live_vm_pid(vm_dir, proc_root=proc_root) is not None:
                raise VmError(
                    f"Refusing to defragment {disk_path.name}: VM {clean_name!r} is running",
                    hint=(
                        f"Stop the VM first ('simbox vm stop {clean_name}') "
                        "before running --defrag."
                    ),
                )
            _defrag_btrfs_disk(vm_dir, clean_name, disk_path, fstype)
        steps.append(
            OptimizeStep(
                name="btrfs_defrag",
                status="applied",
                detail=f"Defragmented {disk_path.name} on btrfs",
            )
        )

    # Step 3: Stopped-VM reims-ctl settings + x86_64 CPUID flags.
    if running or live_only:
        reason = "VM is running" if running else "--live-only requested"
        steps.append(
            OptimizeStep(
                name="vm_settings",
                status="skipped",
                detail=f"Skipped offline reims-ctl settings ({reason})",
            )
        )
        steps.append(
            OptimizeStep(
                name="cpuid_flags",
                status="skipped",
                detail=(
                    f"Skipped offline vm.toml CPUID flag tuning ({reason})"
                    if profile == "q35-x86_64"
                    else f"x86_64 CPUID flags do not apply to profile {profile!r}"
                ),
            )
        )
        steps.append(
            OptimizeStep(
                name="jemalloc",
                status="skipped",
                detail=f"Skipped offline vm.toml jemalloc allocator tuning ({reason})",
            )
        )
        steps.append(
            OptimizeStep(
                name="legacy_hda",
                status="skipped",
                detail=(
                    f"Skipped offline vm.toml legacy HDA tuning ({reason})"
                    if profile == "q35-x86_64"
                    else f"Legacy HDA opt-out only applies to q35-x86_64 VMs (profile={profile!r})"
                ),
            )
        )
        if running:
            if profile == "q35-x86_64":
                notes.append(
                    f"Run 'simbox vm optimize {clean_name}' while stopped to apply offline "
                    "log-level, shader-cache, jemalloc, legacy HDA, and CPUID tuning."
                )
            else:
                notes.append(
                    f"Run 'simbox vm optimize {clean_name}' while stopped to apply offline "
                    "log-level, shader-cache, and jemalloc tuning."
                )
    else:
        req_log_level = (
            OPTIMAL_REIMS_VGPU_LOG_LEVEL
            if (tune_log_level and cur_log_level != OPTIMAL_REIMS_VGPU_LOG_LEVEL)
            else None
        )
        req_env: dict[str, str] | None = None
        if shader_cache:
            env_updates: dict[str, str] = {}
            if cur_shader_cache != RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE:
                env_updates["MESA_SHADER_CACHE_MAX_SIZE"] = RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE
            if "nvidia" in detect_host_gpu_vendors():
                if extra_env_tbl.get("__GL_SHADER_DISK_CACHE") != "1":
                    env_updates["__GL_SHADER_DISK_CACHE"] = "1"
                if (
                    extra_env_tbl.get("__GL_SHADER_DISK_CACHE_SIZE")
                    != RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE
                ):
                    env_updates["__GL_SHADER_DISK_CACHE_SIZE"] = (
                        RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE
                    )
            if env_updates:
                req_env = env_updates

        if any(x is not None for x in (cpus, memory_gb, disk_controller, req_log_level, req_env)):
            vm_manager.set_vm_options(
                clean_name,
                cpus=cpus,
                memory_gb=memory_gb,
                disk_controller=disk_controller,
                log_level=req_log_level,
                env_vars=req_env,
            )
            applied_parts: list[str] = []
            if cpus is not None:
                applied_parts.append(f"cpus={cpus}")
            if memory_gb is not None:
                applied_parts.append(f"memory={memory_gb}G")
            if disk_controller is not None:
                applied_parts.append(f"disk_controller={disk_controller}")
            if req_log_level is not None:
                applied_parts.append("log_level=optimal")
            if req_env is not None:
                applied_parts.extend(f"{k}={v}" for k, v in req_env.items())
            steps.append(
                OptimizeStep(
                    name="vm_settings",
                    status="applied",
                    detail="Applied " + ", ".join(applied_parts),
                )
            )
        elif not tune_log_level and not shader_cache:
            steps.append(
                OptimizeStep(
                    name="vm_settings",
                    status="skipped",
                    detail="No reims-ctl settings requested",
                )
            )
        else:
            optimal_parts: list[str] = []
            if tune_log_level:
                optimal_parts.append("log level")
            if shader_cache:
                optimal_parts.append("shader cache environment")
            detail_subject = " and ".join(optimal_parts).capitalize()
            steps.append(
                OptimizeStep(
                    name="vm_settings",
                    status="already_optimal",
                    detail=f"{detail_subject} already optimal",
                )
            )

        if not cpuid:
            steps.append(
                OptimizeStep(
                    name="cpuid_flags",
                    status="skipped",
                    detail="Disabled via --no-cpuid",
                )
            )
        elif profile != "q35-x86_64":
            steps.append(
                OptimizeStep(
                    name="cpuid_flags",
                    status="skipped",
                    detail=f"x86_64 CPUID flags do not apply to profile {profile!r}",
                )
            )
        elif not isinstance(doc.get("q35"), dict):
            steps.append(
                OptimizeStep(
                    name="cpuid_flags",
                    status="skipped",
                    detail="No [q35] table found in vm.toml",
                )
            )
        else:
            host_flags = read_host_cpuinfo_flags(cpuinfo_path)
            candidates = [
                qemu_flag
                for host_feat, qemu_flag in SAFE_X86_EXTRA_CPU_FLAGS
                if host_feat in host_flags
            ]
            if not candidates:
                steps.append(
                    OptimizeStep(
                        name="cpuid_flags",
                        status="skipped",
                        detail="Host CPU does not advertise additional safe x86_64 flags",
                    )
                )
            else:
                changed, added = update_vm_toml_cpu_flags(vm_dir, candidates)
                if changed:
                    steps.append(
                        OptimizeStep(
                            name="cpuid_flags",
                            status="applied",
                            detail=f"Added safe CPUID flags: {', '.join(added)}",
                        )
                    )
                else:
                    steps.append(
                        OptimizeStep(
                            name="cpuid_flags",
                            status="already_optimal",
                            detail="All host-supported safe x86_64 CPUID flags already present",
                        )
                    )

        # Step 3b & 3c: Host jemalloc LD_PRELOAD + Legacy HDA opt-out batched under
        # vm_lifecycle_lock so concurrent start/optimize operations cannot race on vm.toml.
        jemalloc_path = detect_host_jemalloc() if enable_jemalloc else None
        need_extra_env_lock = (enable_jemalloc and jemalloc_path is not None) or (
            disable_legacy_hda and profile == "q35-x86_64"
        )
        extra_env_lock_ctx = (
            vm_lifecycle_lock(vm_dir, action=f"update [extra_env] for VM {clean_name!r}")
            if need_extra_env_lock
            else contextlib.nullcontext()
        )
        with extra_env_lock_ctx:
            # Refresh [extra_env] after potential vm_manager.set_vm_options mutations.
            cur_extra_env = extra_env_tbl
            try:
                fresh_toml = _read_bounded_regular_bytes(toml_path, _MAX_TOML_BYTES).decode("utf-8")
                fresh_doc = tomllib.loads(fresh_toml)
                if isinstance(fresh_doc.get("extra_env"), dict):
                    cur_extra_env = fresh_doc["extra_env"]
            except (
                OSError,
                tomllib.TOMLDecodeError,
                UnicodeDecodeError,
                ValueError,
                RecursionError,
            ):
                pass

            batched_extra_env: dict[str, str] = {}
            pending_env_steps: list[OptimizeStep] = []

            if not enable_jemalloc:
                pending_env_steps.append(
                    OptimizeStep(
                        name="jemalloc",
                        status="skipped",
                        detail="Disabled via --no-jemalloc",
                    )
                )
            elif jemalloc_path is None:
                pending_env_steps.append(
                    OptimizeStep(
                        name="jemalloc",
                        status="skipped",
                        detail="Host libjemalloc.so.2 not found in trusted system library paths",
                    )
                )
            else:
                jemalloc_str = str(jemalloc_path)
                cur_ld_preload = cur_extra_env.get("LD_PRELOAD")
                if cur_ld_preload == jemalloc_str:
                    pending_env_steps.append(
                        OptimizeStep(
                            name="jemalloc",
                            status="already_optimal",
                            detail=f"LD_PRELOAD already set to {jemalloc_str}",
                        )
                    )
                elif cur_ld_preload is not None and not _is_jemalloc_preload(cur_ld_preload):
                    pending_env_steps.append(
                        OptimizeStep(
                            name="jemalloc",
                            status="skipped",
                            detail=(
                                f"Preserved existing non-jemalloc LD_PRELOAD={cur_ld_preload!r}"
                            ),
                        )
                    )
                else:
                    batched_extra_env["LD_PRELOAD"] = jemalloc_str
                    pending_env_steps.append(
                        OptimizeStep(
                            name="jemalloc",
                            status="applied",
                            detail=f"Set LD_PRELOAD={jemalloc_str} in [extra_env]",
                        )
                    )

            if not disable_legacy_hda:
                pending_env_steps.append(
                    OptimizeStep(
                        name="legacy_hda",
                        status="skipped",
                        detail="Preserved via --keep-legacy-hda",
                    )
                )
            elif profile != "q35-x86_64":
                pending_env_steps.append(
                    OptimizeStep(
                        name="legacy_hda",
                        status="skipped",
                        detail=(
                            f"Legacy HDA opt-out only applies to q35-x86_64 VMs "
                            f"(profile={profile!r})"
                        ),
                    )
                )
            elif cur_extra_env.get("REIMS_NO_LEGACY_HDA") == "1":
                pending_env_steps.append(
                    OptimizeStep(
                        name="legacy_hda",
                        status="already_optimal",
                        detail="REIMS_NO_LEGACY_HDA=1 already set (virtio-sound-pci active)",
                    )
                )
            else:
                batched_extra_env["REIMS_NO_LEGACY_HDA"] = "1"
                pending_env_steps.append(
                    OptimizeStep(
                        name="legacy_hda",
                        status="applied",
                        detail=(
                            "Set REIMS_NO_LEGACY_HDA=1 in [extra_env] (virtio-sound-pci preserved)"
                        ),
                    )
                )

            if batched_extra_env:
                update_vm_toml_extra_env(vm_dir, batched_extra_env, _locked=True)

            steps.extend(pending_env_steps)

    # Step 4: Live 1:1 physical-core vCPU pinning.
    if running and pin:
        pin_result = pin_vm_threads(
            vm_manager,
            clean_name,
            sysfs_cpu_root=sysfs_cpu_root,
            proc_root=proc_root,
        )
        steps.append(
            OptimizeStep(
                name="vcpu_pinning",
                status="applied",
                detail=(
                    f"Pinned {len(pin_result.vcpu_pin_map)} vCPU(s) 1:1 and "
                    f"{pin_result.other_threads_pinned} helper thread(s) to CPUs "
                    f"{list(pin_result.io_cpus)}"
                ),
            )
        )
    elif not pin:
        steps.append(
            OptimizeStep(
                name="vcpu_pinning",
                status="skipped",
                detail="Disabled via --no-pin",
            )
        )
    else:
        steps.append(
            OptimizeStep(
                name="vcpu_pinning",
                status="skipped",
                detail=(
                    f"VM is stopped (use 'simbox vm start {clean_name} --pin' or "
                    f"'simbox vm pin {clean_name}' when running)"
                ),
            )
        )

    # Step 5: Optional guest macOS + iOS Simulator lossless optimization.
    if guest:
        assert ssh_config is not None
        script_args: list[str] = []
        if minimal_ui:
            script_args.append("--minimal-ui")
        if not sim_tune:
            script_args.append("--no-sim-tune")
        bridge = IphoneBridge(GuestSshClient(ssh_config))
        with _resolve_debloat_script(vm_manager) as script_path:
            guest_out = bridge.run_guest_script(script_path, args=script_args)
        guest_status, summary_line = _parse_guest_optimize_summary(guest_out)
        steps.append(
            OptimizeStep(
                name="guest_optimize",
                status=guest_status,
                detail=summary_line,
            )
        )

    # Advisory note for ARM64 TCG vCPU over-allocation on non-ARM64 hosts.
    host_arch = platform.machine().lower()
    if profile == "vmapple-arm64" and host_arch not in {"aarch64", "arm64"}:
        if cpus is not None:
            effective_cpus: int | None = cpus
        else:
            raw_cpus = doc.get("cpus")
            effective_cpus = (
                raw_cpus if (isinstance(raw_cpus, int) and not isinstance(raw_cpus, bool)) else None
            )
        if effective_cpus is not None:
            arch_label = host_arch or "non-arm64"
            if effective_cpus <= 0 or effective_cpus > MAX_VM_CPUS:
                notes.append(
                    f"ARM64 TCG on {arch_label} has an out-of-range vCPU count in vm.toml "
                    f"(valid range 1..{MAX_VM_CPUS}; run "
                    f"'simbox vm optimize {clean_name} --cpus 4' while stopped)."
                )
            elif effective_cpus > 4:
                notes.append(
                    f"ARM64 TCG on {arch_label} is configured with {effective_cpus} vCPUs; "
                    ">4 vCPUs causes host APU all-core downclocking and MTTCG contention "
                    f"(run 'simbox vm optimize {clean_name} --cpus 4' while stopped)."
                )

    return OptimizeReport(
        vm_name=clean_name,
        vm_dir=vm_dir,
        profile=profile,
        running=running,
        steps=tuple(steps),
        pin_result=pin_result,
        notes=tuple(notes),
    )
