"""Host GPU vendor probing, CPU flags, and strict ELF64 trusted libjemalloc detection."""

from __future__ import annotations

import contextlib
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from simbox.core.fs import read_bounded_proc_bytes
from simbox.core.validate import has_control_chars, read_exact_fd

_SYS_PCI_DEVICES_ROOT = Path("/sys/bus/pci/devices")
_PCI_DISPLAY_CLASS_PREFIX = "0x03"
_PCI_VENDOR_MAP: dict[str, str] = {
    "0x10de": "nvidia",
    "0x1002": "amd",
    "0x8086": "intel",
}
_MAX_SYSFS_BYTES = 64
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
_read_bounded_proc_bytes = read_bounded_proc_bytes
_has_control_chars = has_control_chars
_read_exact_fd = read_exact_fd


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


is_jemalloc_preload = _is_jemalloc_preload
