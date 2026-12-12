"""Shared library (`ldd` / `ldconfig`) and SPICE OpenSSL compatibility checks."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

from simbox.engine.models import LibCheckResult
from simbox.paths import (
    SimboxPaths,
    find_engine_tool,
    find_qemu_binary,
    find_reims_ctl,
)

_LDD_MISSING_RE = re.compile(r"^\s*([^\s=>]+)\s*=>\s*not found\b")
_LDCONFIG_LEFT_RE = re.compile(r"^\s*([^\s(]+)\s*\(([^)]*)\)\s*$")
_MACHINE_ABI_QUALIFIER: dict[str, str] = {
    "x86_64": "x86-64",
    "amd64": "x86-64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}
_LDCONFIG_FALLBACK_PATHS: tuple[Path, ...] = (
    Path("/sbin/ldconfig"),
    Path("/usr/sbin/ldconfig"),
)
_SPICE_LIB_CANDIDATES: tuple[Path, ...] = (
    Path("/usr/lib64/libspice-server.so"),
    Path("/usr/lib64/libspice-server.so.1"),
    Path("/usr/lib/x86_64-linux-gnu/libspice-server.so.1"),
    Path("/usr/lib/x86_64-linux-gnu/libspice-server.so"),
    Path("/usr/lib/aarch64-linux-gnu/libspice-server.so.1"),
    Path("/usr/lib/aarch64-linux-gnu/libspice-server.so"),
    Path("/usr/lib/libspice-server.so"),
    Path("/usr/lib/libspice-server.so.1"),
)


def parse_ldd_missing(output: str) -> list[str]:
    """Extract missing shared library sonames (`libfoo.so.X => not found`) from `ldd` output."""
    missing: list[str] = []
    seen: set[str] = set()
    for line in output.splitlines():
        match = _LDD_MISSING_RE.match(line)
        if match:
            lib = match.group(1)
            if lib not in seen:
                seen.add(lib)
                missing.append(lib)
    return missing


def detect_spice_openssl_mismatch(ldd_output: str) -> bool:
    """Return True if `ldd` output for libspice-server reports missing OpenSSL/transitive libs."""
    if not isinstance(ldd_output, str) or not ldd_output:
        return False
    missing = parse_ldd_missing(ldd_output)
    return bool(missing)


def _parse_ldconfig_spice_path(output: str, *, machine: str | None = None) -> Path | None:
    """Resolve native 64-bit libspice-server.so path from `ldconfig -p` output."""
    arch = (machine if machine is not None else platform.machine()).strip().lower()
    required_abi = _MACHINE_ABI_QUALIFIER.get(arch)

    for line in output.splitlines():
        if "=>" not in line:
            continue
        left, right = line.split("=>", 1)
        lib_path = right.strip()
        if not lib_path or "/lib32/" in lib_path or "/i386-linux-gnu/" in lib_path:
            continue

        match = _LDCONFIG_LEFT_RE.match(left)
        if not match:
            continue
        soname = match.group(1)
        if soname != "libspice-server.so" and not soname.startswith("libspice-server.so."):
            continue
        abi_tokens = {token.strip().lower() for token in match.group(2).split(",")}
        if required_abi is not None and required_abi not in abi_tokens:
            continue
        return Path(lib_path)
    return None


def _find_spice_library() -> Path | None:
    ldconfig_bin = shutil.which("ldconfig")
    if ldconfig_bin is None:
        for fallback in _LDCONFIG_FALLBACK_PATHS:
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
                resolved = _parse_ldconfig_spice_path(proc.stdout)
                if resolved is not None:
                    try:
                        if resolved.is_file():
                            return resolved
                    except OSError:
                        pass
        except (OSError, subprocess.TimeoutExpired):
            pass

    for candidate in _SPICE_LIB_CANDIDATES:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def should_disable_spice_for_source_build() -> bool:
    """Probe host libspice-server.so with `LC_ALL=C ldd` for missing transitive libraries."""
    ldd_bin = shutil.which("ldd")
    if ldd_bin is None:
        return False

    target = _find_spice_library()
    if target is None:
        return False

    try:
        proc = subprocess.run(
            [ldd_bin, "--", str(target)],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False

    if proc.returncode != 0:
        return False
    return detect_spice_openssl_mismatch(f"{proc.stdout}\n{proc.stderr}")


def check_engine_libs(paths: SimboxPaths) -> list[LibCheckResult]:
    """Run `ldd` on discovered engine binaries and report any missing shared libraries."""
    targets: list[tuple[str, Path | None]] = [
        ("reims-ctl", find_reims_ctl(paths)),
        ("qemu-system-x86_64", find_qemu_binary("x86_64", paths)),
        ("qemu-system-aarch64", find_qemu_binary("aarch64", paths)),
        ("reims-vgpu-compile", find_engine_tool("reims-vgpu-compile", paths)),
    ]

    ldd_bin = shutil.which("ldd")
    ldd_env = {**os.environ, "LC_ALL": "C"}
    results: list[LibCheckResult] = []
    for name, binary_path in targets:
        if binary_path is None:
            results.append(LibCheckResult(binary_name=name, binary_path=None, present=False))
            continue
        if ldd_bin is None:
            results.append(
                LibCheckResult(
                    binary_name=name,
                    binary_path=binary_path,
                    present=True,
                    error="ldd binary not found in PATH",
                )
            )
            continue

        try:
            proc = subprocess.run(
                [ldd_bin, str(binary_path)],
                capture_output=True,
                text=True,
                env=ldd_env,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            results.append(
                LibCheckResult(
                    binary_name=name,
                    binary_path=binary_path,
                    present=True,
                    error=str(exc),
                )
            )
            continue

        combined = f"{proc.stdout}\n{proc.stderr}"
        missing = tuple(parse_ldd_missing(combined))
        # Static executables make ldd exit 1 with "not a dynamic executable" — treat as clean.
        if (
            proc.returncode != 0
            and "not a dynamic executable" not in combined.lower()
            and not missing
        ):
            err_msg = (
                proc.stderr.strip() or proc.stdout.strip() or f"ldd exited with {proc.returncode}"
            )
            results.append(
                LibCheckResult(
                    binary_name=name,
                    binary_path=binary_path,
                    present=True,
                    missing_libs=missing,
                    error=err_msg,
                )
            )
        else:
            results.append(
                LibCheckResult(
                    binary_name=name,
                    binary_path=binary_path,
                    present=True,
                    missing_libs=missing,
                )
            )
    return results
