from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import logging
import math
import os
import platform
import re
import secrets
import shlex
import shutil
import stat
import statistics
import struct
import subprocess
import tempfile
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox._png import validate_png_file_with_identity
from simbox.errors import (
    DiskSpaceError,
    EngineInstallError,
    HostCheckError,
    IphoneBridgeError,
    SimboxError,
    SubprocessError,
)
from simbox.paths import (
    SIMBOX_X86SIM_BIN_ENV,
    SimboxPaths,
    _fsync_dir,
    atomic_write_json,
    find_x86sim_binary,
    xdg_data_home,
)

if TYPE_CHECKING:
    from simbox.iphone import GuestSshClient

logger = logging.getLogger(__name__)

X86SIM_RELEASES_API = "https://api.github.com/repos/x86sim/x86sim/releases"
DEFAULT_X86SIM_TIMEOUT = 30.0
DEFAULT_X86SIM_FETCH_TIMEOUT = 3600.0
DEFAULT_X86SIM_BOOT_TIMEOUT = 180.0
DEFAULT_X86SIM_MIN_RUNTIME_FREE_GB = 45.0
MIN_X86SIM_INSTALL_FREE_BYTES = 1 * 1024 * 1024 * 1024  # 1 GiB
MAX_X86SIM_APPIMAGE_BYTES = 1024 * 1024 * 1024  # 1 GiB
MAX_XCODE_PKG_BYTES = 512 * 1024 * 1024  # 512 MiB
MAX_USDZ_BYTES = 256 * 1024 * 1024  # 256 MiB
MAX_BENCHMARK_SAMPLES = 100
_MAX_OUTPUT_CHARS = 2 * 1024 * 1024  # 2 MiB text cap
_MAX_MANIFEST_BYTES = 256 * 1024  # 256 KiB
_DEV_FUSE = Path("/dev/fuse")
_DEV_UDMABUF = Path("/dev/udmabuf")
_ELF_MAGIC = b"\x7fELF"
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_EV_CURRENT = 1
_ET_EXEC = 2
_ET_DYN = 3
_EM_X86_64 = 62
_ELF64_EHDR_SIZE = 64
_ELF64_PHDR_MIN_SIZE = 56
_ELF64_SHDR_MIN_SIZE = 64
_MAX_RELEASE_PAGES = 5
_MAX_TIMEOUT_SECONDS = 86_400.0
_MAX_MIN_FREE_GB = 1_000_000.0
_SAFE_INT_FORMAT_BITS = 14_000
_LIBFUSE2_FALLBACK_PATHS: tuple[Path, ...] = (
    Path("/usr/lib64/libfuse.so.2"),
    Path("/usr/lib/x86_64-linux-gnu/libfuse.so.2"),
    Path("/lib/x86_64-linux-gnu/libfuse.so.2"),
    Path("/lib64/libfuse.so.2"),
    Path("/usr/lib/libfuse.so.2"),
)
_LDCONFIG_FALLBACK_PATHS: tuple[Path, ...] = (
    Path("/sbin/ldconfig"),
    Path("/usr/sbin/ldconfig"),
)

_VALID_RUNTIME_PLATFORMS: frozenset[str] = frozenset(
    {"ios", "tvos", "watchos", "xros", "visionos", "all"}
)
_RUNTIME_PLATFORM_CLI_MAP: dict[str, str] = {
    "ios": "ios",
    "tvos": "tvos",
    "watchos": "watchos",
    "xros": "xros",
    "visionos": "xros",
    "all": "all",
}
_VALID_CHECK_LEVELS: frozenset[str] = frozenset({"ok", "warn", "fail"})
_VALID_GPU_TYPES: frozenset[str] = frozenset({"integrated", "discrete", "virtual", "cpu", "other"})
_VALID_SIZE_UNITS: frozenset[str] = frozenset({"GB", "MB", "GiB", "MiB"})
_POSTURE_TO_DEGREES: dict[str, float] = {
    "folded": 0.0,
    "closed": 0.0,
    "half-portrait": 90.0,
    "half-landscape": 90.0,
    "unfolded": 180.0,
    "open": 180.0,
}

# Strictly bounded single-token validators (no overlapping quantifiers; O(N) guaranteed).
_ASCII_UINT_RE = re.compile(r"^[0-9]{1,9}\Z")
_ASCII_FLOAT_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?\Z")
_DEVICE_ID_RE = re.compile(r"^[A-Za-z]+[0-9]+,[0-9]+\Z")
_RESOLUTION_RE = re.compile(r"^[1-9][0-9]{1,4}x[1-9][0-9]{1,4}\Z")
_SCALE_RE = re.compile(r"^@([1-9][0-9]?)x\Z")
_BUILD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}\Z")
_DEVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")
_URL_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s\x00-\x1f\x7f]+\Z")
_GPU_SELECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:,\-/ ()]{0,127}\Z")
_FPS_NUMBER_RE = re.compile(r"\b([0-9]+(?:\.[0-9]+)?)\s*fps\b", re.IGNORECASE)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _safe_int_repr(value: object) -> str:
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value.bit_length() > _SAFE_INT_FORMAT_BITS
    ):
        return "<oversized integer>"
    return repr(value)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _strict_json_loads(raw_json: str) -> Any:
    return json.loads(raw_json, parse_constant=_reject_json_constant)


def _validate_timeout(
    timeout: float,
    *,
    label: str = "timeout",
    max_value: float = _MAX_TIMEOUT_SECONDS,
) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise HostCheckError(f"{label} must be a finite number > 0, got {type(timeout).__name__}")
    try:
        numeric = float(timeout)
    except OverflowError as exc:
        raise HostCheckError(f"{label} is too large to represent as a finite float") from exc
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise HostCheckError(f"{label} must be a finite number > 0, got {numeric!r}")
    if numeric > max_value:
        raise HostCheckError(f"{label} must be <= {max_value:g}, got {numeric!r}")
    return numeric


def _validate_non_neg_int(value: int, *, label: str, max_value: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise HostCheckError(f"{label} must be a non-negative integer, got {_safe_int_repr(value)}")
    if max_value is not None and value > max_value:
        raise HostCheckError(f"{label} must be <= {max_value}, got {_safe_int_repr(value)}")
    return value


def _validate_path(path: Path | str, label: str) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw or "\r" in raw or "\n" in raw or _has_control_chars(raw):
        raise HostCheckError(f"Invalid {label} path: {raw!r}")
    try:
        return Path(raw).expanduser()
    except (RuntimeError, OSError) as exc:
        raise HostCheckError(f"Failed to expand {label} path {raw!r}: {exc}") from exc


def _validate_device_name(name: str) -> str:
    if not isinstance(name, str) or not _DEVICE_NAME_RE.match(name):
        raise IphoneBridgeError(
            f"Invalid native simulator device name: {name!r}",
            hint="Use 1-64 ASCII alphanumeric characters, dots, underscores, or hyphens.",
        )
    return name


def _validate_model_name(model: str) -> str:
    if (
        not isinstance(model, str)
        or not model.strip()
        or model.strip().startswith("-")
        or _has_control_chars(model)
        or len(model) > 128
    ):
        raise IphoneBridgeError(
            f"Invalid simulator device model: {model!r}",
            hint="Run 'simbox native models' to see supported models (e.g. 'iPhone 18 Pro').",
        )
    return model.strip()


def _validate_build_id(build: str) -> str:
    if not isinstance(build, str) or not _BUILD_ID_RE.match(build):
        raise IphoneBridgeError(
            f"Invalid Apple runtime build identifier: {build!r}",
            hint="Run 'simbox native runtime list ios' to list valid builds (e.g. 24B8117).",
        )
    return build


def _validate_bundle_id(bundle_id: str) -> str:
    if not isinstance(bundle_id, str) or not _BUNDLE_ID_RE.match(bundle_id):
        raise IphoneBridgeError(
            f"Invalid bundle identifier: {bundle_id!r}",
            hint="Pass a valid bundle ID such as com.apple.mobilesafari.",
        )
    return bundle_id


def _validate_url(url: str) -> str:
    if not isinstance(url, str) or not _URL_SCHEME_RE.match(url):
        raise IphoneBridgeError(
            f"Invalid URL or deep link: {url!r}",
            hint="Pass a valid URL with scheme (e.g. https://example.com or exp://...).",
        )
    return url


def _validate_gpu_selector(selector: str) -> str:
    if (
        not isinstance(selector, str)
        or not selector.strip()
        or selector.strip().startswith("-")
        or _has_control_chars(selector)
        or not _GPU_SELECTOR_RE.match(selector.strip())
    ):
        raise HostCheckError(
            f"Invalid GPU selector: {selector!r}",
            hint="Use 'auto', 'cpu', a vendor/name ('amd', 'nvidia', 'intel'), or a GPU id.",
        )
    return selector.strip()


def _coerce_non_neg_int(value: object, *, default: int | None = None) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return default
    return value


def _coerce_finite_float(value: object, *, default: float | None = None) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    try:
        numeric = float(value)
    except OverflowError:
        return default
    return numeric if math.isfinite(numeric) else default


def classify_gpu_vendor(pci: str = "", name: str = "", driver: str = "", gpu_type: str = "") -> str:
    """Classify a Vulkan GPU vendor/type cleanly across Intel, AMD, NVIDIA, Virtual, and CPU."""
    if gpu_type == "cpu":
        return "cpu"
    if gpu_type == "virtual":
        return "virtual"
    pci_norm = pci.strip().lower()
    if "," in pci_norm:
        pci_norm = pci_norm.rsplit(",", 1)[-1].strip()
    vendor_id = pci_norm.split(":", 1)[0] if ":" in pci_norm else ""
    if vendor_id == "10de":
        return "nvidia"
    if vendor_id == "1002":
        return "amd"
    if vendor_id == "8086":
        return "intel"

    combined = f"{name} {driver}".lower()
    if any(tok in combined for tok in ("llvmpipe", "lavapipe", "swiftshader")):
        return "cpu"
    if any(tok in combined for tok in ("nvidia", "geforce", "rtx", "quadro", "nvk")):
        return "nvidia"
    if any(tok in combined for tok in ("amd", "radeon", "radv")):
        return "amd"
    if any(tok in combined for tok in ("intel", "anv", "iris", "arc ")):
        return "intel"
    return "other"


def describe_gpu_transport(vendor: str, *, udmabuf_shared: bool = False) -> str:
    """Return a concise vendor-accurate GPU buffer sharing description for open-source hosts."""
    if vendor == "nvidia":
        return "VK_EXT_external_memory_host (direct zero-copy; /dev/udmabuf not required)"
    if vendor == "amd":
        if udmabuf_shared:
            return "VK_EXT_external_memory_dma_buf via /dev/udmabuf (zero-copy)"
        return "mirrored copy fallback (enable /dev/udmabuf rw access for zero-copy on AMD RADV)"
    if vendor == "intel":
        if udmabuf_shared:
            return "Intel ANV Vulkan (zero-copy via host-pointer / /dev/udmabuf)"
        return "Intel ANV Vulkan (direct host-pointer or mirrored fallback)"
    if vendor == "cpu":
        return "lavapipe software Vulkan (CPU rendering — works without hardware GPU)"
    if vendor == "virtual":
        return "virtualized Vulkan GPU"
    return "Vulkan GPU"


def _has_libfuse2() -> bool:
    """Return True if native 64-bit libfuse.so.2 is available for type-2 AppImage mounts."""
    arch = platform.machine().lower()
    abi_marker = "x86-64" if arch in {"x86_64", "amd64"} else "aarch64"
    ldconfig_bin = shutil.which("ldconfig")
    if ldconfig_bin is None:
        for candidate in _LDCONFIG_FALLBACK_PATHS:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                ldconfig_bin = str(candidate)
                break
    if ldconfig_bin is not None:
        env = dict(os.environ)
        env["LC_ALL"] = "C"
        try:
            proc = subprocess.run(
                [ldconfig_bin, "-p"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5.0,
                env=env,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("libfuse.so.2 ") and abi_marker in stripped:
                        return True
        except (OSError, subprocess.SubprocessError):
            pass
    for lib_path in _LIBFUSE2_FALLBACK_PATHS:
        try:
            if lib_path.is_file():
                return True
        except OSError:
            continue
    return False


def has_usable_fuse() -> bool:
    """Return True if /dev/fuse is R/W AND native libfuse.so.2 is available for AppImages."""
    try:
        st = os.stat(_DEV_FUSE)
    except OSError:
        return False
    if not (stat.S_ISCHR(st.st_mode) and os.access(_DEV_FUSE, os.R_OK | os.W_OK)):
        return False
    return _has_libfuse2()


def has_usable_udmabuf() -> bool:
    """Return True if /dev/udmabuf exists and is readable/writable by the current user."""
    try:
        st = os.stat(_DEV_UDMABUF)
    except OSError:
        return False
    return stat.S_ISCHR(st.st_mode) and os.access(_DEV_UDMABUF, os.R_OK | os.W_OK)


def check_x86sim_host_supported() -> tuple[bool, str, str]:
    """Check whether the current OS and CPU architecture support the Linux-native x86sim backend."""
    sys_name = platform.system()
    arch = platform.machine().lower()
    if sys_name != "Linux":
        return (
            False,
            f"Unsupported OS {sys_name!r}: x86sim runs on x86-64 Linux hosts only",
            "Run simbox native on an x86-64 Linux host (Intel or AMD CPU).",
        )
    if arch in {"aarch64", "arm64"}:
        return (
            False,
            f"Host architecture {arch!r} is ARM64 (x86sim AppImage targets x86_64)",
            "On ARM64 Linux hosts, use 'simbox engine install' and the 'macos27-arm64' profile "
            "under native KVM for near-native ARM64 speed.",
        )
    if arch not in {"x86_64", "amd64"}:
        return (
            False,
            f"Unsupported host architecture {arch!r} (x86_64 required for x86sim)",
            "x86sim supports 64-bit Intel and AMD (x86_64) Linux systems.",
        )
    return (True, f"Linux {arch}", "")


@dataclass(frozen=True)
class X86SimCheckItem:
    """Single host readiness item emitted by `x86sim check --json`."""

    name: str
    level: str
    detail: str
    fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "level": self.level,
            "detail": self.detail,
        }
        if self.fix:
            out["fix"] = self.fix
        return out


@dataclass(frozen=True)
class X86SimGpu:
    """Vulkan GPU entry discovered by `x86sim gpu --json` or `x86sim gpu list`."""

    index: int
    gpu_type: str
    name: str
    is_auto: bool = False
    device_id: str = ""
    driver: str = ""
    usable: bool = True
    uuid: str = ""
    pci: str = ""

    @property
    def vendor(self) -> str:
        return classify_gpu_vendor(
            pci=self.pci or self.device_id,
            name=self.name,
            driver=self.driver,
            gpu_type=self.gpu_type,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "gpu_type": self.gpu_type,
            "name": self.name,
            "vendor": self.vendor,
            "is_auto": self.is_auto,
            "usable": self.usable,
            "device_id": self.device_id,
            "uuid": self.uuid,
            "pci": self.pci,
            "driver": self.driver,
        }


@dataclass(frozen=True)
class X86SimGpuReport:
    """Structured Vulkan GPU selection and host GPU inventory report."""

    gpus: tuple[X86SimGpu, ...]
    phone: str | None = None
    configured_gpu: str | None = None
    configured_label: str | None = None
    renders_on: str | None = None
    running: bool = False
    changed: bool = False
    needs_restart: bool = False
    cpu_missing: str | None = None

    @property
    def auto_gpu(self) -> X86SimGpu | None:
        return next((gpu for gpu in self.gpus if gpu.is_auto), None)

    def to_dict(self) -> dict[str, Any]:
        auto = self.auto_gpu
        return {
            "phone": self.phone,
            "gpu": self.configured_gpu,
            "gpu_label": self.configured_label,
            "renders_on": self.renders_on,
            "running": self.running,
            "changed": self.changed,
            "needs_restart": self.needs_restart,
            "cpu_missing": self.cpu_missing,
            "auto_vendor": auto.vendor if auto else None,
            "gpus": [gpu.to_dict() for gpu in self.gpus],
        }


@dataclass(frozen=True)
class X86SimDeviceModel:
    """Simulator device model advertised by `x86sim device models`."""

    name: str
    identifier: str
    resolution: str
    scale: int
    platform: str = "iOS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "identifier": self.identifier,
            "resolution": self.resolution,
            "scale": self.scale,
            "platform": self.platform,
        }


@dataclass(frozen=True)
class X86SimRuntime:
    """Apple Simulator runtime catalog entry returned by `x86sim runtime list`."""

    build: str
    name: str
    size_gb: float
    version: str = ""
    platform: str = "ios"
    beta: bool = False
    alt_of: str = ""
    downloaded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "build": self.build,
            "name": self.name,
            "size_gb": self.size_gb,
            "version": self.version,
            "platform": self.platform,
            "beta": self.beta,
            "alt_of": self.alt_of,
            "downloaded": self.downloaded,
        }


@dataclass(frozen=True)
class X86SimDevice:
    """Single Linux-native iOS Simulator device reported by `x86sim device list --json`."""

    id: str
    name: str
    model: str
    os_version: str
    installed: bool
    state: str
    home: bool
    responsive: bool | None
    hung: bool
    memory_mb: float
    gpu_memory_mb: float
    cpu_pct: float
    processes: int
    uptime_ms: int
    path: str
    gpu_name: str | None = None
    gpu_buffers: str | None = None
    hung_reason: str | None = None
    unavailable: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "model": self.model,
            "os": self.os_version,
            "installed": self.installed,
            "state": self.state,
            "home": self.home,
            "responsive": self.responsive,
            "hung": self.hung,
            "hung_reason": self.hung_reason,
            "memory_mb": round(self.memory_mb, 1),
            "gpu_memory_mb": round(self.gpu_memory_mb, 1),
            "cpu_pct": round(self.cpu_pct, 1),
            "processes": self.processes,
            "uptime_ms": self.uptime_ms,
            "path": self.path,
            "gpu_name": self.gpu_name,
            "gpu_buffers": self.gpu_buffers,
            "unavailable": self.unavailable,
        }


@dataclass(frozen=True)
class X86SimReadiness:
    """Structured readiness report for the Linux-native x86sim iOS Simulator engine."""

    binary_path: Path | None
    ready: bool
    host_capable: bool
    udmabuf_shared: bool
    rootless_darling: bool
    aot_available: bool
    can_boot_now: bool
    mem_available_mb: int | None
    checks: tuple[X86SimCheckItem, ...]
    missing_assets: tuple[str, ...] = ()
    boot_blockers: tuple[str, ...] = ()
    gpu_summary: str = ""
    darling_mode: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary_path": str(self.binary_path) if self.binary_path else None,
            "ready": self.ready,
            "host_capable": self.host_capable,
            "udmabuf_shared": self.udmabuf_shared,
            "rootless_darling": self.rootless_darling,
            "darling_mode": self.darling_mode,
            "aot_available": self.aot_available,
            "gpu_summary": self.gpu_summary,
            "can_boot_now": self.can_boot_now,
            "mem_available_mb": self.mem_available_mb,
            "checks": [item.to_dict() for item in self.checks],
            "missing_assets": list(self.missing_assets),
            "boot_blockers": list(self.boot_blockers),
        }


@dataclass(frozen=True)
class X86SimInstallStatus:
    """Installation metadata for the managed/discovered x86sim backend."""

    installed: bool
    binary_path: Path | None
    version: str | None = None
    tag: str | None = None
    source: str | None = None
    sha256: str | None = None
    installed_at: str | None = None
    manifest_path: Path | None = None
    host_supported: bool = True
    host_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": "x86sim",
            "installed": self.installed,
            "binary_path": str(self.binary_path) if self.binary_path else None,
            "version": self.version,
            "tag": self.tag,
            "source": self.source,
            "sha256": self.sha256,
            "installed_at": self.installed_at,
            "manifest_path": str(self.manifest_path) if self.manifest_path else None,
            "host_supported": self.host_supported,
            "host_note": self.host_note,
        }


@dataclass(frozen=True)
class X86SimReleaseAsset:
    name: str
    download_url: str
    size: int = 0


@dataclass(frozen=True)
class X86SimReleaseInfo:
    tag: str
    version: str
    name: str
    appimage_asset: X86SimReleaseAsset
    checksums_asset: X86SimReleaseAsset
    published_at: str = ""


@dataclass(frozen=True)
class NativeBootResult:
    """Result returned by booting a Linux-native iOS Simulator device."""

    device: str
    elapsed_seconds: float
    reached_home: bool
    state: str
    memory_mb: float | None = None
    gpu_name: str | None = None
    output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
            "reached_home": self.reached_home,
            "state": self.state,
            "memory_mb": round(self.memory_mb, 1) if self.memory_mb is not None else None,
            "gpu_name": self.gpu_name,
            "output": self.output,
        }


@dataclass(frozen=True)
class NativeBenchmarkResult:
    """Measured runtime performance metrics for a booted Linux-native iOS Simulator."""

    device: str
    model: str
    os_version: str
    gpu_name: str | None
    gpu_vendor: str
    gpu_buffers: str | None
    memory_mb: float
    gpu_memory_mb: float
    processes: int
    screenshot_samples_ms: tuple[float, ...]
    screenshot_median_ms: float
    fps: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "model": self.model,
            "os": self.os_version,
            "gpu_name": self.gpu_name,
            "gpu_vendor": self.gpu_vendor,
            "gpu_buffers": self.gpu_buffers,
            "memory_mb": round(self.memory_mb, 1),
            "gpu_memory_mb": round(self.gpu_memory_mb, 1),
            "processes": self.processes,
            "screenshot_samples_ms": [round(x, 2) for x in self.screenshot_samples_ms],
            "screenshot_median_ms": round(self.screenshot_median_ms, 2),
            "fps": round(self.fps, 2) if self.fps is not None else None,
            "peak_fps_1s": round(self.fps, 2) if self.fps is not None else None,
        }


def resolve_x86sim_binary(
    binary_path: Path | str | None = None,
    *,
    paths: SimboxPaths | None = None,
) -> Path:
    """Resolve and verify an executable `x86sim` binary or `.AppImage` path."""
    if binary_path is not None:
        candidate = _validate_path(binary_path, "x86sim binary")
        try:
            resolved = candidate.resolve(strict=True)
            st = resolved.stat()
        except (OSError, RuntimeError) as exc:
            raise HostCheckError(
                f"x86sim binary not found: {candidate}",
                hint="Install with 'simbox engine install --backend x86sim' or pass a valid path.",
            ) from exc
        if not stat.S_ISREG(st.st_mode) or not os.access(resolved, os.X_OK):
            raise HostCheckError(
                f"x86sim path is not an executable regular file: {resolved}",
                hint=f"Run 'chmod +x {resolved}' and verify it is a valid binary.",
            )
        return resolved

    found = find_x86sim_binary(paths)
    if found is None:
        raw_env_bin = os.environ.get(SIMBOX_X86SIM_BIN_ENV, "").strip()
        if raw_env_bin:
            raise HostCheckError(
                f"{SIMBOX_X86SIM_BIN_ENV} points to an invalid or non-executable binary: "
                f"{raw_env_bin!r}",
                hint=(
                    f"Fix or unset {SIMBOX_X86SIM_BIN_ENV}, or install the managed binary with "
                    "'simbox engine install --backend x86sim'."
                ),
            )
        raise HostCheckError(
            "x86sim binary not found",
            hint=(
                "Install it with 'simbox engine install --backend x86sim' or set "
                "SIMBOX_X86SIM_BIN=/path/to/x86sim-*-x86_64.AppImage."
            ),
        )
    return resolve_x86sim_binary(found, paths=paths)


def build_x86sim_argv(binary_path: Path, args: Sequence[str]) -> list[str]:
    """Build safe argv for either a standalone `x86sim` binary or an `.AppImage`."""
    prefix = (
        [str(binary_path), "x86sim"]
        if binary_path.name.lower().endswith(".appimage")
        else [str(binary_path)]
    )
    return [*prefix, *args]


def _is_appimage_fuse_error(stderr: str, stdout: str) -> bool:
    combined = f"{stderr}\n{stdout}".lower()
    return (
        "libfuse.so.2" in combined
        or "appimages require fuse" in combined
        or "cannot mount appimage" in combined
    )


def _run_x86sim(
    binary_path: Path,
    args: Sequence[str],
    *,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
    allowed_returncodes: frozenset[int] = frozenset({0}),
) -> subprocess.CompletedProcess[str]:
    clean_timeout = _validate_timeout(timeout)
    argv = build_x86sim_argv(binary_path, args)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    is_appimage = binary_path.name.lower().endswith(".appimage")
    explicit_extract_env = "APPIMAGE_EXTRACT_AND_RUN" in env or (
        env_overrides is not None and "APPIMAGE_EXTRACT_AND_RUN" in env_overrides
    )
    # Auto-enable extract-and-run for AppImages on FUSE-less / fuse3-only Linux hosts.
    if is_appimage and not explicit_extract_env and not has_usable_fuse():
        env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
    if env_overrides:
        for key, value in env_overrides.items():
            if (
                not isinstance(key, str)
                or not isinstance(value, str)
                or not key
                or "=" in key
                or "\x00" in key
                or "\x00" in value
            ):
                raise HostCheckError(f"Invalid environment override for x86sim: {key!r}")
            env[key] = value

    def _exec_once(run_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=clean_timeout,
                env=run_env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SubprocessError(
                f"x86sim command timed out after {clean_timeout:.1f}s: {' '.join(args)}",
                cmd=argv,
                hint="Verify host load and that no x86sim daemon is wedged.",
            ) from exc
        except OSError as exc:
            raise SubprocessError(
                f"Failed to execute x86sim ({binary_path}): {exc}",
                cmd=argv,
                hint=(
                    "Verify executable permissions and FUSE/libfuse2 support "
                    "(or set APPIMAGE_EXTRACT_AND_RUN=1)."
                ),
            ) from exc

    proc = _exec_once(env)
    if (
        is_appimage
        and proc.returncode not in allowed_returncodes
        and not explicit_extract_env
        and env.get("APPIMAGE_EXTRACT_AND_RUN") != "1"
        and _is_appimage_fuse_error(proc.stderr, proc.stdout)
    ):
        retry_env = dict(env)
        retry_env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
        proc = _exec_once(retry_env)

    if len(proc.stdout) > _MAX_OUTPUT_CHARS or len(proc.stderr) > _MAX_OUTPUT_CHARS:
        raise HostCheckError(
            f"x86sim command output exceeded {_MAX_OUTPUT_CHARS} characters: {' '.join(args)}"
        )

    if proc.returncode not in allowed_returncodes:
        stderr_snippet = (proc.stderr.strip() or proc.stdout.strip())[:500]
        hint = (
            "Install libfuse2 or run with APPIMAGE_EXTRACT_AND_RUN=1."
            if is_appimage and _is_appimage_fuse_error(proc.stderr, proc.stdout)
            else ""
        )
        raise SubprocessError(
            f"x86sim {' '.join(args)} failed with exit code {proc.returncode}"
            + (f": {stderr_snippet}" if stderr_snippet else ""),
            cmd=argv,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            hint=hint,
        )
    return proc


def _verify_elf64_x86_64(file_path: Path) -> None:
    """Verify downloaded AppImage has a complete, structurally valid 64-bit x86-64 ELF header."""
    try:
        with file_path.open("rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise EngineInstallError(
                    f"Downloaded file {file_path.name} is not a regular file",
                    hint="Verify the release asset is a Linux x86-64 AppImage.",
                )
            hdr = handle.read(_ELF64_EHDR_SIZE)
    except EngineInstallError:
        raise
    except OSError as exc:
        raise EngineInstallError(f"Failed to read downloaded binary header: {exc}") from exc

    if st.st_size < _ELF64_EHDR_SIZE or len(hdr) < _ELF64_EHDR_SIZE or hdr[:4] != _ELF_MAGIC:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} is not a valid ELF64 executable "
            "(complete 64-byte header required)",
            hint="Verify the release asset is a complete Linux x86-64 AppImage.",
        )
    ei_class = hdr[4]
    ei_data = hdr[5]
    ei_version = hdr[6]
    if ei_class != _ELFCLASS64 or ei_data != _ELFDATA2LSB or ei_version != _EV_CURRENT:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} is not a 64-bit little-endian ELF binary"
        )
    (
        e_type,
        e_machine,
        e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", hdr, 16)
    if e_type not in (_ET_EXEC, _ET_DYN):
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has unexpected ELF type {e_type} "
            "(expected ET_EXEC or ET_DYN)"
        )
    if e_machine != _EM_X86_64:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has unexpected ELF machine {e_machine} "
            f"(expected x86-64 / {_EM_X86_64})"
        )
    if e_version != _EV_CURRENT:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has invalid ELF version {e_version}"
        )
    if e_ehsize < _ELF64_EHDR_SIZE or e_ehsize > st.st_size:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has truncated or invalid ELF header size {e_ehsize}"
        )
    if (
        e_phnum == 0
        or e_phentsize < _ELF64_PHDR_MIN_SIZE
        or e_phoff < _ELF64_EHDR_SIZE
        or e_phoff + e_phnum * e_phentsize > st.st_size
    ):
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has truncated or invalid ELF program header table"
        )
    if e_shnum > 0 and (
        e_shentsize < _ELF64_SHDR_MIN_SIZE
        or e_shoff < _ELF64_EHDR_SIZE
        or e_shoff + e_shnum * e_shentsize > st.st_size
    ):
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has truncated or invalid ELF section header table"
        )


def _extract_x86sim_release_assets(
    release: dict[str, Any],
) -> tuple[X86SimReleaseAsset | None, X86SimReleaseAsset | None]:
    raw_assets = release.get("assets")
    if not isinstance(raw_assets, list):
        return None, None
    appimage_asset: X86SimReleaseAsset | None = None
    checksums_asset: X86SimReleaseAsset | None = None
    for asset in raw_assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name", ""))
        url = str(asset.get("browser_download_url", ""))
        raw_size = asset.get("size", 0)
        size = 0 if isinstance(raw_size, bool) or not isinstance(raw_size, int) else raw_size
        if not name or not url:
            continue
        if name.startswith("x86sim-") and name.endswith("-x86_64.AppImage"):
            appimage_asset = X86SimReleaseAsset(name=name, download_url=url, size=size)
        elif name == "SHA256SUMS":
            checksums_asset = X86SimReleaseAsset(name=name, download_url=url, size=size)
    return appimage_asset, checksums_asset


def select_x86sim_release(
    releases: list[dict[str, Any]],
    tag: str | None = None,
    *,
    include_prerelease: bool = False,
) -> X86SimReleaseInfo:
    """Select the requested tag or newest x86sim x86_64 AppImage release with SHA256SUMS."""
    from simbox.engine import _validate_safe_segment

    if not releases:
        raise EngineInstallError("No releases returned from x86sim GitHub API")

    def _build(
        rel: dict[str, Any],
        rel_tag: str,
        app: X86SimReleaseAsset,
        sums: X86SimReleaseAsset,
    ) -> X86SimReleaseInfo:
        version = rel_tag.lstrip("v") or rel_tag
        _validate_safe_segment(version, label="x86sim release version")
        _validate_safe_segment(app.name, label="x86sim AppImage filename")
        return X86SimReleaseInfo(
            tag=rel_tag,
            version=version,
            name=str(rel.get("name") or rel_tag),
            appimage_asset=app,
            checksums_asset=sums,
            published_at=str(rel.get("published_at") or ""),
        )

    if tag is not None:
        for release in releases:
            if not isinstance(release, dict):
                continue
            if release.get("tag_name") == tag:
                app_asset, sums_asset = _extract_x86sim_release_assets(release)
                if app_asset is None or sums_asset is None:
                    raise EngineInstallError(
                        f"x86sim release {tag!r} is missing x86sim-*-x86_64.AppImage or SHA256SUMS"
                    )
                return _build(release, tag, app_asset, sums_asset)
        raise EngineInstallError(f"x86sim release tag {tag!r} not found")

    candidates: list[X86SimReleaseInfo] = []
    skipped_prerelease = False
    for release in releases:
        if not isinstance(release, dict):
            continue
        if release.get("draft"):
            continue
        rel_tag = str(release.get("tag_name") or "").strip()
        if not rel_tag:
            continue
        app_asset, sums_asset = _extract_x86sim_release_assets(release)
        if app_asset is None or sums_asset is None:
            continue
        if release.get("prerelease") and not include_prerelease:
            skipped_prerelease = True
            continue
        candidates.append(_build(release, rel_tag, app_asset, sums_asset))

    if not candidates:
        if skipped_prerelease and not include_prerelease:
            raise EngineInstallError(
                "No stable x86sim release found (only pre-releases matched).",
                hint="Pass --prerelease or --tag <TAG> to install a specific release.",
            )
        raise EngineInstallError(
            "No published x86sim release found with x86sim-*-x86_64.AppImage and SHA256SUMS."
        )

    candidates.sort(key=lambda item: item.published_at or "", reverse=True)
    return candidates[0]


def _fetch_x86sim_releases(
    *,
    tag: str | None = None,
    timeout: float = 30.0,
    include_prerelease: bool = False,
) -> list[dict[str, Any]]:
    import http.client
    import urllib.error
    import urllib.parse
    import urllib.request

    from simbox.engine import (
        _ALLOWED_API_HOSTS,
        MAX_RELEASES_JSON_BYTES,
        USER_AGENT,
        _build_url_opener,
        _read_bounded_stream,
        _validate_https_url,
        _validate_safe_segment,
    )

    clean_timeout = _validate_timeout(timeout)
    opener = _build_url_opener(_ALLOWED_API_HOSTS)
    deadline = time.monotonic() + clean_timeout

    def _fetch_json(url: str) -> Any:
        _validate_https_url(url, allowed_hosts=_ALLOWED_API_HOSTS)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise EngineInstallError(
                f"Timed out querying x86sim GitHub releases after {clean_timeout:.1f}s",
                hint="Retry or pass --tag <TAG>.",
            )
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": USER_AGENT,
            },
        )
        try:
            with opener.open(req, timeout=remaining) as resp:
                raw = _read_bounded_stream(
                    resp,
                    max_bytes=MAX_RELEASES_JSON_BYTES,
                    deadline=deadline,
                    url=url,
                )
        except EngineInstallError:
            raise
        except urllib.error.HTTPError as exc:
            raise EngineInstallError(
                f"GitHub API request for x86sim failed with HTTP {exc.code}: {exc.reason}",
                hint="Verify network connectivity or pass --tag <TAG>.",
            ) from exc
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise EngineInstallError(
                f"Failed to query x86sim GitHub releases: {exc}",
                hint="Check internet connectivity and TLS certificates.",
            ) from exc
        try:
            return _strict_json_loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise EngineInstallError(f"Invalid JSON returned by x86sim GitHub API: {exc}") from exc

    if tag is not None:
        clean_tag = _validate_safe_segment(tag, label="release tag")
        url = f"{X86SIM_RELEASES_API}/tags/{urllib.parse.quote(clean_tag, safe='')}"
        data = _fetch_json(url)
        if not isinstance(data, dict):
            raise EngineInstallError("Unexpected GitHub release object for pinned x86sim tag")
        return [data]

    per_page = 30
    collected: list[dict[str, Any]] = []
    for page in range(1, _MAX_RELEASE_PAGES + 1):
        url = f"{X86SIM_RELEASES_API}?per_page={per_page}&page={page}"
        data = _fetch_json(url)
        if not isinstance(data, list):
            raise EngineInstallError("Unexpected GitHub releases list payload for x86sim")
        page_entries = [entry for entry in data if isinstance(entry, dict)]
        collected.extend(page_entries)
        has_eligible = False
        for rel in page_entries:
            if rel.get("draft"):
                continue
            if not include_prerelease and rel.get("prerelease"):
                continue
            app_asset, sums_asset = _extract_x86sim_release_assets(rel)
            if app_asset is not None and sums_asset is not None:
                has_eligible = True
                break
        if has_eligible or len(data) < per_page:
            break
    return collected


def _download_x86sim_file(
    url: str,
    dest: Path,
    *,
    max_bytes: int,
    timeout: float,
) -> Path:
    import http.client
    import urllib.error
    import urllib.request

    from simbox.engine import (
        _ALLOWED_DOWNLOAD_HOSTS,
        USER_AGENT,
        _build_url_opener,
        _read_bounded_stream,
        _validate_https_url,
    )

    clean_timeout = _validate_timeout(timeout)
    _validate_https_url(url, allowed_hosts=_ALLOWED_DOWNLOAD_HOSTS)
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare download directory {dest.parent}: {exc}"
        ) from exc
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = _build_url_opener(_ALLOWED_DOWNLOAD_HOSTS)
    deadline = time.monotonic() + clean_timeout
    completed = False
    try:
        with opener.open(req, timeout=min(clean_timeout, 60.0)) as resp, dest.open("wb") as sink:
            _read_bounded_stream(
                resp,
                max_bytes=max_bytes,
                deadline=deadline,
                url=url,
                sink=sink,
            )
            sink.flush()
            os.fsync(sink.fileno())
        completed = True
        return dest
    except EngineInstallError:
        raise
    except urllib.error.HTTPError as exc:
        raise EngineInstallError(
            f"Failed to download {url} (HTTP {exc.code}: {exc.reason})"
        ) from exc
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
        UnicodeDecodeError,
        ValueError,
    ) as exc:
        raise EngineInstallError(f"Failed to download {url}: {exc}") from exc
    finally:
        if not completed:
            with contextlib.suppress(OSError):
                dest.unlink(missing_ok=True)


def _read_bounded_manifest_json(path: Path) -> dict[str, Any]:
    """Read a small regular JSON manifest with O_NOFOLLOW|O_NONBLOCK and a strict size cap."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_MANIFEST_BYTES:
            return {}
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_MANIFEST_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_MANIFEST_BYTES:
                return {}
            chunks.append(chunk)
        raw = b"".join(chunks)
        parsed = _strict_json_loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return {}
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


@contextlib.contextmanager
def _x86sim_install_lock(x86sim_dir: Path) -> Iterator[None]:
    """Serialize concurrent x86sim installations under SIMBOX_HOME/engine/x86sim."""
    lock_path = x86sim_dir / ".install.lock"
    open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    locked = False
    try:
        try:
            x86sim_dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(lock_path, open_flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise EngineInstallError(
                    f"x86sim install lock path is not a regular file: {lock_path}"
                )
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
        except EngineInstallError:
            raise
        except OSError as exc:
            raise EngineInstallError(
                f"Failed to acquire x86sim install lock {lock_path}: {exc}"
            ) from exc
        yield
    finally:
        if fd >= 0:
            try:
                if locked:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)


def _atomic_swap_symlink(link_path: Path, target: Path) -> None:
    try:
        link_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare symlink parent {link_path.parent}: {exc}"
        ) from exc
    tmp_link = link_path.parent / f".{link_path.name}.{secrets.token_hex(6)}.tmp"
    try:
        os.symlink(str(target), tmp_link)
        os.replace(tmp_link, link_path)
        _fsync_dir(link_path.parent)
    except OSError as exc:
        with contextlib.suppress(OSError):
            tmp_link.unlink(missing_ok=True)
        raise EngineInstallError(
            f"Failed to activate symlink {link_path} -> {target}: {exc}"
        ) from exc


def get_x86sim_status(paths: SimboxPaths | None = None) -> X86SimInstallStatus:
    """Inspect managed or system x86sim installation status without making network calls."""
    resolved_paths = paths or SimboxPaths()
    supported, host_note, hint = check_x86sim_host_supported()
    note = host_note if supported else f"{host_note}. {hint}"

    binary = find_x86sim_binary(resolved_paths)
    manifest_path = resolved_paths.x86sim_manifest_file

    if binary is None:
        return X86SimInstallStatus(
            installed=False,
            binary_path=None,
            host_supported=supported,
            host_note=note,
        )

    managed_root = resolved_paths.x86sim_dir
    is_managed = False
    resolved_binary: Path | None = None
    try:
        resolved_binary = binary.resolve(strict=True)
        is_managed = resolved_binary.is_relative_to(managed_root.resolve())
    except (OSError, RuntimeError):
        is_managed = False

    if is_managed and resolved_binary is not None:
        # Bind metadata strictly to the resolved release directory of the selected binary.
        selected_manifest_path = resolved_binary.parent / "install-manifest.json"
        manifest = _read_bounded_manifest_json(selected_manifest_path)
        effective_manifest_path: Path | None = (
            selected_manifest_path if selected_manifest_path.is_file() else None
        )
        is_current_target = False
        try:
            if resolved_paths.x86sim_current_link.exists():
                is_current_target = (
                    resolved_paths.x86sim_current_link.resolve(strict=True)
                    == resolved_binary.parent
                )
        except (OSError, RuntimeError):
            is_current_target = False

        if not manifest and is_current_target:
            manifest = _read_bounded_manifest_json(manifest_path)
            if manifest and manifest_path.is_file():
                effective_manifest_path = manifest_path
        elif manifest and is_current_target and manifest_path.is_file():
            effective_manifest_path = manifest_path

        if manifest:
            return X86SimInstallStatus(
                installed=True,
                binary_path=binary,
                version=str(manifest.get("version")) if manifest.get("version") else None,
                tag=str(manifest.get("tag")) if manifest.get("tag") else None,
                source=str(manifest.get("source")) if manifest.get("source") else "github-release",
                sha256=str(manifest.get("sha256")) if manifest.get("sha256") else None,
                installed_at=(
                    str(manifest.get("installed_at")) if manifest.get("installed_at") else None
                ),
                manifest_path=effective_manifest_path,
                host_supported=supported,
                host_note=note,
            )

    return X86SimInstallStatus(
        installed=True,
        binary_path=binary,
        source="system",
        manifest_path=None,
        host_supported=supported,
        host_note=note,
    )


def install_x86sim(
    paths: SimboxPaths,
    *,
    tag: str | None = None,
    force: bool = False,
    include_prerelease: bool = False,
    timeout: float = 600.0,
) -> X86SimInstallStatus:
    """Download, SHA-256 verify, and atomically activate a pinned x86sim AppImage release."""
    from simbox.engine import (
        MAX_CHECKSUMS_BYTES,
        _remove_path_force,
        _try_atomic_dir_exchange,
        parse_sha256sums,
        verify_sha256,
    )

    clean_timeout = _validate_timeout(timeout)
    supported, reason, hint = check_x86sim_host_supported()
    if not supported:
        raise EngineInstallError(reason, hint=hint)

    try:
        paths.ensure_dirs()
        paths.x86sim_releases_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare x86sim install directory {paths.x86sim_releases_dir}: {exc}"
        ) from exc

    with _x86sim_install_lock(paths.x86sim_dir):
        try:
            usage = shutil.disk_usage(paths.x86sim_releases_dir)
        except OSError as exc:
            raise EngineInstallError(f"Failed to inspect free disk space: {exc}") from exc
        if usage.free < MIN_X86SIM_INSTALL_FREE_BYTES:
            raise DiskSpaceError(
                f"Insufficient free disk space for x86sim install in {paths.x86sim_releases_dir} "
                f"({usage.free / (1024**3):.2f} GiB free, need >= 1.00 GiB)",
                path=paths.x86sim_releases_dir,
                required_bytes=MIN_X86SIM_INSTALL_FREE_BYTES,
                available_bytes=usage.free,
                hint="Free at least 1 GiB in SIMBOX_HOME before installing x86sim.",
            )

        releases = _fetch_x86sim_releases(
            tag=tag,
            timeout=min(clean_timeout, 60.0),
            include_prerelease=include_prerelease,
        )
        selected = select_x86sim_release(releases, tag=tag, include_prerelease=include_prerelease)

        releases_root = paths.x86sim_releases_dir
        release_dir = releases_root / selected.version
        try:
            resolved_releases_root = releases_root.resolve(strict=True)
            resolved_release_parent = release_dir.parent.resolve(strict=True)
            if (
                release_dir.parent != releases_root
                or resolved_release_parent != resolved_releases_root
                or not (resolved_releases_root / selected.version).is_relative_to(
                    resolved_releases_root
                )
            ):
                raise EngineInstallError(
                    f"Refusing x86sim release path outside {releases_root}: {release_dir}"
                )
        except EngineInstallError:
            raise
        except (OSError, RuntimeError) as exc:
            raise EngineInstallError(
                f"Failed to validate x86sim release directory {release_dir}: {exc}"
            ) from exc

        installed_appimage = release_dir / "x86sim.AppImage"
        # Check reuse strictly against the managed `current` target, independent of
        # SIMBOX_X86SIM_BIN or PATH discovery overrides.
        if not force and installed_appimage.is_file() and os.access(installed_appimage, os.X_OK):
            managed_current_points_here = False
            try:
                if paths.x86sim_current_link.exists():
                    managed_current_points_here = paths.x86sim_current_link.resolve(
                        strict=True
                    ) == release_dir.resolve(strict=True)
            except (OSError, RuntimeError):
                managed_current_points_here = False
            release_manifest = _read_bounded_manifest_json(release_dir / "install-manifest.json")
            if managed_current_points_here and release_manifest.get("tag") == selected.tag:
                return X86SimInstallStatus(
                    installed=True,
                    binary_path=paths.x86sim_current_link / "x86sim.AppImage",
                    version=(
                        str(release_manifest.get("version"))
                        if release_manifest.get("version")
                        else selected.version
                    ),
                    tag=selected.tag,
                    source=(
                        str(release_manifest.get("source"))
                        if release_manifest.get("source")
                        else "github-release"
                    ),
                    sha256=(
                        str(release_manifest.get("sha256"))
                        if release_manifest.get("sha256")
                        else None
                    ),
                    installed_at=(
                        str(release_manifest.get("installed_at"))
                        if release_manifest.get("installed_at")
                        else None
                    ),
                    manifest_path=(
                        paths.x86sim_manifest_file
                        if paths.x86sim_manifest_file.is_file()
                        else release_dir / "install-manifest.json"
                    ),
                    host_supported=True,
                    host_note=reason,
                )

        try:
            stage_dir: Path | None = Path(
                tempfile.mkdtemp(prefix=".simbox-x86sim-", dir=releases_root)
            )
        except OSError as exc:
            raise EngineInstallError(
                f"Failed to create x86sim staging directory in {releases_root}: {exc}"
            ) from exc

        backup_dir: Path | None = None
        failed_dir: Path | None = None
        preserve_backup = False
        try:
            assert stage_dir is not None
            sums_path = stage_dir / "SHA256SUMS"
            _download_x86sim_file(
                selected.checksums_asset.download_url,
                sums_path,
                max_bytes=MAX_CHECKSUMS_BYTES,
                timeout=min(clean_timeout, 60.0),
            )
            try:
                checksums = parse_sha256sums(sums_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError) as exc:
                raise EngineInstallError(f"Failed to read downloaded SHA256SUMS: {exc}") from exc

            expected_sha = checksums.get(selected.appimage_asset.name)
            if not expected_sha:
                raise EngineInstallError(
                    f"SHA256SUMS does not contain checksum for {selected.appimage_asset.name!r}"
                )

            staged_appimage = stage_dir / "x86sim.AppImage"
            _download_x86sim_file(
                selected.appimage_asset.download_url,
                staged_appimage,
                max_bytes=MAX_X86SIM_APPIMAGE_BYTES,
                timeout=clean_timeout,
            )
            actual_sha = verify_sha256(staged_appimage, expected_sha)
            _verify_elf64_x86_64(staged_appimage)
            try:
                os.chmod(staged_appimage, 0o755)
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to mark staged x86sim binary executable: {exc}"
                ) from exc

            now_iso = datetime.now(UTC).isoformat()
            manifest_payload = {
                "backend": "x86sim",
                "tag": selected.tag,
                "version": selected.version,
                "asset_name": selected.appimage_asset.name,
                "source": "github-release",
                "sha256": actual_sha,
                "installed_at": now_iso,
            }
            try:
                atomic_write_json(stage_dir / "install-manifest.json", manifest_payload)
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to write staged x86sim release manifest: {exc}"
                ) from exc

            prev_link_target: str | None = None
            had_prev_link = os.path.lexists(paths.x86sim_current_link)
            if had_prev_link and paths.x86sim_current_link.is_symlink():
                with contextlib.suppress(OSError):
                    prev_link_target = os.readlink(paths.x86sim_current_link)
            prev_manifest = _read_bounded_manifest_json(paths.x86sim_manifest_file)

            had_existing = os.path.lexists(release_dir)
            exchanged = False
            link_updated = False
            manifest_updated = False
            try:
                if had_existing:
                    if release_dir.is_dir() and not release_dir.is_symlink():
                        exchanged = _try_atomic_dir_exchange(stage_dir, release_dir)
                    if exchanged:
                        # stage_dir now holds the previous release_dir contents.
                        backup_dir = stage_dir
                    else:
                        backup_dir = releases_root / (
                            f".{release_dir.name}.bak-{secrets.token_hex(4)}"
                        )
                        os.rename(release_dir, backup_dir)

                if not exchanged:
                    os.rename(stage_dir, release_dir)
                    stage_dir = None
                _fsync_dir(releases_root)

                # Publish a link-parent-relative target so relative SIMBOX_HOME paths work.
                link_target = Path("releases") / release_dir.name
                _atomic_swap_symlink(paths.x86sim_current_link, link_target)
                link_updated = True

                try:
                    atomic_write_json(paths.x86sim_manifest_file, manifest_payload)
                    manifest_updated = True
                except OSError as exc:
                    raise EngineInstallError(
                        f"Failed to write x86sim manifest {paths.x86sim_manifest_file}: {exc}"
                    ) from exc
            except BaseException as exc:
                if manifest_updated:
                    if prev_manifest:
                        with contextlib.suppress(OSError):
                            atomic_write_json(paths.x86sim_manifest_file, prev_manifest)
                    else:
                        with contextlib.suppress(OSError):
                            paths.x86sim_manifest_file.unlink(missing_ok=True)
                link_restored = True
                link_restore_err: Exception | None = None
                if link_updated:
                    link_restored = False
                    if prev_link_target is not None:
                        try:
                            _atomic_swap_symlink(paths.x86sim_current_link, Path(prev_link_target))
                            link_restored = True
                        except (EngineInstallError, OSError) as restore_link_exc:
                            link_restore_err = restore_link_exc
                    elif not had_prev_link:
                        try:
                            paths.x86sim_current_link.unlink(missing_ok=True)
                            link_restored = True
                        except OSError as restore_link_exc:
                            link_restore_err = restore_link_exc
                    else:
                        # Previous entry existed as a non-symlink; cannot safely restore it.
                        link_restore_err = OSError("previous current entry was not a symlink")

                if not link_restored:
                    # Never remove release_dir while `current` still points to it; retain both.
                    preserved_backup_path = backup_dir
                    preserve_backup = True
                    backup_dir = None
                    if exchanged:
                        stage_dir = None
                    recovery_note = (
                        f"previous release preserved at {preserved_backup_path}; "
                        if preserved_backup_path is not None
                        else ""
                    )
                    raise EngineInstallError(
                        f"x86sim activation failed ({exc}) and restoring "
                        f"{paths.x86sim_current_link} failed ({link_restore_err}); "
                        f"{recovery_note}active link still points to {release_dir}"
                    ) from exc

                if backup_dir is not None and os.path.lexists(backup_dir):
                    restored = False
                    if (
                        exchanged
                        and os.path.lexists(release_dir)
                        and release_dir.is_dir()
                        and not release_dir.is_symlink()
                    ):
                        restored = _try_atomic_dir_exchange(backup_dir, release_dir)
                    if not restored:
                        if os.path.lexists(release_dir):
                            failed_dir = releases_root / (
                                f".{release_dir.name}.failed-{secrets.token_hex(4)}"
                            )
                            try:
                                os.rename(release_dir, failed_dir)
                            except OSError:
                                with contextlib.suppress(OSError):
                                    _remove_path_force(release_dir)
                        try:
                            os.rename(backup_dir, release_dir)
                        except OSError as restore_exc:
                            preserved_path = backup_dir
                            preserve_backup = True
                            backup_dir = None
                            if exchanged:
                                stage_dir = None
                            raise EngineInstallError(
                                f"x86sim activation failed ({exc}) and rollback restore failed "
                                f"({restore_exc}); previous installation preserved at "
                                f"{preserved_path}"
                            ) from exc
                    else:
                        failed_dir = backup_dir
                        stage_dir = None
                    backup_dir = None
                elif not had_existing and os.path.lexists(release_dir):
                    failed_dir = releases_root / (
                        f".{release_dir.name}.failed-{secrets.token_hex(4)}"
                    )
                    try:
                        os.rename(release_dir, failed_dir)
                    except OSError:
                        with contextlib.suppress(OSError):
                            _remove_path_force(release_dir)
                if isinstance(exc, OSError):
                    raise EngineInstallError(f"Failed to activate x86sim release: {exc}") from exc
                raise

            return X86SimInstallStatus(
                installed=True,
                binary_path=paths.x86sim_current_link / "x86sim.AppImage",
                version=selected.version,
                tag=selected.tag,
                source="github-release",
                sha256=actual_sha,
                installed_at=now_iso,
                manifest_path=paths.x86sim_manifest_file,
                host_supported=True,
                host_note=reason,
            )
        finally:
            if not preserve_backup and backup_dir is not None and os.path.lexists(backup_dir):
                with contextlib.suppress(OSError):
                    _remove_path_force(backup_dir)
            if failed_dir is not None and os.path.lexists(failed_dir):
                with contextlib.suppress(OSError):
                    _remove_path_force(failed_dir)
            if not preserve_backup and stage_dir is not None and os.path.lexists(stage_dir):
                with contextlib.suppress(OSError):
                    _remove_path_force(stage_dir)


def parse_x86sim_check_json(
    raw_json: str,
    *,
    binary_path: Path | None = None,
) -> X86SimReadiness:
    """Parse `x86sim check --json` into a validated `X86SimReadiness` summary."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim check JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise HostCheckError("x86sim check JSON root must be an object")

    schema = _coerce_non_neg_int(doc.get("schema"))
    if schema != 1:
        raise HostCheckError(f"Unsupported x86sim check JSON schema: {doc.get('schema')!r}")

    raw_ready = doc.get("ready")
    if not isinstance(raw_ready, bool):
        raise HostCheckError(f"Invalid 'ready' field in x86sim check JSON: {raw_ready!r}")

    raw_checks = doc.get("checks")
    if not isinstance(raw_checks, list):
        raise HostCheckError("x86sim check JSON is missing 'checks' list")

    items: list[X86SimCheckItem] = []
    for entry in raw_checks:
        if not isinstance(entry, dict):
            raise HostCheckError("Invalid non-object check entry in x86sim check JSON")
        name = entry.get("name")
        level = entry.get("level")
        detail = entry.get("detail")
        fix = entry.get("fix", "")
        if not isinstance(name, str) or not name.strip():
            raise HostCheckError(f"Missing check name in x86sim check JSON: {entry!r}")
        if not isinstance(level, str) or level not in _VALID_CHECK_LEVELS:
            raise HostCheckError(f"Invalid check level {level!r} for {name!r}")
        if not isinstance(detail, str):
            raise HostCheckError(f"Invalid detail for check {name!r}")
        if not isinstance(fix, str):
            fix = ""
        items.append(X86SimCheckItem(name=name, level=level, detail=detail, fix=fix))

    asset_check_names = {"Apple's simulator parts", "Runtimes"}
    missing_assets = tuple(
        item.name for item in items if item.level == "fail" and item.name in asset_check_names
    )
    host_failures = [
        item for item in items if item.level == "fail" and item.name not in asset_check_names
    ]
    host_capable = bool(items) and not host_failures

    udmabuf_shared = any(item.level == "ok" and "udmabuf" in item.detail.lower() for item in items)
    darling_item = next((item for item in items if item.name == "Darling"), None)
    rootless_darling = bool(
        darling_item is not None
        and darling_item.level == "ok"
        and "without root" in darling_item.detail.lower()
    )
    darling_mode = "unknown"
    if darling_item is not None:
        d_low = darling_item.detail.lower()
        if darling_item.level == "fail":
            darling_mode = "unavailable"
        elif "user namespace" in d_low:
            darling_mode = "userns"
        elif "without root" in d_low or "nonroot" in d_low:
            darling_mode = "nonroot"
        elif darling_item.level == "ok":
            darling_mode = "setuid"
        else:
            darling_mode = "unavailable"

    aot_available = any(
        item.name == "Translator" and item.level == "ok" and "aot" in item.detail.lower()
        for item in items
    )
    gpu_item = next((item for item in items if item.name == "GPU for phones"), None)
    gpu_summary = gpu_item.detail if gpu_item is not None else ""

    limits_doc = doc.get("limits")
    can_boot_now = False
    mem_available_mb: int | None = None
    boot_blockers: list[str] = []
    if isinstance(limits_doc, dict):
        raw_can_boot = limits_doc.get("can_boot")
        if isinstance(raw_can_boot, bool):
            can_boot_now = raw_can_boot
        usage = limits_doc.get("usage")
        if isinstance(usage, dict):
            mem_available_mb = _coerce_non_neg_int(usage.get("mem_available_mb"))
        reasons = limits_doc.get("reasons")
        if isinstance(reasons, list):
            boot_blockers = [r for r in reasons if isinstance(r, str) and r.strip()]

    return X86SimReadiness(
        binary_path=binary_path,
        ready=raw_ready,
        host_capable=host_capable,
        udmabuf_shared=udmabuf_shared,
        rootless_darling=rootless_darling,
        aot_available=aot_available,
        can_boot_now=can_boot_now,
        mem_available_mb=mem_available_mb,
        checks=tuple(items),
        missing_assets=missing_assets,
        boot_blockers=tuple(boot_blockers),
        gpu_summary=gpu_summary,
        darling_mode=darling_mode,
    )


def parse_x86sim_gpu_json(raw_json: str) -> X86SimGpuReport:
    """Parse `x86sim gpu --json` (schema v1) into a validated `X86SimGpuReport`."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim gpu JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise HostCheckError("x86sim gpu JSON root must be an object")
    if _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError(f"Unsupported x86sim gpu JSON schema: {doc.get('schema')!r}")

    raw_gpus = doc.get("gpus")
    if not isinstance(raw_gpus, list):
        raise HostCheckError("x86sim gpu JSON is missing 'gpus' list")

    gpus: list[X86SimGpu] = []
    for entry in raw_gpus:
        if not isinstance(entry, dict):
            raise HostCheckError("Invalid non-object entry in x86sim gpu JSON")
        idx = _coerce_non_neg_int(entry.get("index"))
        gpu_type = entry.get("type")
        name = entry.get("name")
        if idx is None or not isinstance(gpu_type, str) or not isinstance(name, str) or not name:
            raise HostCheckError(f"Malformed GPU entry in x86sim gpu JSON: {entry!r}")
        if gpu_type not in _VALID_GPU_TYPES:
            gpu_type = "other"
        gpus.append(
            X86SimGpu(
                index=idx,
                gpu_type=gpu_type,
                name=name,
                is_auto=bool(entry.get("auto")) if isinstance(entry.get("auto"), bool) else False,
                device_id=str(entry.get("id") or ""),
                uuid=str(entry.get("uuid") or ""),
                pci=str(entry.get("pci") or ""),
                driver=str(entry.get("driver") or ""),
                usable=(
                    bool(entry.get("usable")) if isinstance(entry.get("usable"), bool) else True
                ),
            )
        )

    return X86SimGpuReport(
        gpus=tuple(gpus),
        phone=str(doc["phone"]) if isinstance(doc.get("phone"), str) else None,
        configured_gpu=str(doc["gpu"]) if isinstance(doc.get("gpu"), str) else None,
        configured_label=str(doc["gpu_label"]) if isinstance(doc.get("gpu_label"), str) else None,
        renders_on=str(doc["renders_on"]) if isinstance(doc.get("renders_on"), str) else None,
        running=bool(doc["running"]) if isinstance(doc.get("running"), bool) else False,
        changed=bool(doc["changed"]) if isinstance(doc.get("changed"), bool) else False,
        needs_restart=(
            bool(doc["needs_restart"]) if isinstance(doc.get("needs_restart"), bool) else False
        ),
        cpu_missing=str(doc["cpu_missing"]) if isinstance(doc.get("cpu_missing"), str) else None,
    )


def parse_x86sim_gpus(text: str) -> list[X86SimGpu]:
    """Parse `x86sim gpu list` text output in strict O(N) time."""
    gpus: list[X86SimGpu] = []
    pending: dict[str, Any] | None = None

    def _flush() -> None:
        nonlocal pending
        if pending is not None:
            dev_id = pending["device_id"]
            uuid_part, pci_part = ("", "")
            if "," in dev_id:
                uuid_part, pci_part = dev_id.split(",", 1)
            gpus.append(
                X86SimGpu(
                    index=pending["index"],
                    gpu_type=pending["gpu_type"],
                    name=pending["name"],
                    is_auto=pending["is_auto"],
                    device_id=dev_id,
                    uuid=uuid_part,
                    pci=pci_part,
                    driver=pending["driver"],
                )
            )
            pending = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 2)
        if len(parts) == 3 and _ASCII_UINT_RE.match(parts[0]) and parts[1] in _VALID_GPU_TYPES:
            _flush()
            raw_name = parts[2].strip()
            is_auto = False
            if raw_name.endswith("[auto]"):
                prefix = raw_name[: -len("[auto]")]
                if prefix and prefix[-1].isspace():
                    raw_name = prefix.strip()
                    is_auto = True
            if raw_name:
                pending = {
                    "index": int(parts[0]),
                    "gpu_type": parts[1],
                    "name": raw_name,
                    "is_auto": is_auto,
                    "device_id": "",
                    "driver": "",
                }
            continue
        if pending is not None and stripped.endswith(")"):
            lparen = stripped.find("(")
            if lparen > 0:
                dev_id = stripped[:lparen].strip()
                driver = stripped[lparen + 1 : -1].strip()
                if dev_id and " " not in dev_id and driver:
                    pending["device_id"] = dev_id
                    pending["driver"] = driver
                    _flush()
    _flush()
    return gpus


def parse_x86sim_device_models(text: str) -> list[X86SimDeviceModel]:
    """Parse `x86sim device models` tabular output in strict O(N) time."""
    models: list[X86SimDeviceModel] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "@" not in line or "," not in line:
            continue
        tokens = line.split()
        scale_idx = -1
        scale_val = 0
        for idx in range(len(tokens) - 1, 1, -1):
            m_scale = _SCALE_RE.match(tokens[idx])
            if m_scale:
                scale_idx = idx
                scale_val = int(m_scale.group(1))
                break
        if scale_idx < 3:
            continue
        resolution = tokens[scale_idx - 1]
        identifier = tokens[scale_idx - 2]
        if not _RESOLUTION_RE.match(resolution) or not _DEVICE_ID_RE.match(identifier):
            continue
        name = " ".join(tokens[: scale_idx - 2]).strip()
        if not name:
            continue
        platform_name = tokens[scale_idx + 1] if scale_idx + 1 < len(tokens) else "iOS"
        models.append(
            X86SimDeviceModel(
                name=name,
                identifier=identifier,
                resolution=resolution,
                scale=scale_val,
                platform=platform_name,
            )
        )
    return models


def parse_x86sim_runtimes_json(raw_json: str) -> list[X86SimRuntime]:
    """Parse `x86sim runtime list [platform] --json` (schema v1)."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim runtime list JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim runtime list JSON schema")
    rows = doc.get("runtimes")
    if not isinstance(rows, list):
        raise HostCheckError("x86sim runtime list JSON is missing 'runtimes' array")
    runtimes: list[X86SimRuntime] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        build = row.get("build")
        name = row.get("name")
        size_gb = _coerce_finite_float(row.get("gb"))
        if (
            not isinstance(build, str)
            or not _BUILD_ID_RE.match(build)
            or not isinstance(name, str)
            or not name.strip()
            or size_gb is None
            or size_gb <= 0.0
        ):
            continue
        runtimes.append(
            X86SimRuntime(
                build=build,
                name=name.strip(),
                size_gb=size_gb,
                version=str(row.get("version") or ""),
                platform=str(row.get("platform") or "ios"),
                beta=bool(row.get("beta")) if isinstance(row.get("beta"), bool) else False,
                alt_of=str(row.get("alt_of") or ""),
                downloaded=(
                    bool(row.get("downloaded"))
                    if isinstance(row.get("downloaded"), bool)
                    else False
                ),
            )
        )
    return runtimes


def parse_x86sim_runtimes(text: str) -> list[X86SimRuntime]:
    """Parse `x86sim runtime list [platform]` tabular output in strict O(N) time."""
    runtimes: list[X86SimRuntime] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        tokens = line.split()
        if len(tokens) < 4:
            continue
        build = tokens[0]
        unit = tokens[-1]
        size_tok = tokens[-2]
        if (
            not _BUILD_ID_RE.match(build)
            or unit not in _VALID_SIZE_UNITS
            or not _ASCII_FLOAT_RE.match(size_tok)
        ):
            continue
        val = _coerce_finite_float(float(size_tok))
        if val is None or val <= 0.0:
            continue
        name = " ".join(tokens[1:-2]).strip()
        if not name:
            continue
        size_gb = round(val / 1024.0, 3) if unit in ("MB", "MiB") else val
        runtimes.append(
            X86SimRuntime(
                build=build,
                name=name,
                size_gb=size_gb,
            )
        )
    return runtimes


def parse_x86sim_devices_json(raw_json: str) -> list[X86SimDevice]:
    """Parse `x86sim device list --json` (schema v1) into structured `X86SimDevice` items."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim device list JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim device list JSON schema")
    phones = doc.get("phones")
    if not isinstance(phones, list):
        raise HostCheckError("x86sim device list JSON is missing 'phones' array")

    devices: list[X86SimDevice] = []
    for entry in phones:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        dev_id = entry.get("id")
        if not isinstance(name, str) or not name or not isinstance(dev_id, str):
            continue
        raw_resp = entry.get("responsive")
        responsive = raw_resp if isinstance(raw_resp, bool) else None
        devices.append(
            X86SimDevice(
                id=dev_id,
                name=name,
                model=str(entry.get("model") or ""),
                os_version=str(entry.get("os") or ""),
                installed=bool(entry.get("installed"))
                if isinstance(entry.get("installed"), bool)
                else False,
                state=str(entry.get("state") or "unknown"),
                home=bool(entry.get("home")) if isinstance(entry.get("home"), bool) else False,
                responsive=responsive,
                hung=bool(entry.get("hung")) if isinstance(entry.get("hung"), bool) else False,
                memory_mb=_coerce_finite_float(entry.get("memory_mb"), default=0.0) or 0.0,
                gpu_memory_mb=_coerce_finite_float(entry.get("gpu_memory_mb"), default=0.0) or 0.0,
                cpu_pct=_coerce_finite_float(entry.get("cpu_pct"), default=0.0) or 0.0,
                processes=_coerce_non_neg_int(entry.get("processes"), default=0) or 0,
                uptime_ms=_coerce_non_neg_int(entry.get("uptime_ms"), default=0) or 0,
                path=str(entry.get("path") or ""),
                gpu_name=str(entry["gpu_name"]) if isinstance(entry.get("gpu_name"), str) else None,
                gpu_buffers=(
                    str(entry["gpu_buffers"]) if isinstance(entry.get("gpu_buffers"), str) else None
                ),
                hung_reason=(
                    str(entry["hung_reason"])
                    if isinstance(entry.get("hung_reason"), str) and entry["hung_reason"]
                    else None
                ),
                unavailable=(
                    str(entry["unavailable"])
                    if isinstance(entry.get("unavailable"), str) and entry["unavailable"]
                    else None
                ),
            )
        )
    return devices


def probe_x86sim_readiness(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    no_aot: bool = False,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> X86SimReadiness:
    """Run read-only `x86sim check --json [--no-aot]` and return structured host readiness."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    args = ["check", "--json"]
    if no_aot:
        args.append("--no-aot")
    proc = _run_x86sim(
        resolved,
        args,
        timeout=timeout,
        env_overrides=env_overrides,
        allowed_returncodes=frozenset({0, 1}),
    )
    if not proc.stdout.strip():
        raise SubprocessError(
            f"x86sim check --json returned empty output (exit code {proc.returncode})",
            cmd=build_x86sim_argv(resolved, args),
            returncode=proc.returncode,
            stderr=proc.stderr,
        )
    return parse_x86sim_check_json(proc.stdout, binary_path=resolved)


def probe_x86sim_gpu_report(
    *,
    device: str | None = None,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> X86SimGpuReport:
    """Run read-only `x86sim [--phone device] gpu --json` and return structured GPU inventory."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    args: list[str] = []
    if device is not None:
        args.extend(["--phone", _validate_device_name(device)])
    args.extend(["gpu", "--json"])
    proc = _run_x86sim(
        resolved,
        args,
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_gpu_json(proc.stdout)


def probe_x86sim_gpus(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[X86SimGpu]:
    """Run read-only `x86sim gpu list` (or `--json`) and return discovered Vulkan GPUs."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        ["gpu", "list"],
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_gpus(proc.stdout)


def probe_x86sim_device_models(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[X86SimDeviceModel]:
    """Run read-only `x86sim device models` and return supported models."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        ["device", "models"],
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_device_models(proc.stdout)


def probe_x86sim_runtimes(
    platform_filter: str = "all",
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[X86SimRuntime]:
    """Run read-only `x86sim runtime list <platform>` and return Apple catalog runtimes."""
    if not isinstance(platform_filter, str) or platform_filter not in _VALID_RUNTIME_PLATFORMS:
        valid = ", ".join(sorted(_VALID_RUNTIME_PLATFORMS))
        raise HostCheckError(
            f"Invalid x86sim runtime platform filter {platform_filter!r}; expected one of: {valid}"
        )
    cli_platform = _RUNTIME_PLATFORM_CLI_MAP[platform_filter]
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        ["runtime", "list", cli_platform],
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_runtimes(proc.stdout)


def _merged_x86sim_env(env_overrides: Mapping[str, str] | None = None) -> dict[str, str]:
    merged = dict(os.environ)
    if env_overrides:
        merged.update(env_overrides)
    return merged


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
    except (RuntimeError, OSError) as exc:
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
    except (RuntimeError, OSError) as exc:
        raise HostCheckError(f"Failed to resolve x86sim devicemodels directory: {exc}") from exc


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


class NativeSimulatorClient:
    """High-level Linux-native iOS 27.2+ Simulator client backed by external `x86sim`."""

    def __init__(
        self,
        *,
        binary_path: Path | str | None = None,
        paths: SimboxPaths | None = None,
        env_overrides: Mapping[str, str] | None = None,
    ) -> None:
        self._paths = paths or SimboxPaths()
        self._binary_override = binary_path
        self._env_overrides = dict(env_overrides) if env_overrides is not None else None

    @property
    def binary(self) -> Path:
        return resolve_x86sim_binary(self._binary_override, paths=self._paths)

    def _run(
        self,
        args: Sequence[str],
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
    ) -> subprocess.CompletedProcess[str]:
        return _run_x86sim(
            self.binary,
            args,
            timeout=timeout,
            env_overrides=self._env_overrides,
            allowed_returncodes=allowed_returncodes,
        )

    def status(self, *, no_aot: bool = False, timeout: float = 45.0) -> X86SimReadiness:
        return probe_x86sim_readiness(
            binary_path=self.binary,
            no_aot=no_aot,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )

    def list_gpus(
        self,
        *,
        device: str | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> X86SimGpuReport:
        return probe_x86sim_gpu_report(
            device=device,
            binary_path=self.binary,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )

    def set_gpu(
        self,
        device: str,
        gpu_selector: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> X86SimGpuReport:
        clean_dev = _validate_device_name(device)
        clean_gpu = _validate_gpu_selector(gpu_selector)
        set_proc = self._run(
            ["--phone", clean_dev, "gpu", "set", clean_gpu],
            timeout=timeout,
        )
        # Future x86sim builds may emit structured JSON directly; otherwise preserve
        # setter mutation/restart cues alongside the read-only inventory report.
        stripped = set_proc.stdout.strip()
        if stripped.startswith("{"):
            with contextlib.suppress(HostCheckError):
                return parse_x86sim_gpu_json(stripped)
        report = self.list_gpus(device=clean_dev, timeout=timeout)
        combined = f"{set_proc.stdout}\n{set_proc.stderr}".lower()
        needs_restart = report.needs_restart or ("restart" in combined)
        unchanged_cue = ("already" in combined) or ("unchanged" in combined)
        changed = report.changed or needs_restart or (not unchanged_cue)
        if changed != report.changed or needs_restart != report.needs_restart:
            return replace(report, changed=changed, needs_restart=needs_restart)
        return report

    def list_models(
        self,
        *,
        platform_filter: str | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> list[X86SimDeviceModel]:
        models = probe_x86sim_device_models(
            binary_path=self.binary,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )
        if platform_filter is None or platform_filter.strip().lower() == "all":
            return models
        wanted = platform_filter.strip().lower()
        aliases = {"xros": "visionos"}
        wanted = aliases.get(wanted, wanted)
        return [m for m in models if m.platform.lower() == wanted]

    def list_runtimes(
        self,
        platform_filter: str = "ios",
        *,
        timeout: float = 60.0,
    ) -> list[X86SimRuntime]:
        if not isinstance(platform_filter, str) or platform_filter not in _VALID_RUNTIME_PLATFORMS:
            valid = ", ".join(sorted(_VALID_RUNTIME_PLATFORMS))
            raise HostCheckError(
                f"Invalid platform filter {platform_filter!r}; expected one of: {valid}"
            )
        cli_platform = _RUNTIME_PLATFORM_CLI_MAP[platform_filter]
        proc = self._run(
            ["runtime", "list", cli_platform, "--json"],
            timeout=timeout,
        )
        return parse_x86sim_runtimes_json(proc.stdout)

    def fetch_runtime(
        self,
        build: str,
        *,
        min_free_gb: float = DEFAULT_X86SIM_MIN_RUNTIME_FREE_GB,
        timeout: float = DEFAULT_X86SIM_FETCH_TIMEOUT,
    ) -> Path:
        clean_build = _validate_build_id(build)
        clean_timeout = _validate_timeout(timeout)
        clean_min_gb = _validate_timeout(
            min_free_gb, label="min_free_gb", max_value=_MAX_MIN_FREE_GB
        )
        data_dir = _x86sim_data_dir(self._env_overrides)
        probe_dir = _nearest_existing_ancestor(data_dir)
        try:
            usage = shutil.disk_usage(probe_dir)
        except OSError as exc:
            raise IphoneBridgeError(f"Failed to check disk space in {probe_dir}: {exc}") from exc
        required_bytes = int(clean_min_gb * (1024**3))
        if usage.free < required_bytes:
            raise DiskSpaceError(
                f"Insufficient free disk space in {data_dir} to fetch runtime {clean_build} "
                f"({usage.free / (1024**3):.1f} GiB free, need >= {clean_min_gb:.1f} GiB peak)",
                path=data_dir,
                required_bytes=required_bytes,
                available_bytes=usage.free,
                hint="Free space in XDG_DATA_HOME/x86sim or remove an unused runtime first.",
            )
        try:
            data_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to prepare x86sim data directory {data_dir}: {exc}"
            ) from exc
        proc = self._run(["runtime", "fetch", clean_build], timeout=clean_timeout)
        last_line = next(
            (line.strip() for line in reversed(proc.stdout.splitlines()) if line.strip()),
            "",
        )
        if last_line and not _has_control_chars(last_line):
            candidate = Path(last_line)
            if candidate.is_absolute():
                return candidate
        return data_dir / "runtimes"

    def list_devices(self, *, timeout: float = DEFAULT_X86SIM_TIMEOUT) -> list[X86SimDevice]:
        proc = self._run(["device", "list", "--json"], timeout=timeout)
        return parse_x86sim_devices_json(proc.stdout)

    def create_device(
        self,
        name: str,
        model: str,
        *,
        gpu: str | None = None,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_name = _validate_device_name(name)
        clean_model = _validate_model_name(model)
        clean_gpu = _validate_gpu_selector(gpu) if gpu is not None else None
        proc = self._run(
            ["device", "create", "--model", clean_model, clean_name],
            timeout=timeout,
        )
        gpu_report: X86SimGpuReport | None = None
        if clean_gpu is not None:
            gpu_report = self.set_gpu(clean_name, clean_gpu, timeout=DEFAULT_X86SIM_TIMEOUT)
        return {
            "name": clean_name,
            "model": clean_model,
            "path": proc.stdout.strip(),
            "gpu": gpu_report.to_dict() if gpu_report is not None else None,
        }

    def delete_device(
        self,
        name: str,
        *,
        stop: bool = False,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_name = _validate_device_name(name)
        args = ["device", "delete", clean_name, "--json"]
        if stop:
            args.insert(3, "--stop")
        proc = self._run(args, timeout=timeout)
        try:
            doc = _strict_json_loads(proc.stdout)
            if isinstance(doc, dict):
                return doc
        except (json.JSONDecodeError, ValueError):
            pass
        return {"name": clean_name, "deleted": True}

    def start_device(
        self,
        name: str,
        *,
        wait_home: bool = True,
        wait_slot_seconds: int = 0,
        home_timeout: float = DEFAULT_X86SIM_BOOT_TIMEOUT,
        gpu: str | None = None,
    ) -> NativeBootResult:
        clean_name = _validate_device_name(name)
        clean_wait_slot = _validate_non_neg_int(
            wait_slot_seconds, label="wait_slot_seconds", max_value=3600
        )
        clean_home_timeout = _validate_timeout(home_timeout, label="home_timeout")

        if gpu is not None:
            self.set_gpu(clean_name, gpu)

        t0 = time.monotonic()
        start_args = ["start", clean_name]
        if clean_wait_slot > 0:
            start_args.extend(["--wait", str(clean_wait_slot)])
        start_proc = self._run(start_args, timeout=max(60.0, float(clean_wait_slot) + 60.0))

        reached_home = False
        if wait_home:
            wait_secs = max(1, math.ceil(clean_home_timeout))
            self._run(
                ["--phone", clean_name, "wait", "home", str(wait_secs)],
                timeout=min(_MAX_TIMEOUT_SECONDS, clean_home_timeout + 30.0),
            )
            reached_home = True

        elapsed = time.monotonic() - t0
        if not wait_home:
            return NativeBootResult(
                device=clean_name,
                elapsed_seconds=elapsed,
                reached_home=False,
                state="running",
                memory_mb=None,
                gpu_name=None,
                output=start_proc.stdout.strip(),
            )
        dev_info: X86SimDevice | None = None
        try:
            dev_info = next((d for d in self.list_devices() if d.name == clean_name), None)
        except SimboxError:
            dev_info = None
        return NativeBootResult(
            device=clean_name,
            elapsed_seconds=elapsed,
            reached_home=reached_home or (dev_info.home if dev_info else False),
            state=dev_info.state if dev_info else "running",
            memory_mb=dev_info.memory_mb if dev_info else None,
            gpu_name=dev_info.gpu_name if dev_info else None,
            output=start_proc.stdout.strip(),
        )

    def stop_device(self, name: str, *, timeout: float = 60.0) -> str:
        clean_name = _validate_device_name(name)
        proc = self._run(["stop", clean_name], timeout=timeout)
        return proc.stdout.strip()

    def install_app(
        self,
        name: str,
        app_path: Path | str,
        *,
        timeout: float = 300.0,
    ) -> str:
        clean_name = _validate_device_name(name)
        local_path = _validate_path(app_path, "app bundle/archive")
        try:
            resolved_app = local_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"App path does not exist: {local_path}",
                hint="Pass a valid .app bundle, .ipa, .xcarchive, or archive path.",
            ) from exc
        proc = self._run(["--phone", clean_name, "install", str(resolved_app)], timeout=timeout)
        return proc.stdout.strip()

    def launch_app(
        self,
        name: str,
        bundle_id: str,
        *,
        terminate_existing: bool = False,
        timeout: float = 60.0,
    ) -> str:
        clean_name = _validate_device_name(name)
        clean_bid = _validate_bundle_id(bundle_id)
        args = ["--phone", clean_name, "launch"]
        if terminate_existing:
            args.append("--terminate-running-process")
        args.append(clean_bid)
        proc = self._run(args, timeout=timeout)
        return proc.stdout.strip()

    def open_url(self, name: str, url: str, *, timeout: float = 60.0) -> str:
        clean_name = _validate_device_name(name)
        clean_url = _validate_url(url)
        proc = self._run(["--phone", clean_name, "openurl", clean_url], timeout=timeout)
        return proc.stdout.strip()

    def screenshot(
        self,
        name: str,
        out_path: Path | str,
        *,
        scale: int | None = None,
        timeout: float = 30.0,
    ) -> Path:
        """Capture PNG in a private 0o700 staging dir, validate RFC 2083, and publish atomically."""
        from simbox.iphone import (
            _backup_regular_file_in_dir,
            _open_dir_anchored,
            _private_staging_dir,
            _rollback_screenshot_commits,
            _screenshot_dir_lock,
            _verify_published_paths,
            _verify_staged_identity,
        )

        clean_name = _validate_device_name(name)
        clean_timeout = _validate_timeout(timeout)
        target = _validate_path(out_path, "screenshot output")
        if scale is not None:
            clean_scale = _validate_non_neg_int(scale, label="scale", max_value=8)
            if clean_scale < 1:
                raise IphoneBridgeError("Screenshot --scale must be between 1 and 8")
        else:
            clean_scale = None

        if os.path.islink(target):
            raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {target}")
        dest_name = target.name
        if (
            not dest_name
            or dest_name in {".", ".."}
            or "/" in dest_name
            or "\\" in dest_name
            or len(dest_name.encode("utf-8")) > 255
        ):
            raise IphoneBridgeError(f"Invalid screenshot filename: {target!r}")

        try:
            resolved_parent = target.parent.resolve()
            dir_fd = _open_dir_anchored(resolved_parent, create=True, resolve=False)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Failed to prepare screenshot output directory for {target}: {exc}"
            ) from exc

        dest = resolved_parent / dest_name
        created_backups: list[str] = []
        preserved_backup_names: set[str] = set()
        try:
            try:
                existing = os.lstat(dest_name, dir_fd=dir_fd)
            except FileNotFoundError:
                existing = None
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Failed to inspect screenshot output path {dest}: {exc}"
                ) from exc
            if existing is not None:
                if stat.S_ISLNK(existing.st_mode):
                    raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {dest}")
                if stat.S_ISDIR(existing.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a file path, not a directory: {dest}"
                    )
                if not stat.S_ISREG(existing.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a regular file: {dest}"
                    )

            with _private_staging_dir(dir_fd, resolved_parent) as (
                stage_dir,
                stage_fd,
                allocated_temps,
            ):
                tmp_name = f".simbox-shot-{os.getpid()}-{secrets.token_hex(6)}.png"
                allocated_temps.append(tmp_name)
                tmp_path = stage_dir / tmp_name

                args = ["--phone", clean_name, "screenshot", str(tmp_path)]
                if clean_scale is not None:
                    args.extend(["--scale", str(clean_scale)])
                self._run(args, timeout=clean_timeout)

                is_valid, png_meta, validated_sig = validate_png_file_with_identity(
                    tmp_name, dir_fd=stage_fd
                )
                if not is_valid or validated_sig is None:
                    reason = (
                        png_meta.get("reason") or png_meta.get("error") or "invalid PNG"
                        if isinstance(png_meta, dict)
                        else "invalid PNG"
                    )
                    raise IphoneBridgeError(
                        f"Captured native screenshot failed RFC 2083 PNG validation: {reason}"
                    )

                commit_log: list[list[Any]] = []
                with _screenshot_dir_lock(dir_fd):
                    try:
                        backup_name: str | None = None
                        try:
                            candidate_bak = f".simbox-bak-{os.getpid()}-{secrets.token_hex(6)}.tmp"
                            orig_id = _backup_regular_file_in_dir(
                                dir_fd, dest_name, candidate_bak, created_backups
                            )
                            if orig_id is not None:
                                backup_name = candidate_bak
                            tmp_id = _verify_staged_identity(stage_fd, tmp_name, validated_sig)
                            commit_entry: list[Any] = [
                                dest_name,
                                dest,
                                backup_name,
                                orig_id,
                                tmp_id,
                                False,
                            ]
                            if backup_name is not None:
                                preserved_backup_names.add(backup_name)
                            commit_log.append(commit_entry)
                            os.replace(tmp_name, dest_name, src_dir_fd=stage_fd, dst_dir_fd=dir_fd)
                            commit_entry[5] = True
                        except OSError as exc:
                            if exc.errno == errno.EISDIR:
                                raise IphoneBridgeError(
                                    f"Screenshot destination is a directory: {dest}"
                                ) from exc
                            raise IphoneBridgeError(
                                f"Failed to save native screenshot to {dest}: {exc}"
                            ) from exc
                        _verify_published_paths(
                            dir_fd, resolved_parent, [(dest_name, dest, tmp_id)]
                        )
                        preserved_backup_names.clear()
                    except BaseException as commit_exc:
                        _rollback_screenshot_commits(
                            dir_fd,
                            resolved_parent,
                            commit_log,
                            preserved_backup_names,
                            commit_exc,
                        )
                        raise
            return dest
        finally:
            try:
                for bak_name in created_backups:
                    if bak_name in preserved_backup_names:
                        continue
                    try:
                        os.unlink(bak_name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        logger.warning(
                            "Failed to remove screenshot backup %s: %s",
                            resolved_parent / bak_name,
                            exc,
                        )
            finally:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)

    def fold(
        self,
        name: str,
        *,
        posture: str | None = None,
        angle: float | None = None,
        ms: int = 600,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Set hinge angle or posture on a dual-display device (iPhone Duo)."""
        clean_name = _validate_device_name(name)
        if (posture is None) == (angle is None):
            raise IphoneBridgeError(
                "Specify exactly one of posture or angle",
                hint=(
                    "Use --posture <folded|unfolded|half-portrait|half-landscape> "
                    "OR --angle <0..180>."
                ),
            )
        clean_ms = _validate_non_neg_int(ms, label="ms", max_value=10_000)

        if posture is not None:
            key = posture.strip().lower()
            if key not in _POSTURE_TO_DEGREES:
                valid = ", ".join(sorted(_POSTURE_TO_DEGREES))
                raise IphoneBridgeError(
                    f"Unsupported foldable posture {posture!r}; expected one of: {valid}"
                )
            target_deg = _POSTURE_TO_DEGREES[key]
        else:
            assert angle is not None
            if isinstance(angle, bool) or not isinstance(angle, (int, float)):
                raise IphoneBridgeError(
                    f"angle must be a number between 0 and 180, got {_safe_int_repr(angle)}"
                )
            try:
                target_deg = float(angle)
            except OverflowError as exc:
                raise IphoneBridgeError(
                    "angle is too large to represent as a finite float"
                ) from exc
            if not math.isfinite(target_deg) or not (0.0 <= target_deg <= 180.0):
                raise IphoneBridgeError(f"angle must be between 0 and 180, got {target_deg!r}")
            if target_deg == 0.0:
                target_deg = 0.0

        raw_cmd = f"hinge {target_deg:g} {clean_ms}"
        proc = self._run(["--phone", clean_name, "raw", raw_cmd], timeout=timeout)
        return {
            "device": clean_name,
            "angle": target_deg,
            "posture": posture,
            "ms": clean_ms,
            "output": proc.stdout.strip(),
        }

    def aot_status(self, *, timeout: float = 60.0) -> dict[str, Any]:
        proc = self._run(["aot", "status", "--json"], timeout=timeout)
        try:
            doc = _strict_json_loads(proc.stdout)
        except (json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Failed to parse x86sim aot status JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise HostCheckError("x86sim aot status JSON root must be an object")
        return doc

    def aot_update(self, *, timeout: float = 1800.0) -> str:
        proc = self._run(["aot", "update"], timeout=timeout)
        return proc.stdout.strip()

    def benchmark(
        self,
        name: str,
        *,
        samples: int = 3,
        fps_seconds: int = 3,
        timeout: float = 120.0,
    ) -> NativeBenchmarkResult:
        """Measure screenshot latency, FPS, GPU backend, and RAM footprint on a booted device."""
        clean_name = _validate_device_name(name)
        clean_timeout = _validate_timeout(timeout)
        clean_samples = _validate_non_neg_int(
            samples, label="samples", max_value=MAX_BENCHMARK_SAMPLES
        )
        if clean_samples < 1:
            raise IphoneBridgeError("samples must be >= 1")
        clean_fps_secs = _validate_non_neg_int(fps_seconds, label="fps_seconds", max_value=30)
        if clean_fps_secs < 1:
            raise IphoneBridgeError("fps_seconds must be >= 1")

        devices = self.list_devices(timeout=min(clean_timeout, DEFAULT_X86SIM_TIMEOUT))
        dev = next((d for d in devices if d.name == clean_name), None)
        if dev is None:
            raise IphoneBridgeError(
                f"Native simulator device {clean_name!r} not found",
                hint="Run 'simbox native devices' to list devices.",
            )
        if dev.state != "running":
            raise IphoneBridgeError(
                f"Native simulator device {clean_name!r} is {dev.state!r} (must be running)",
                hint=f"Boot it first with 'simbox native boot {clean_name}'.",
            )

        shot_samples: list[float] = []
        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix="simbox-native-bench-"))
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to create temporary directory for benchmark screenshots: {exc}"
            ) from exc
        try:
            for idx in range(clean_samples):
                sample_path = tmp_dir / f"sample-{idx}.png"
                t0 = time.monotonic()
                try:
                    self.screenshot(clean_name, sample_path, timeout=min(clean_timeout, 30.0))
                finally:
                    with contextlib.suppress(OSError):
                        sample_path.unlink(missing_ok=True)
                shot_samples.append((time.monotonic() - t0) * 1000.0)
        finally:
            with contextlib.suppress(OSError):
                shutil.rmtree(tmp_dir)

        fps_val: float | None = None
        try:
            fps_proc = self._run(
                ["--phone", clean_name, "fps", str(clean_fps_secs)],
                timeout=float(clean_fps_secs) + 15.0,
            )
            match = _FPS_NUMBER_RE.search(fps_proc.stdout)
            if match:
                parsed_fps = _coerce_finite_float(float(match.group(1)))
                if parsed_fps is not None and parsed_fps >= 0.0:
                    fps_val = parsed_fps
        except SubprocessError:
            fps_val = None

        vendor = classify_gpu_vendor(name=dev.gpu_name or "")
        return NativeBenchmarkResult(
            device=dev.name,
            model=dev.model,
            os_version=dev.os_version,
            gpu_name=dev.gpu_name,
            gpu_vendor=vendor,
            gpu_buffers=dev.gpu_buffers,
            memory_mb=dev.memory_mb,
            gpu_memory_mb=dev.gpu_memory_mb,
            processes=dev.processes,
            screenshot_samples_ms=tuple(shot_samples),
            screenshot_median_ms=statistics.median(shot_samples),
            fps=fps_val,
        )
