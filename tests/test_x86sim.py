from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import struct
import subprocess
from pathlib import Path

import pytest

from simbox.errors import (
    ChecksumMismatchError,
    DiskSpaceError,
    EngineInstallError,
    HostCheckError,
    IphoneBridgeError,
    SubprocessError,
)
from simbox.paths import SimboxPaths, find_x86sim_binary
from simbox.x86sim import (
    NativeBenchmarkResult,
    NativeBootResult,
    NativeSimulatorClient,
    X86SimDevice,
    X86SimDeviceModel,
    X86SimGpu,
    X86SimInstallStatus,
    X86SimRuntime,
    build_x86sim_argv,
    check_x86sim_host_supported,
    classify_gpu_vendor,
    describe_gpu_transport,
    get_x86sim_status,
    install_x86sim,
    parse_x86sim_check_json,
    parse_x86sim_device_models,
    parse_x86sim_devices_json,
    parse_x86sim_gpu_json,
    parse_x86sim_gpus,
    parse_x86sim_runtimes,
    parse_x86sim_runtimes_json,
    probe_x86sim_device_models,
    probe_x86sim_gpus,
    probe_x86sim_readiness,
    probe_x86sim_runtimes,
    resolve_x86sim_binary,
    select_x86sim_release,
    setup_x86sim_xcode_parts,
    setup_x86sim_xcode_parts_from_vm,
)

SAMPLE_CHECK_JSON = json.dumps(
    {
        "schema": 1,
        "ready": False,
        "checks": [
            {
                "name": "Processor",
                "level": "ok",
                "detail": "AMD Ryzen 7 PRO 5850U with Radeon Graphics, 16 threads",
            },
            {"name": "Linux kernel", "level": "ok", "detail": "7.2.15-4-omarchy"},
            {"name": "Memory", "level": "warn", "detail": "15 GB"},
            {"name": "Graphics (Vulkan)", "level": "ok", "detail": "drivers: radeon"},
            {"name": "GPU buffers (AMD)", "level": "ok", "detail": "shared through /dev/udmabuf"},
            {"name": "Darling", "level": "ok", "detail": "runs without root (user namespace)"},
            {
                "name": "GPU for phones",
                "level": "ok",
                "detail": "AMD Radeon Graphics (RADV RENOIR) · integrated (2 usable)",
            },
            {"name": "Translator", "level": "ok", "detail": "installed, uses the AOT images"},
            {
                "name": "Apple's simulator parts",
                "level": "fail",
                "detail": (
                    "Apple's simulator parts (SimulatorHID, CoreSimulatorBridge) are not set up"
                ),
                "fix": "x86sim dev setup sdk --xip <Xcode.xip>",
            },
            {
                "name": "Runtimes",
                "level": "fail",
                "detail": "none installed",
                "fix": "x86sim runtime fetch 24B8117",
            },
        ],
        "limits": {
            "can_boot": False,
            "usage": {"mem_available_mb": 1391},
            "reasons": [
                "1.4 GB of memory available, a boot needs 3.0 GB free (X86SIM_MIN_FREE_MEM)"
            ],
        },
    }
)

SAMPLE_GPU_OUTPUT = """
   #  type        name
   0  integrated  AMD Radeon Graphics (RADV RENOIR)  [auto]
      00000000-0400-0000-0000-000000000000,1002:1638  (radv Mesa 26.2.5-arch1.1)
   1  cpu         llvmpipe
      cpu  (llvmpipe Mesa 26.2.5 (LLVM 20.1.2))
"""

SAMPLE_MODELS_OUTPUT = """
iPhone 18 Pro                      iPhone19,2   1206x2622 @3x
iPhone 18 Pro Max                  iPhone19,3   1320x2868 @3x
iPad Pro 13-inch (M5) (16GB)       iPad17,4     2064x2752 @2x
iPhone Duo                         iPhone19,4   1398x2034 @3x
Apple Vision Pro                   RealityDevice14,1 3840x2160 @2x  visionOS
"""

SAMPLE_RUNTIMES_OUTPUT = """
24B91016s    iOS 27.2 Simulator Runtime                  8.3 GB
24B8117      iOS 27.2 Simulator Runtime                  8.3 GB
24S118       watchOS 27.2 Simulator Runtime              3.9 GB
24K150       tvOS 27.2 Simulator Runtime                 512 MB
"""


def test_parse_x86sim_check_json_host_capable_missing_assets() -> None:
    report = parse_x86sim_check_json(SAMPLE_CHECK_JSON, binary_path=Path("/opt/x86sim.AppImage"))
    assert report.ready is False
    assert report.host_capable is True
    assert report.udmabuf_shared is True
    assert report.rootless_darling is True
    assert report.aot_available is True
    assert report.can_boot_now is False
    assert report.mem_available_mb == 1391
    assert report.missing_assets == ("Apple's simulator parts", "Runtimes")
    assert len(report.boot_blockers) == 1
    payload = report.to_dict()
    assert payload["host_capable"] is True
    assert payload["udmabuf_shared"] is True


def test_parse_x86sim_check_json_host_failure_marks_incapable() -> None:
    doc = json.loads(SAMPLE_CHECK_JSON)
    doc["checks"].append({"name": "Darling", "level": "fail", "detail": "userns blocked"})
    report = parse_x86sim_check_json(json.dumps(doc))
    assert report.host_capable is False


@pytest.mark.parametrize(
    "bad_json",
    [
        "not json",
        "[]",
        json.dumps({"schema": 2, "ready": True, "checks": []}),
        json.dumps({"schema": True, "ready": True, "checks": []}),
        json.dumps({"schema": 1, "ready": "yes", "checks": []}),
        json.dumps({"schema": 1, "ready": True, "checks": "oops"}),
        json.dumps(
            {"schema": 1, "ready": True, "checks": [{"name": "x", "level": "bad", "detail": ""}]}
        ),
    ],
)
def test_parse_x86sim_check_json_rejects_malformed(bad_json: str) -> None:
    with pytest.raises(HostCheckError):
        parse_x86sim_check_json(bad_json)


def test_parse_x86sim_gpus() -> None:
    gpus = parse_x86sim_gpus(SAMPLE_GPU_OUTPUT)
    assert len(gpus) == 2
    assert gpus[0].index == 0
    assert gpus[0].gpu_type == "integrated"
    assert gpus[0].name == "AMD Radeon Graphics (RADV RENOIR)"
    assert gpus[0].is_auto is True
    assert gpus[0].device_id == "00000000-0400-0000-0000-000000000000,1002:1638"
    assert gpus[0].driver == "radv Mesa 26.2.5-arch1.1"
    assert gpus[1].gpu_type == "cpu"
    assert gpus[1].is_auto is False


def test_parse_x86sim_device_models() -> None:
    models = parse_x86sim_device_models(SAMPLE_MODELS_OUTPUT)
    assert len(models) == 5
    duo = next(m for m in models if m.name == "iPhone Duo")
    assert duo.identifier == "iPhone19,4"
    assert duo.resolution == "1398x2034"
    assert duo.scale == 3
    assert duo.platform == "iOS"
    vp = next(m for m in models if m.name == "Apple Vision Pro")
    assert vp.platform == "visionOS"
    assert vp.scale == 2


def test_parse_x86sim_runtimes() -> None:
    runtimes = parse_x86sim_runtimes(SAMPLE_RUNTIMES_OUTPUT)
    assert [r.build for r in runtimes] == ["24B91016s", "24B8117", "24S118", "24K150"]
    assert runtimes[0].size_gb == 8.3
    assert runtimes[3].size_gb == 0.5


def test_parsers_are_linear_on_pathological_whitespace() -> None:
    huge = "x" + (" " * 262_144) + "@3x\n"
    assert parse_x86sim_gpus(huge) == []
    assert parse_x86sim_device_models(huge) == []
    assert parse_x86sim_runtimes(huge) == []


def test_build_x86sim_argv_appimage_vs_binary() -> None:
    assert build_x86sim_argv(Path("/tmp/x86sim-0.12.6-x86_64.AppImage"), ["check", "--json"]) == [
        "/tmp/x86sim-0.12.6-x86_64.AppImage",
        "x86sim",
        "check",
        "--json",
    ]
    assert build_x86sim_argv(Path("/usr/local/bin/x86sim"), ["gpu", "list"]) == [
        "/usr/local/bin/x86sim",
        "gpu",
        "list",
    ]


def test_resolve_x86sim_binary_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("simbox.paths.shutil.which", lambda _name: None)
    with pytest.raises(HostCheckError, match="x86sim binary not found"):
        resolve_x86sim_binary()

    with pytest.raises(HostCheckError, match="Invalid x86sim binary path"):
        resolve_x86sim_binary("/tmp/bad\x00bin")

    non_exec = tmp_path / "x86sim"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    non_exec.chmod(0o644)
    with pytest.raises(HostCheckError, match="not an executable regular file"):
        resolve_x86sim_binary(non_exec)

    non_exec.chmod(0o755)
    assert resolve_x86sim_binary(non_exec) == non_exec.resolve()


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        0,
        -1.0,
        math.nan,
        math.inf,
        pytest.param(10**5000, id="huge-int"),
    ],
)
def test_probe_rejects_invalid_timeout(tmp_path: Path, bad_timeout: object) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    with pytest.raises(HostCheckError):
        probe_x86sim_readiness(binary_path=exe, timeout=bad_timeout)  # type: ignore[arg-type]


def test_probe_wrappers_with_fake_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim-0.12.6-x86_64.AppImage"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)

    captured: list[tuple[list[str], str]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        env = kwargs.get("env")
        assert isinstance(env, dict)
        captured.append((list(argv), env.get("LC_ALL", "")))
        if argv[-2:] == ["check", "--json"]:
            return subprocess.CompletedProcess(argv, 1, SAMPLE_CHECK_JSON, "")
        if argv[-2:] == ["gpu", "list"]:
            return subprocess.CompletedProcess(argv, 0, SAMPLE_GPU_OUTPUT, "")
        if argv[-2:] == ["device", "models"]:
            return subprocess.CompletedProcess(argv, 0, SAMPLE_MODELS_OUTPUT, "")
        if argv[-3:] == ["runtime", "list", "ios"]:
            return subprocess.CompletedProcess(argv, 0, SAMPLE_RUNTIMES_OUTPUT, "")
        return subprocess.CompletedProcess(argv, 2, "", "unexpected command")

    monkeypatch.setattr("simbox.x86sim.subprocess.run", fake_run)

    readiness = probe_x86sim_readiness(binary_path=exe)
    assert readiness.host_capable is True
    assert readiness.ready is False

    gpus = probe_x86sim_gpus(binary_path=exe)
    assert gpus[0].is_auto is True

    models = probe_x86sim_device_models(binary_path=exe)
    assert any(m.identifier == "iPhone19,4" for m in models)

    runtimes = probe_x86sim_runtimes("ios", binary_path=exe)
    assert any(r.build == "24B91016s" for r in runtimes)

    assert all(lc == "C" for _argv, lc in captured)

    with pytest.raises(HostCheckError, match="Invalid x86sim runtime platform filter"):
        probe_x86sim_runtimes("--inject", binary_path=exe)


def test_probe_readiness_raises_on_nonzero_nonone_or_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)

    monkeypatch.setattr(
        "simbox.x86sim.subprocess.run",
        lambda argv, **_kw: subprocess.CompletedProcess(argv, 2, "", "boom"),
    )
    with pytest.raises(SubprocessError, match="exit code 2"):
        probe_x86sim_readiness(binary_path=exe)

    def raise_timeout(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, 5.0)

    monkeypatch.setattr("simbox.x86sim.subprocess.run", raise_timeout)
    with pytest.raises(SubprocessError, match="timed out"):
        probe_x86sim_readiness(binary_path=exe, timeout=5.0)


def _minimal_valid_png() -> bytes:
    import struct
    import zlib

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x80\x40")
    return (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    )


def _fake_elf64_x86_64_bytes(extra: bytes = b"fake-appimage-payload") -> bytes:
    """Build a complete, structurally valid 64-bit x86-64 ELF header + 1 program header."""
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1  # EV_CURRENT
    # e_type=2 (ET_EXEC), e_machine=62 (EM_X86_64), e_version=1, e_entry=0,
    # e_phoff=64, e_shoff=0, e_flags=0, e_ehsize=64, e_phentsize=56, e_phnum=1,
    # e_shentsize=0, e_shnum=0, e_shstrndx=0
    struct.pack_into("<HHIQQQIHHHHHH", hdr, 16, 2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = b"\x00" * 56
    return bytes(hdr) + phdr + extra


@pytest.mark.parametrize(
    ("pci", "name", "driver", "gpu_type", "expected"),
    [
        ("10de:2b85", "NVIDIA GeForce RTX 5090", "NVIDIA 570.0", "discrete", "nvidia"),
        ("1002:1638", "AMD Radeon Graphics (RADV RENOIR)", "radv Mesa", "integrated", "amd"),
        ("8086:56a0", "Intel(R) Arc(tm) A770 Graphics", "anv Mesa", "discrete", "intel"),
        ("10005:0000", "llvmpipe (LLVM 20.1.2)", "llvmpipe", "cpu", "cpu"),
        ("1af4:1050", "Virtio GPU Venus", "venus", "virtual", "virtual"),
        ("", "Intel Iris Xe Graphics", "", "integrated", "intel"),
        ("", "NVIDIA RTX 4070", "", "discrete", "nvidia"),
        ("", "Unknown Accelerator", "", "other", "other"),
    ],
)
def test_classify_gpu_vendor_and_transport(
    pci: str, name: str, driver: str, gpu_type: str, expected: str
) -> None:
    assert classify_gpu_vendor(pci=pci, name=name, driver=driver, gpu_type=gpu_type) == expected
    assert "VK_EXT_external_memory_host" in describe_gpu_transport("nvidia")
    assert "/dev/udmabuf" in describe_gpu_transport("amd", udmabuf_shared=True)
    assert "mirrored" in describe_gpu_transport("amd", udmabuf_shared=False)
    assert "Intel ANV" in describe_gpu_transport("intel")
    assert "lavapipe" in describe_gpu_transport("cpu")


def test_check_x86sim_host_supported_across_arches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("simbox.x86sim.platform.system", lambda: "Linux")
    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "x86_64")
    ok, note, _hint = check_x86sim_host_supported()
    assert ok is True
    assert "x86_64" in note

    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "aarch64")
    ok_arm, note_arm, hint_arm = check_x86sim_host_supported()
    assert ok_arm is False
    assert "ARM64" in note_arm
    assert "macos27-arm64" in hint_arm

    monkeypatch.setattr("simbox.x86sim.platform.system", lambda: "Darwin")
    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "arm64")
    ok_mac, note_mac, _ = check_x86sim_host_supported()
    assert ok_mac is False
    assert "Darwin" in note_mac


def test_fuseless_appimage_sets_extract_and_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim-0.12.6-x86_64.AppImage"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    monkeypatch.delenv("APPIMAGE_EXTRACT_AND_RUN", raising=False)
    monkeypatch.setattr("simbox.x86sim.has_usable_fuse", lambda: False)

    seen_env: dict[str, str] = {}

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        env = kwargs.get("env")
        assert isinstance(env, dict)
        seen_env.update(env)
        return subprocess.CompletedProcess(argv, 0, SAMPLE_GPU_OUTPUT, "")

    monkeypatch.setattr("simbox.x86sim.subprocess.run", fake_run)
    probe_x86sim_gpus(binary_path=exe)
    assert seen_env.get("APPIMAGE_EXTRACT_AND_RUN") == "1"


def test_select_x86sim_release_and_install_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    monkeypatch.setattr("simbox.x86sim.platform.system", lambda: "Linux")
    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "x86_64")

    payload = _fake_elf64_x86_64_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    releases = [
        {
            "tag_name": "v0.13.0-rc1",
            "draft": False,
            "prerelease": True,
            "published_at": "2026-12-11T00:00:00Z",
            "assets": [
                {
                    "name": "x86sim-0.13.0-rc1-x86_64.AppImage",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.13.0-rc1/x86sim-0.13.0-rc1-x86_64.AppImage",
                    "size": len(payload),
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.13.0-rc1/SHA256SUMS",
                    "size": 100,
                },
            ],
        },
        {
            "tag_name": "v0.12.6",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-12-10T09:40:40Z",
            "assets": [
                {
                    "name": "x86sim-0.12.6-x86_64.AppImage",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.12.6/x86sim-0.12.6-x86_64.AppImage",
                    "size": len(payload),
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.12.6/SHA256SUMS",
                    "size": 100,
                },
            ],
        },
    ]
    sel = select_x86sim_release(releases)
    assert sel.tag == "v0.12.6"
    sel_pre = select_x86sim_release(releases, include_prerelease=True)
    assert sel_pre.tag == "v0.13.0-rc1"

    paths = SimboxPaths(tmp_path / "simbox-home")
    monkeypatch.setattr(
        "simbox.x86sim.shutil.disk_usage",
        lambda _p: type(
            "U", (), {"total": 100 * 1024**3, "used": 10 * 1024**3, "free": 90 * 1024**3}
        )(),
    )

    def fake_download(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{digest}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(payload)
        return dest

    monkeypatch.setattr("simbox.x86sim._fetch_x86sim_releases", lambda **_kw: releases)
    monkeypatch.setattr("simbox.x86sim._download_x86sim_file", fake_download)

    status = install_x86sim(paths)
    assert status.installed is True
    assert status.tag == "v0.12.6"
    assert status.sha256 == digest
    assert status.binary_path is not None and status.binary_path.is_file()

    # Subsequent non-forced call is idempotent without re-downloading.
    monkeypatch.setattr(
        "simbox.x86sim._download_x86sim_file",
        lambda *_a, **_kw: pytest.fail("should not re-download"),
    )
    again = install_x86sim(paths)
    assert again.tag == "v0.12.6"

    # Bad checksum raises ChecksumMismatchError and cleans up staging.
    def bad_download(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{'0' * 64}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(payload)
        return dest

    monkeypatch.setattr("simbox.x86sim._download_x86sim_file", bad_download)
    with pytest.raises(ChecksumMismatchError):
        install_x86sim(paths, force=True)

    # Non-ELF payload raises EngineInstallError.
    html = b"<html>not an elf</html>"
    html_sha = hashlib.sha256(html).hexdigest()

    def html_download(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{html_sha}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(html)
        return dest

    monkeypatch.setattr("simbox.x86sim._download_x86sim_file", html_download)
    with pytest.raises(EngineInstallError, match="not a valid ELF"):
        install_x86sim(paths, force=True)

    # Low disk space raises DiskSpaceError before fetching.
    monkeypatch.setattr(
        "simbox.x86sim.shutil.disk_usage",
        lambda _p: type("U", (), {"total": 100, "used": 99, "free": 1})(),
    )
    with pytest.raises(DiskSpaceError):
        install_x86sim(paths, force=True)

    # ARM64 host fails closed before network/disk operations.
    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "aarch64")
    with pytest.raises(EngineInstallError, match="ARM64"):
        install_x86sim(paths, force=True)


def test_parse_json_schemas_gpu_runtimes_devices() -> None:
    gpu_doc = json.dumps(
        {
            "schema": 1,
            "phone": "iphone18",
            "gpu": "auto",
            "gpu_label": "Auto",
            "renders_on": "NVIDIA GeForce RTX 4090",
            "running": True,
            "changed": False,
            "needs_restart": False,
            "gpus": [
                {
                    "index": 0,
                    "id": "uuid-0,10de:2684",
                    "uuid": "uuid-0",
                    "pci": "10de:2684",
                    "name": "NVIDIA GeForce RTX 4090",
                    "type": "discrete",
                    "driver": "NVIDIA 570.86",
                    "usable": True,
                    "auto": True,
                }
            ],
        }
    )
    rep = parse_x86sim_gpu_json(gpu_doc)
    assert rep.auto_gpu is not None
    assert rep.auto_gpu.vendor == "nvidia"
    assert rep.phone == "iphone18"

    rt_doc = json.dumps(
        {
            "schema": 1,
            "runtimes": [
                {
                    "version": "27.2",
                    "build": "24B8117",
                    "name": "iOS 27.2 Simulator Runtime",
                    "gb": 8.3,
                    "platform": "ios",
                    "beta": False,
                    "alt_of": "",
                    "downloaded": True,
                }
            ],
        }
    )
    rts = parse_x86sim_runtimes_json(rt_doc)
    assert len(rts) == 1
    assert rts[0].downloaded is True

    dev_doc = json.dumps(
        {
            "schema": 1,
            "phones": [
                {
                    "id": "device-a64-iphone18",
                    "name": "iphone18",
                    "model": "iPhone 18 Pro",
                    "os": "27.2",
                    "installed": True,
                    "state": "running",
                    "home": True,
                    "responsive": True,
                    "hung": False,
                    "memory_mb": 980.4,
                    "gpu_memory_mb": 140.2,
                    "cpu_pct": 12.5,
                    "processes": 92,
                    "uptime_ms": 14200,
                    "path": "/tmp/dev",
                    "gpu_name": "AMD Radeon Graphics (RADV RENOIR)",
                    "gpu_buffers": "shared",
                }
            ],
            "limits": None,
        }
    )
    devs = parse_x86sim_devices_json(dev_doc)
    assert len(devs) == 1
    assert devs[0].name == "iphone18"
    assert devs[0].memory_mb == pytest.approx(980.4)


def test_native_simulator_client_end_to_end_and_screenshot_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    valid_png = _minimal_valid_png()

    devices_json = json.dumps(
        {
            "schema": 1,
            "phones": [
                {
                    "id": "device-a64-iphone18",
                    "name": "iphone18",
                    "model": "iPhone 18 Pro",
                    "os": "27.2",
                    "installed": True,
                    "state": "running",
                    "home": True,
                    "responsive": True,
                    "hung": False,
                    "memory_mb": 950.0,
                    "gpu_memory_mb": 120.0,
                    "cpu_pct": 8.0,
                    "processes": 88,
                    "uptime_ms": 14500,
                    "path": str(tmp_path / "dev"),
                    "gpu_name": "Intel(R) Arc(tm) Graphics",
                    "gpu_buffers": "direct",
                }
            ],
            "limits": None,
        }
    )

    calls: list[list[str]] = []

    def fake_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        args = argv[1:]
        if args == ["device", "list", "--json"]:
            return subprocess.CompletedProcess(argv, 0, devices_json, "")
        if args[:2] == ["start", "iphone18"]:
            return subprocess.CompletedProcess(argv, 0, "booting (pid 1234)\n", "")
        if args[:4] == ["--phone", "iphone18", "wait", "home"]:
            return subprocess.CompletedProcess(argv, 0, "home\n", "")
        if args[:3] == ["--phone", "iphone18", "screenshot"]:
            Path(args[3]).write_bytes(valid_png)
            return subprocess.CompletedProcess(argv, 0, "", "")
        if args[:3] == ["--phone", "iphone18", "fps"]:
            return subprocess.CompletedProcess(argv, 0, "59.8 fps\n", "")
        if args[:3] == ["--phone", "iphone18", "raw"]:
            return subprocess.CompletedProcess(argv, 0, "ok\n", "")
        if args[:3] == ["runtime", "list", "xros"]:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps({"schema": 1, "runtimes": []}), ""
            )
        return subprocess.CompletedProcess(argv, 0, "ok\n", "")

    monkeypatch.setattr("simbox.x86sim.subprocess.run", fake_run)
    client = NativeSimulatorClient(binary_path=exe)

    # visionos maps to xros in x86sim CLI
    assert client.list_runtimes("visionos") == []

    boot = client.start_device("iphone18")
    assert boot.reached_home is True
    assert boot.memory_mb == 950.0

    # Valid screenshot atomically written
    out_png = tmp_path / "shots" / "screen.png"
    saved = client.screenshot("iphone18", out_png)
    assert saved == out_png.resolve()
    assert out_png.read_bytes() == valid_png

    # Symlink screenshot destination rejected
    symlink_dst = tmp_path / "shots" / "link.png"
    symlink_dst.symlink_to(out_png)
    with pytest.raises(IphoneBridgeError, match="symlink"):
        client.screenshot("iphone18", symlink_dst)

    # Fold control + validation
    fold_res = client.fold("iphone18", posture="unfolded")
    assert fold_res["angle"] == 180.0
    assert any("hinge 180 600" in c for c in calls)
    with pytest.raises(IphoneBridgeError):
        client.fold("iphone18", posture="folded", angle=90.0)
    with pytest.raises(IphoneBridgeError):
        client.fold("iphone18", angle=200.0)

    # Benchmark
    bench = client.benchmark("iphone18", samples=2, fps_seconds=2)
    assert bench.gpu_vendor == "intel"
    assert bench.fps == pytest.approx(59.8)
    assert len(bench.screenshot_samples_ms) == 2

    # Corrupt PNG is rejected and does not overwrite destination
    def bad_shot_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if argv[1:4] == ["--phone", "iphone18", "screenshot"]:
            Path(argv[4]).write_bytes(b"not a png")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr("simbox.x86sim.subprocess.run", bad_shot_run)
    with pytest.raises(IphoneBridgeError, match="RFC 2083"):
        client.screenshot("iphone18", out_png)
    assert out_png.read_bytes() == valid_png


def test_setup_xcode_parts_local_and_from_vm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    pkg = tmp_path / "XcodeSystemResources.pkg"
    pkg.write_bytes(b"xar!fake")

    seen: list[list[str]] = []

    def fake_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        seen.append(list(argv))
        return subprocess.CompletedProcess(
            argv, 0, "Apple's simulator parts: CoreSimulator 1174\n", ""
        )

    monkeypatch.setattr("simbox.x86sim.subprocess.run", fake_run)
    res = setup_x86sim_xcode_parts(pkg, binary_path=exe)
    assert "CoreSimulator" in res["applesim_output"]
    assert seen[-1][1:4] == ["ctl", "xip", "applesim"]

    class FakeSsh:
        def run(self, _cmd: str, **_kw: object) -> subprocess.CompletedProcess[str]:
            out = (
                "PKG=/Applications/Xcode.app/Contents/Resources/Packages/XcodeSystemResources.pkg\n"
                "V68=/Applications/Xcode.app/Contents/V68.usdz\n"
            )
            return subprocess.CompletedProcess(["ssh"], 0, out, "")

        def run_stdout_to_file(
            self, cmd: str, dest: Path, *, max_bytes: int, timeout: float = 60.0
        ) -> int:
            assert max_bytes > 0 and timeout > 0
            data = b"usdz-bytes" if "V68.usdz" in cmd else b"xar!pkg"
            dest.write_bytes(data)
            return len(data)

    dm_dir = tmp_path / "devicemodels"
    vm_res = setup_x86sim_xcode_parts_from_vm(
        FakeSsh(),  # type: ignore[arg-type]
        binary_path=exe,
        env_overrides={"X86SIM_DEVICEMODELS": str(dm_dir)},
    )
    assert vm_res["source"].startswith("vm:")
    assert (dm_dir / "V68.usdz").read_bytes() == b"usdz-bytes"


def test_doctor_native_ios_check_and_cli_native_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from simbox.cli import main
    from simbox.doctor import Severity, _check_native_ios

    paths = SimboxPaths(tmp_path / "home")
    # ARM64 host gets clean OK note recommending KVM macos27-arm64
    monkeypatch.setattr("simbox.x86sim.platform.system", lambda: "Linux")
    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "aarch64")
    chk_arm = _check_native_ios(paths, (), udmabuf_ok=False)
    assert chk_arm.severity is Severity.OK
    assert "macos27-arm64" in chk_arm.detail

    # x86_64 NVIDIA host without x86sim installed mentions direct zero-copy transport
    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "x86_64")
    chk_nv = _check_native_ios(
        paths,
        ({"device_name": "NVIDIA RTX 4080", "vendor_id": "0x10de", "driver_name": "NVIDIA"},),
        udmabuf_ok=False,
    )
    assert chk_nv.severity is Severity.OK
    assert "VK_EXT_external_memory_host" in chk_nv.detail

    # CLI: engine status --backend x86sim --json
    fake_x = X86SimInstallStatus(
        installed=False,
        binary_path=None,
        host_supported=True,
        host_note="Linux x86_64",
    )
    monkeypatch.setattr("simbox.cli.get_x86sim_status", lambda _p: fake_x)
    assert main(["engine", "status", "--backend", "x86sim", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["backend"] == "x86sim"
    assert payload["installed"] is False

    # CLI: engine install --backend x86sim rejects --from-source
    assert main(["engine", "install", "--backend", "x86sim", "--from-source", "--json"]) == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert "--from-source" in err_payload["error"]

    # CLI: native setup-xcode requires exactly one source
    assert main(["native", "setup-xcode", "--json"]) == 1
    err_setup = json.loads(capsys.readouterr().out)
    assert err_setup["ok"] is False
    assert "Specify exactly one Xcode source" in err_setup["error"]

    # CLI: get_x86sim_status works with default paths
    assert get_x86sim_status(paths).installed is False


def test_review_fixes_security_numerics_fuse_and_parsers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from simbox.x86sim import (
        X86SimReadiness,
        _download_x86sim_file,
        _fetch_x86sim_releases,
        _run_x86sim,
        _verify_elf64_x86_64,
        has_usable_fuse,
    )

    # 1. Darling failure with "user namespace" substring must classify as "unavailable".
    fail_darling = json.dumps(
        {
            "schema": 1,
            "ready": False,
            "checks": [
                {
                    "name": "Darling",
                    "level": "fail",
                    "detail": "user namespace disabled (kernel.unprivileged_userns_clone=0)",
                }
            ],
        }
    )
    parsed_darling = parse_x86sim_check_json(fail_darling)
    assert parsed_darling.darling_mode == "unavailable"

    # 2. Extreme numeric inputs never raise raw OverflowError or CPython 4300-digit ValueError.
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    client = NativeSimulatorClient(binary_path=exe)
    with pytest.raises(HostCheckError, match="<="):
        client.fetch_runtime("24B8117", min_free_gb=1e308)
    with pytest.raises(HostCheckError, match="<="):
        client.fetch_runtime("24B8117", timeout=1e20)
    with pytest.raises(HostCheckError, match="non-negative integer"):
        client.benchmark("iphone18", samples=-(10**5000))
    with pytest.raises(HostCheckError, match="<="):
        client.benchmark("iphone18", samples=10**5000)
    with pytest.raises(HostCheckError, match="finite number"):
        client.benchmark("iphone18", timeout=float("inf"))

    # Over-9-digit GPU index ignored safely without ValueError.
    huge_gpu_text = f"{'9' * 5000} discrete BadGPU\n"
    assert parse_x86sim_gpus(huge_gpu_text) == []

    # 3. Negative zero normalized to 0.0 in fold().
    seen_cmds: list[list[str]] = []

    def fake_run_fold(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

    monkeypatch.setattr("simbox.x86sim.subprocess.run", fake_run_fold)
    res_fold = client.fold("duo", angle=-0.0, ms=250)
    assert res_fold["angle"] == 0.0
    assert not str(res_fold["angle"]).startswith("-")
    assert "hinge 0 250" in seen_cmds[-1]

    # 4. create_device validates --gpu BEFORE creating the device (zero orphan device on disk).
    seen_cmds.clear()
    with pytest.raises(HostCheckError, match="Invalid GPU selector"):
        client.create_device("iphone18", "iPhone 18 Pro", gpu="--bad-flag")
    assert seen_cmds == []

    # 5. list_models trims whitespace before checking "all".
    monkeypatch.setattr(
        "simbox.x86sim.probe_x86sim_device_models",
        lambda **_kw: [
            X86SimDeviceModel("iPhone 18 Pro", "iPhone19,2", "1206x2622", 3, "iOS"),
        ],
    )
    assert len(client.list_models(platform_filter="  ALL  ")) == 1

    # 6. _run_x86sim rejects '=' in env_overrides keys and auto-retries AppImage on libfuse.so.2.
    with pytest.raises(HostCheckError, match="Invalid environment override"):
        _run_x86sim(exe, ["check"], env_overrides={"BAD=KEY": "1"})

    appimage = tmp_path / "x86sim-0.12.6-x86_64.AppImage"
    appimage.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    appimage.chmod(0o755)
    fuse_attempts: list[dict[str, str]] = []

    def fake_run_fuse(
        cmd: list[str], *, env: dict[str, str], **_kw: object
    ) -> subprocess.CompletedProcess[str]:
        fuse_attempts.append(dict(env))
        if env.get("APPIMAGE_EXTRACT_AND_RUN") != "1":
            return subprocess.CompletedProcess(
                cmd,
                127,
                "",
                "dlopen(): error loading libfuse.so.2\nAppImages require FUSE to run.",
            )
        return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

    with monkeypatch.context() as mp:
        mp.setattr("simbox.x86sim.has_usable_fuse", lambda: True)
        mp.setattr("simbox.x86sim.subprocess.run", fake_run_fuse)
        retried = _run_x86sim(appimage, ["check"])
    assert retried.returncode == 0
    assert len(fuse_attempts) == 2
    assert "APPIMAGE_EXTRACT_AND_RUN" not in fuse_attempts[0]
    assert fuse_attempts[1]["APPIMAGE_EXTRACT_AND_RUN"] == "1"

    # Real has_usable_fuse() returns False when /dev/fuse is R/W char dev but libfuse2 is absent.
    with monkeypatch.context() as mp:
        mp.setattr(
            "simbox.x86sim.os.stat",
            lambda _p: type("S", (), {"st_mode": stat.S_IFCHR | 0o666})(),
        )
        mp.setattr("simbox.x86sim.os.access", lambda _p, _m: True)
        mp.setattr("simbox.x86sim._has_libfuse2", lambda: False)
        assert has_usable_fuse() is False

    # 7. ELF ET_REL and truncated 20-byte ELF rejected by _verify_elf64_x86_64.
    trunc_elf = tmp_path / "trunc.AppImage"
    trunc_elf.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 62))
    with pytest.raises(EngineInstallError, match="complete 64-byte header"):
        _verify_elf64_x86_64(trunc_elf)

    bad_elf = tmp_path / "rel.AppImage"
    bad_hdr = bytearray(_fake_elf64_x86_64_bytes())
    struct.pack_into("<H", bad_hdr, 16, 1)  # ET_REL
    bad_elf.write_bytes(bytes(bad_hdr))
    with pytest.raises(EngineInstallError, match="unexpected ELF type"):
        _verify_elf64_x86_64(bad_elf)

    # 8. "assets": null does not raise TypeError in select_x86sim_release.
    with pytest.raises(EngineInstallError, match="missing x86sim-"):
        select_x86sim_release([{"tag_name": "v0.12.6", "assets": None}], tag="v0.12.6")

    # 9. HTTP helpers translate ValueError / UnicodeDecodeError into EngineInstallError.
    class BadOpener:
        def open(self, *_a: object, **_kw: object) -> object:
            raise ValueError("malformed redirect header")

    monkeypatch.setattr("simbox.engine._build_url_opener", lambda _hosts: BadOpener())
    with pytest.raises(EngineInstallError, match="malformed redirect header"):
        _fetch_x86sim_releases(timeout=5.0)
    with pytest.raises(EngineInstallError, match="malformed redirect header"):
        _download_x86sim_file(
            "https://github.com/x86sim/x86sim/releases/download/v0.12.6/SHA256SUMS",
            tmp_path / "out.txt",
            max_bytes=1024,
            timeout=5.0,
        )

    # 10. SIMBOX_X86SIM_BIN invalid override does NOT fall through to managed binary.
    paths = SimboxPaths(tmp_path / "simbox-home")
    managed_bin = paths.x86sim_current_link / "x86sim.AppImage"
    managed_bin.parent.mkdir(parents=True, exist_ok=True)
    managed_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    managed_bin.chmod(0o755)
    monkeypatch.setenv("SIMBOX_X86SIM_BIN", str(tmp_path / "nonexistent-x86sim"))
    assert find_x86sim_binary(paths) is None
    with pytest.raises(HostCheckError, match="SIMBOX_X86SIM_BIN"):
        resolve_x86sim_binary(paths=paths)

    # 11. Invalid X86SIM_DATA (~nonexistent_user) raises HostCheckError, not raw RuntimeError.
    bad_client = NativeSimulatorClient(
        binary_path=exe,
        env_overrides={"X86SIM_DATA": "~simbox_definitely_nonexistent_user_xyz/data"},
    )
    with pytest.raises(HostCheckError, match="Failed to expand"):
        bad_client.fetch_runtime("24B8117")

    # 12. _format_native_readiness only says "missing assets" when missing_assets is non-empty.
    from simbox.cli import _format_native_benchmark, _format_native_readiness

    readiness_no_missing = X86SimReadiness(
        binary_path=None,
        ready=False,
        host_capable=True,
        udmabuf_shared=False,
        rootless_darling=True,
        aot_available=True,
        can_boot_now=False,
        mem_available_mb=512,
        checks=(),
        missing_assets=(),
    )
    assert "NOT READY" in _format_native_readiness(readiness_no_missing)
    assert "missing assets" not in _format_native_readiness(readiness_no_missing)

    bench_empty_os = NativeBenchmarkResult(
        device="d1",
        model="iPhone 18 Pro",
        os_version="",
        gpu_name="GPU",
        gpu_vendor="amd",
        gpu_buffers="Shared",
        memory_mb=100.0,
        gpu_memory_mb=10.0,
        processes=10,
        screenshot_samples_ms=(100.0,),
        screenshot_median_ms=100.0,
        fps=60.0,
    )
    assert "unknown OS" in _format_native_benchmark(bench_empty_os)


def test_screenshot_private_staging_reason_and_fifo_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    client = NativeSimulatorClient(binary_path=exe)

    # FIFO destination must be rejected.
    fifo_path = tmp_path / "target.fifo"
    os.mkfifo(fifo_path)
    with pytest.raises(IphoneBridgeError, match="regular file"):
        client.screenshot("iphone18", fifo_path)

    # Corrupt PNG propagates real RFC 2083 validation reason (not generic "invalid PNG")
    # and stages inside a private 0o700 directory.
    observed_stage_parents: list[Path] = []

    def fake_corrupt_shot(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        out_file = Path(cmd[-1])
        observed_stage_parents.append(out_file.parent)
        mode = stat.S_IMODE(out_file.parent.stat().st_mode)
        assert mode == 0o700
        out_file.write_bytes(b"not-a-png-header" * 8)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("simbox.x86sim.subprocess.run", fake_corrupt_shot)
    out_png = tmp_path / "shot.png"
    with pytest.raises(IphoneBridgeError, match="invalid_png_signature"):
        client.screenshot("iphone18", out_png)
    assert not out_png.exists()
    assert observed_stage_parents and not observed_stage_parents[0].exists()


def test_install_x86sim_upgrade_rollback_and_backup_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("simbox.x86sim.platform.system", lambda: "Linux")
    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "x86_64")
    monkeypatch.setattr(
        "simbox.x86sim.shutil.disk_usage",
        lambda _p: type(
            "U", (), {"total": 100 * 1024**3, "used": 10 * 1024**3, "free": 90 * 1024**3}
        )(),
    )

    payload_v1 = _fake_elf64_x86_64_bytes(b"v1-body")
    sha_v1 = hashlib.sha256(payload_v1).hexdigest()
    payload_v2 = _fake_elf64_x86_64_bytes(b"v2-body")
    sha_v2 = hashlib.sha256(payload_v2).hexdigest()

    def _rel(tag: str, ver: str) -> list[dict[str, object]]:
        return [
            {
                "tag_name": tag,
                "name": f"x86sim {tag}",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-10T00:00:00Z",
                "assets": [
                    {
                        "name": f"x86sim-{ver}-x86_64.AppImage",
                        "browser_download_url": (
                            f"https://github.com/x86sim/x86sim/releases/download/{tag}/"
                            f"x86sim-{ver}-x86_64.AppImage"
                        ),
                        "size": 1024,
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": (
                            f"https://github.com/x86sim/x86sim/releases/download/{tag}/SHA256SUMS"
                        ),
                        "size": 128,
                    },
                ],
            }
        ]

    paths = SimboxPaths(tmp_path / "simbox-home")
    monkeypatch.setattr(
        "simbox.x86sim._fetch_x86sim_releases", lambda **_kw: _rel("v0.12.6", "0.12.6")
    )

    def dl_v1(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{sha_v1}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(payload_v1)
        return dest

    monkeypatch.setattr("simbox.x86sim._download_x86sim_file", dl_v1)
    st1 = install_x86sim(paths)
    assert st1.tag == "v0.12.6"

    # Upgrade to v0.12.7 fails during manifest write -> current link rolls back to v0.12.6.
    monkeypatch.setattr(
        "simbox.x86sim._fetch_x86sim_releases", lambda **_kw: _rel("v0.12.7", "0.12.7")
    )

    def dl_v2(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{sha_v2}  x86sim-0.12.7-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(payload_v2)
        return dest

    monkeypatch.setattr("simbox.x86sim._download_x86sim_file", dl_v2)
    real_atomic_write = __import__(
        "simbox.x86sim", fromlist=["atomic_write_json"]
    ).atomic_write_json

    def fail_top_manifest(path: Path, data: object) -> None:
        if path == paths.x86sim_manifest_file:
            raise OSError("simulated ENOSPC")
        real_atomic_write(path, data)

    monkeypatch.setattr("simbox.x86sim.atomic_write_json", fail_top_manifest)
    with pytest.raises(EngineInstallError, match="simulated ENOSPC"):
        install_x86sim(paths)

    after_fail = get_x86sim_status(paths)
    assert after_fail.installed is True
    assert after_fail.tag == "v0.12.6"
    assert (paths.x86sim_current_link / "x86sim.AppImage").read_bytes() == payload_v1
    assert not (paths.x86sim_releases_dir / "0.12.7").exists()


def test_doctor_native_ios_installed_and_cli_full_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from simbox.cli import main
    from simbox.doctor import Severity, _check_native_ios
    from simbox.x86sim import X86SimCheckItem, X86SimGpuReport, X86SimReadiness

    paths = SimboxPaths(tmp_path / "home")
    monkeypatch.setattr("simbox.x86sim.platform.system", lambda: "Linux")
    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "x86_64")

    # Zero-padded uppercase vendor_id 0X000010DE classifies as NVIDIA.
    chk_nv_pad = _check_native_ios(
        paths,
        ({"device_name": "GPU", "vendor_id": "0X000010DE", "driver_name": ""},),
        udmabuf_ok=False,
    )
    assert "VK_EXT_external_memory_host" in chk_nv_pad.detail

    # get_x86sim_status OSError -> Severity.WARN (does not crash doctor).
    monkeypatch.setattr(
        "simbox.x86sim.get_x86sim_status",
        lambda _p: (_ for _ in ()).throw(OSError("permission denied")),
    )
    chk_err = _check_native_ios(paths, (), udmabuf_ok=False)
    assert chk_err.severity is Severity.WARN
    assert "permission denied" in chk_err.detail

    # Installed & ready -> Severity.OK.
    fake_bin = tmp_path / "x86sim.AppImage"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    monkeypatch.setattr(
        "simbox.x86sim.get_x86sim_status",
        lambda _p: X86SimInstallStatus(
            installed=True,
            binary_path=fake_bin,
            version="0.12.6",
            tag="v0.12.6",
            host_supported=True,
        ),
    )
    monkeypatch.setattr(
        "simbox.x86sim.probe_x86sim_readiness",
        lambda **_kw: X86SimReadiness(
            binary_path=fake_bin,
            ready=True,
            host_capable=True,
            udmabuf_shared=True,
            rootless_darling=True,
            aot_available=True,
            can_boot_now=True,
            mem_available_mb=8192,
            checks=(X86SimCheckItem("Darling", "ok", "user namespace"),),
            gpu_summary="AMD RADV",
            darling_mode="userns",
        ),
    )
    # Default passive check does NOT invoke probe_x86sim_readiness (avoids AppImage launch).
    chk_passive = _check_native_ios(paths, (), udmabuf_ok=True)
    assert chk_passive.severity is Severity.OK
    assert "installed" in chk_passive.summary
    assert "Passive check" in chk_passive.detail

    # Explicit live probe -> Severity.OK when ready and can_boot_now.
    chk_ready = _check_native_ios(paths, (), udmabuf_ok=True, probe_live=True)
    assert chk_ready.severity is Severity.OK
    assert "x86sim ready" in chk_ready.summary

    # Explicit live probe -> Severity.WARN when prerequisites ready=True but can_boot_now=False!
    monkeypatch.setattr(
        "simbox.x86sim.probe_x86sim_readiness",
        lambda **_kw: X86SimReadiness(
            binary_path=fake_bin,
            ready=True,
            host_capable=True,
            udmabuf_shared=True,
            rootless_darling=True,
            aot_available=True,
            can_boot_now=False,
            mem_available_mb=1400,
            boot_blockers=("1.4 GB free < 3.0 GB floor",),
            checks=(X86SimCheckItem("Darling", "ok", "user namespace"),),
            gpu_summary="AMD RADV",
            darling_mode="userns",
        ),
    )
    chk_blocked = _check_native_ios(paths, (), udmabuf_ok=True, probe_live=True)
    assert chk_blocked.severity is Severity.WARN
    assert "boot blocked" in chk_blocked.summary
    assert "1.4 GB free" in chk_blocked.summary

    # CLI: setup-xcode --from-vm with --user/--port/--json (verifies SSH config plumbing).
    captured_vm_calls: list[dict[str, object]] = []

    def fake_setup_from_vm(ssh_client: object, **kw: object) -> dict[str, object]:
        captured_vm_calls.append({"ssh": ssh_client, **kw})
        return {
            "source": (
                "vm:/Applications/Xcode.app/Contents/Resources/Packages/XcodeSystemResources.pkg"
            ),
            "applesim_output": "extracted",
            "models_extracted": [],
            "models_warning": None,
        }

    monkeypatch.setattr("simbox.cli.setup_x86sim_xcode_parts_from_vm", fake_setup_from_vm)
    assert (
        main(
            [
                "native",
                "setup-xcode",
                "--from-vm",
                "macos27",
                "--user",
                "dev",
                "--port",
                "2229",
                "--json",
            ]
        )
        == 0
    )
    out_vm = json.loads(capsys.readouterr().out)
    assert out_vm["ok"] is True
    assert captured_vm_calls and captured_vm_calls[0]["ssh"].config.user == "dev"  # type: ignore[union-attr]
    assert captured_vm_calls[0]["ssh"].config.port == 2229  # type: ignore[union-attr]

    # CLI: setup-xcode rejects SSH options without --from-vm and rejects empty --xip "".
    assert main(["native", "setup-xcode", "--xip", "/tmp/x.xip", "--port", "2229", "--json"]) == 1
    assert "only valid with --from-vm" in json.loads(capsys.readouterr().out)["error"]
    assert main(["native", "setup-xcode", "--xip", "", "--json"]) == 1
    assert "cannot be empty" in json.loads(capsys.readouterr().out)["error"]

    # CLI: full dispatch of remaining native subcommands + "ok": True precedence.
    class StubClient:
        def __init__(self, **_kw: object) -> None:
            pass

        def status(self, **_kw: object) -> X86SimReadiness:
            return X86SimReadiness(
                binary_path=fake_bin,
                ready=True,
                host_capable=True,
                udmabuf_shared=True,
                rootless_darling=True,
                aot_available=True,
                can_boot_now=True,
                mem_available_mb=8192,
                checks=(),
                darling_mode="userns",
            )

        def list_gpus(self, **_kw: object) -> X86SimGpuReport:
            return X86SimGpuReport(gpus=(X86SimGpu(0, "integrated", "AMD RADV", is_auto=True),))

        def set_gpu(self, device: str, gpu_selector: str, **_kw: object) -> X86SimGpuReport:
            return X86SimGpuReport(gpus=(), phone=device, configured_gpu=gpu_selector)

        def list_runtimes(self, _platform: str) -> list[X86SimRuntime]:
            return [X86SimRuntime("24B8117", "iOS 27.2", 8.3, "27.2", "ios", False, "", True)]

        def fetch_runtime(self, build: str, **_kw: object) -> Path:
            return tmp_path / build

        def list_models(self, **_kw: object) -> list[X86SimDeviceModel]:
            return [X86SimDeviceModel("iPhone 18 Pro", "iPhone19,2", "1206x2622", 3, "iOS")]

        def list_devices(self) -> list[X86SimDevice]:
            return [
                X86SimDevice(
                    id="a64-p1",
                    name="p1",
                    model="iPhone 18 Pro",
                    os_version="27.2",
                    installed=True,
                    state="running",
                    home=True,
                    responsive=True,
                    hung=False,
                    memory_mb=1200.0,
                    gpu_memory_mb=32.0,
                    cpu_pct=5.0,
                    processes=80,
                    uptime_ms=10000,
                    path="/tmp/p1",
                )
            ]

        def create_device(self, name: str, model: str, **_kw: object) -> dict[str, object]:
            return {"name": name, "model": model, "path": "/tmp/p1", "gpu": None}

        def delete_device(self, name: str, **_kw: object) -> dict[str, object]:
            # Deliberately return "ok": False to verify CLI envelope forces "ok": True.
            return {"name": name, "deleted": True, "ok": False}

        def start_device(self, name: str, **_kw: object) -> NativeBootResult:
            return NativeBootResult(name, 14.2, True, "running", 2048.0, "AMD RADV")

        def stop_device(self, name: str) -> str:
            return f"stopped {name}"

        def install_app(self, _name: str, _app: Path, **_kw: object) -> str:
            return "installed"

        def launch_app(self, _name: str, _bid: str, **_kw: object) -> str:
            return "pid 42"

        def open_url(self, _name: str, _url: str, **_kw: object) -> str:
            return "opened"

        def screenshot(self, _name: str, out: Path, **_kw: object) -> Path:
            return out

        def fold(self, name: str, **_kw: object) -> dict[str, object]:
            return {
                "device": name,
                "angle": 180.0,
                "posture": "unfolded",
                "ms": 600,
                "output": "ok",
            }

        def aot_status(self) -> dict[str, object]:
            return {"built": True, "ok": False}

        def aot_update(self, **_kw: object) -> str:
            return "updated"

        def benchmark(self, name: str, **_kw: object) -> NativeBenchmarkResult:
            return NativeBenchmarkResult(
                device=name,
                model="iPhone 18 Pro",
                os_version="27.2",
                gpu_name="AMD RADV",
                gpu_vendor="amd",
                gpu_buffers="Shared",
                memory_mb=2400.0,
                gpu_memory_mb=32.0,
                processes=90,
                screenshot_samples_ms=(350.0, 360.0),
                screenshot_median_ms=355.0,
                fps=60.0,
            )

    monkeypatch.setattr("simbox.cli.NativeSimulatorClient", StubClient)
    for argv in (
        ["native", "status", "--json"],
        ["native", "gpus", "--json"],
        ["native", "gpus", "--device", "p1", "--set", "cpu", "--json"],
        ["native", "runtime", "list", "ios", "--json"],
        ["native", "runtime", "fetch", "24B8117", "--json"],
        ["native", "models", "--json"],
        ["native", "devices", "--json"],
        ["native", "create", "p1", "--model", "iPhone 18 Pro", "--json"],
        ["native", "delete", "p1", "--stop", "--json"],
        ["native", "boot", "p1", "--json"],
        ["native", "stop", "p1", "--json"],
        ["native", "install", "p1", "/tmp/App.app", "--json"],
        ["native", "launch", "p1", "com.example.app", "--json"],
        ["native", "open-url", "p1", "https://example.com", "--json"],
        ["native", "screenshot", "p1", "--out", "/tmp/shot.png", "--json"],
        ["native", "fold", "p1", "--posture", "unfolded", "--json"],
        ["native", "aot", "status", "--json"],
        ["native", "aot", "update", "--json"],
        ["native", "benchmark", "p1", "--json"],
    ):
        assert main(argv) == 0, f"CLI failed for {argv}"
        parsed = json.loads(capsys.readouterr().out)
        if isinstance(parsed, dict):
            assert parsed.get("ok") is True, f"Expected ok=True for {argv}, got {parsed}"


def test_coderabbit_major_and_minor_x86sim_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression coverage for CodeRabbit PR #11 Major & Minor findings in x86sim.py."""
    from simbox.x86sim import (
        NativeSimulatorClient,
        _x86sim_data_dir,
        _x86sim_devicemodels_dir,
    )

    monkeypatch.setattr("simbox.x86sim.platform.system", lambda: "Linux")
    monkeypatch.setattr("simbox.x86sim.platform.machine", lambda: "x86_64")
    monkeypatch.setattr(
        "simbox.x86sim.shutil.disk_usage",
        lambda _p: type(
            "U", (), {"total": 100 * 1024**3, "used": 10 * 1024**3, "free": 90 * 1024**3}
        )(),
    )

    def _make_rel(tag: str, ver: str, *, prerelease: bool = False) -> dict[str, object]:
        return {
            "tag_name": tag,
            "name": f"x86sim {tag}",
            "draft": False,
            "prerelease": prerelease,
            "published_at": "2026-12-10T00:00:00Z",
            "assets": [
                {
                    "name": f"x86sim-{ver}-x86_64.AppImage",
                    "browser_download_url": (
                        f"https://github.com/x86sim/x86sim/releases/download/{tag}/"
                        f"x86sim-{ver}-x86_64.AppImage"
                    ),
                    "size": 1024,
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": (
                        f"https://github.com/x86sim/x86sim/releases/download/{tag}/SHA256SUMS"
                    ),
                    "size": 128,
                },
            ],
        }

    # 1. Relative SIMBOX_HOME publishes a valid link-parent-relative `current` symlink.
    monkeypatch.chdir(tmp_path)
    rel_paths = SimboxPaths(Path("rel-work"))
    payload_a = _fake_elf64_x86_64_bytes(b"release-A")
    sha_a = hashlib.sha256(payload_a).hexdigest()
    payload_b = _fake_elf64_x86_64_bytes(b"release-B")
    sha_b = hashlib.sha256(payload_b).hexdigest()

    monkeypatch.setattr(
        "simbox.x86sim._fetch_x86sim_releases", lambda **_kw: [_make_rel("v0.12.5", "0.12.5")]
    )
    monkeypatch.setattr(
        "simbox.x86sim._download_x86sim_file",
        lambda url, dest, **_kw: (
            dest.write_text(f"{sha_a}  x86sim-0.12.5-x86_64.AppImage\n", encoding="utf-8")
            if url.endswith("SHA256SUMS")
            else dest.write_bytes(payload_a),
            dest,
        )[1],
    )
    st_a = install_x86sim(rel_paths)
    assert st_a.tag == "v0.12.5"
    assert os.readlink(rel_paths.x86sim_current_link) == "releases/0.12.5"
    assert get_x86sim_status(rel_paths).installed is True
    assert get_x86sim_status(rel_paths).tag == "v0.12.5"

    # 2. Install B while keeping A; SIMBOX_X86SIM_BIN -> A reports A's metadata, NOT B's,
    #    and non-forced install of B checks managed `current` independently of SIMBOX_X86SIM_BIN!
    monkeypatch.setattr(
        "simbox.x86sim._fetch_x86sim_releases", lambda **_kw: [_make_rel("v0.12.6", "0.12.6")]
    )
    monkeypatch.setattr(
        "simbox.x86sim._download_x86sim_file",
        lambda url, dest, **_kw: (
            dest.write_text(f"{sha_b}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
            if url.endswith("SHA256SUMS")
            else dest.write_bytes(payload_b),
            dest,
        )[1],
    )
    st_b = install_x86sim(rel_paths)
    assert st_b.tag == "v0.12.6"

    bin_a = (rel_paths.x86sim_releases_dir / "0.12.5" / "x86sim.AppImage").resolve()
    monkeypatch.setenv("SIMBOX_X86SIM_BIN", str(bin_a))
    status_override = get_x86sim_status(rel_paths)
    assert status_override.tag == "v0.12.5"
    assert status_override.sha256 == sha_a

    # Re-installing B without --force reuses managed B (not overridden A)!
    st_b_reused = install_x86sim(rel_paths)
    assert st_b_reused.tag == "v0.12.6"
    assert st_b_reused.sha256 == sha_b
    monkeypatch.delenv("SIMBOX_X86SIM_BIN")

    # 3. Failed symlink restore on manifest write error must NOT delete active release C!
    payload_c = _fake_elf64_x86_64_bytes(b"release-C")
    sha_c = hashlib.sha256(payload_c).hexdigest()
    monkeypatch.setattr(
        "simbox.x86sim._fetch_x86sim_releases", lambda **_kw: [_make_rel("v0.12.7", "0.12.7")]
    )
    monkeypatch.setattr(
        "simbox.x86sim._download_x86sim_file",
        lambda url, dest, **_kw: (
            dest.write_text(f"{sha_c}  x86sim-0.12.7-x86_64.AppImage\n", encoding="utf-8")
            if url.endswith("SHA256SUMS")
            else dest.write_bytes(payload_c),
            dest,
        )[1],
    )
    real_atomic_write = __import__(
        "simbox.x86sim", fromlist=["atomic_write_json"]
    ).atomic_write_json
    real_swap = __import__("simbox.x86sim", fromlist=["_atomic_swap_symlink"])._atomic_swap_symlink
    swap_calls = 0

    def swap_fail_on_rollback(link_path: Path, target: Path) -> None:
        nonlocal swap_calls
        swap_calls += 1
        if swap_calls == 2:
            raise EngineInstallError("simulated rollback symlink EIO")
        real_swap(link_path, target)

    def fail_top_manifest(path: Path, data: object) -> None:
        if path == rel_paths.x86sim_manifest_file:
            raise OSError("simulated ENOSPC")
        real_atomic_write(path, data)

    with monkeypatch.context() as mp:
        mp.setattr("simbox.x86sim.atomic_write_json", fail_top_manifest)
        mp.setattr("simbox.x86sim._atomic_swap_symlink", swap_fail_on_rollback)
        with pytest.raises(EngineInstallError, match="active link still points to"):
            install_x86sim(rel_paths)
    # Release C is still intact because `current` still points to it!
    assert (rel_paths.x86sim_current_link / "x86sim.AppImage").is_file()
    assert (rel_paths.x86sim_releases_dir / "0.12.7" / "x86sim.AppImage").read_bytes() == payload_c

    # 4. Merged-env precedence: inherited X86SIM_DATA beats per-call XDG_DATA_HOME,
    #    while devicemodels follows XDG_DATA_HOME independently of X86SIM_DATA.
    with monkeypatch.context() as mp:
        mp.setenv("X86SIM_DATA", "/small-disk")
        mp.delenv("X86SIM_DEVICEMODELS", raising=False)
        assert _x86sim_data_dir({"XDG_DATA_HOME": "/large-disk"}) == Path("/small-disk")
        assert _x86sim_devicemodels_dir({"XDG_DATA_HOME": "/large-disk"}) == Path(
            "/large-disk/x86sim/devicemodels"
        )

    # 5. GPU set/readback use `--phone NAME` (safe for device named `list`) and preserve restart!
    fake_exe = tmp_path / "x86sim"
    fake_exe.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_exe.chmod(0o755)
    client = NativeSimulatorClient(binary_path=fake_exe)
    gpu_cmds: list[list[str]] = []
    gpu_json = json.dumps(
        {
            "schema": 1,
            "phone": "list",
            "gpu": "cpu",
            "gpu_label": "CPU",
            "renders_on": "AMD",
            "running": True,
            "changed": False,
            "needs_restart": False,
            "gpus": [{"index": 0, "type": "cpu", "name": "llvmpipe", "auto": False}],
        }
    )

    def fake_gpu_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        gpu_cmds.append(list(cmd))
        if "set" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, "GPU set to cpu. Restart the phone for the change to take effect.\n", ""
            )
        return subprocess.CompletedProcess(cmd, 0, gpu_json, "")

    with monkeypatch.context() as mp:
        mp.setattr("simbox.x86sim.subprocess.run", fake_gpu_run)
        rep = client.set_gpu("list", "cpu")
    assert gpu_cmds[0][1:5] == ["--phone", "list", "gpu", "set"]
    assert gpu_cmds[1][1:4] == ["--phone", "list", "gpu"]
    assert rep.changed is True
    assert rep.needs_restart is True

    # 6. start_device(..., wait_home=False) returns immediately without calling list_devices().
    start_cmds: list[list[str]] = []

    def fake_start_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        start_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "started\n", "")

    with monkeypatch.context() as mp:
        mp.setattr("simbox.x86sim.subprocess.run", fake_start_run)
        boot_res = client.start_device("iphone18", wait_home=False)
    assert boot_res.reached_home is False
    assert len(start_cmds) == 1
    assert start_cmds[0][1:] == ["start", "iphone18"]
