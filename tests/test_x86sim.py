from __future__ import annotations

import json
import math
import subprocess
import time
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
from simbox.paths import SimboxPaths
from simbox.x86sim import (
    NativeSimulatorClient,
    X86SimInstallStatus,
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
    t0 = time.monotonic()
    assert parse_x86sim_gpus(huge) == []
    assert parse_x86sim_device_models(huge) == []
    assert parse_x86sim_runtimes(huge) == []
    assert time.monotonic() - t0 < 0.25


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


def _fake_elf64_x86_64_bytes() -> bytes:
    import struct

    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HH", hdr, 16, 2, 62)  # ET_EXEC, EM_X86_64
    return bytes(hdr) + b"fake-appimage-payload"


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
    with pytest.raises(IphoneBridgeError, match="symlink or directory"):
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
