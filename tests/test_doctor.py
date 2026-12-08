from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox.doctor import (
    CheckResult,
    DoctorReport,
    HostInfo,
    Severity,
    _check_disk,
    _check_engine,
    _check_host_libs,
    _check_kernel,
    _check_vulkan,
    format_doctor_report,
    parse_kernel_version,
    parse_ldconfig_libs,
    parse_meminfo,
    parse_mount_fstype,
    parse_vulkaninfo_summary,
    run_doctor,
)
from simbox.errors import HostCheckError
from simbox.paths import SimboxPaths
from simbox.profiles import get_profile


class TestKernelVersionParsing:
    @pytest.mark.parametrize(
        ("release", "expected"),
        [
            ("7.1.9", (7, 1, 9)),
            ("7.2.0", (7, 2, 0)),
            ("7.2.15-4-omarchy", (7, 2, 15)),
            ("7.2-rc1", (7, 2, 0)),
            ("7.2+custom", (7, 2, 0)),
            ("7.2.0.1", (7, 2, 0)),
            ("6.12.8-arch1-1", (6, 12, 8)),
        ],
    )
    def test_valid_kernel_releases(self, release: str, expected: tuple[int, int, int]) -> None:
        assert parse_kernel_version(release) == expected

    @pytest.mark.parametrize(
        "bad_release",
        ["", "linux", "v7.2.0", "abc.def", "7.2foo", "7.2.15abc", "7.2a"],
    )
    def test_invalid_kernel_releases(self, bad_release: str) -> None:
        with pytest.raises(HostCheckError):
            parse_kernel_version(bad_release)

    def test_check_kernel_thresholds(self) -> None:
        res_old, ver_old = _check_kernel("7.1.99-arch1-1")
        assert res_old.severity is Severity.FAIL
        assert ver_old == (7, 1, 99)

        res_min, ver_min = _check_kernel("7.2.0")
        assert res_min.severity is Severity.OK
        assert ver_min == (7, 2, 0)

        res_omarchy, ver_omarchy = _check_kernel("7.2.15-4-omarchy")
        assert res_omarchy.severity is Severity.OK
        assert ver_omarchy == (7, 2, 15)


class TestMeminfoParsing:
    def test_parse_meminfo_standard(self) -> None:
        sample = """\
MemTotal:       16777216 kB
MemFree:          602236 kB
SwapTotal:      33554432 kB
SwapFree:       29896756 kB
"""
        ram_gib, swap_gib = parse_meminfo(sample)
        assert ram_gib == pytest.approx(16.0)
        assert swap_gib == pytest.approx(32.0)

    def test_parse_meminfo_without_swap(self) -> None:
        ram_gib, swap_gib = parse_meminfo("MemTotal:        8388608 kB\n")
        assert ram_gib == pytest.approx(8.0)
        assert swap_gib == 0.0

    def test_parse_meminfo_missing_memtotal(self) -> None:
        with pytest.raises(HostCheckError):
            parse_meminfo("SwapTotal: 1048576 kB\n")


class TestVulkaninfoParsing:
    def test_parse_single_radv_gpu(self) -> None:
        sample = """\
==========
VULKANINFO
==========

Devices:
========
GPU0:
\tapiVersion         = 1.4.354
\tdriverVersion      = 26.2.5
\tvendorID           = 0x1002
\tdeviceID           = 0x1638
\tdeviceType         = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
\tdeviceName         = AMD Radeon Graphics (RADV RENOIR)
\tdriverName         = radv
\tdriverInfo         = Mesa 26.2.5-arch1.1
"""
        gpus = parse_vulkaninfo_summary(sample)
        assert len(gpus) == 1
        assert gpus[0]["id"] == "GPU0"
        assert gpus[0]["device_name"] == "AMD Radeon Graphics (RADV RENOIR)"
        assert gpus[0]["driver_name"] == "radv"
        assert gpus[0]["api_version"] == "1.4.354"
        assert gpus[0]["device_type"] == "PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU"

    def test_parse_multiple_gpus_and_stops_at_next_section(self) -> None:
        sample = """\
Devices:
========
GPU0:
\tdeviceName = AMD Radeon RX 7800 XT
\tdriverName = radv
\tapiVersion = 1.4.300
\tdeviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
GPU1:
\tdeviceName = llvmpipe (LLVM 19.1.7, 256 bits)
\tdriverName = llvmpipe
\tapiVersion = 1.4.300
\tdeviceType = PHYSICAL_DEVICE_TYPE_CPU

Device Groups:
==============
Group 0:
\tdeviceName = Should Not Overwrite GPU1
Presentable Surfaces:
=====================
\tdeviceName = Also Ignored
"""
        gpus = parse_vulkaninfo_summary(sample)
        assert len(gpus) == 2
        assert gpus[0]["device_name"] == "AMD Radeon RX 7800 XT"
        assert gpus[1]["device_name"] == "llvmpipe (LLVM 19.1.7, 256 bits)"

    def test_ignores_empty_gpu_entry_without_name_or_api(self) -> None:
        sample = """\
Devices:
========
GPU0:
\tvendorID = 0x1002
GPU1:
\tdeviceName = AMD Radeon Graphics
"""
        gpus = parse_vulkaninfo_summary(sample)
        assert len(gpus) == 1
        assert gpus[0]["id"] == "GPU1"

    def test_parse_empty_vulkaninfo(self) -> None:
        assert parse_vulkaninfo_summary("ERROR: Cannot create Vulkan instance\n") == []

    @pytest.mark.parametrize("sw_name", ["lavapipe", "SwiftShader Device (Subzero)"])
    def test_check_vulkan_flags_software_renderers_and_sets_locale(self, sw_name: str) -> None:
        stdout = f"""\
Devices:
========
GPU0:
\tdeviceName = {sw_name}
\tdriverName = {sw_name.lower().split()[0]}
\tapiVersion = 1.3.290
\tdeviceType = PHYSICAL_DEVICE_TYPE_OTHER
"""
        fake_proc = subprocess.CompletedProcess(
            args=["/usr/bin/vulkaninfo", "--summary"],
            returncode=0,
            stdout=stdout,
            stderr="",
        )
        with (
            patch("simbox.doctor.shutil.which", return_value="/usr/bin/vulkaninfo"),
            patch("simbox.doctor.subprocess.run", return_value=fake_proc) as mock_run,
        ):
            check, gpus = _check_vulkan()

        assert check.severity is Severity.WARN
        assert len(gpus) == 1
        assert mock_run.call_args.kwargs["env"]["LC_ALL"] == "C"

    def test_check_vulkan_surfaces_nonzero_exit_when_no_gpus(self) -> None:
        fake_proc = subprocess.CompletedProcess(
            args=["/usr/bin/vulkaninfo", "--summary"],
            returncode=1,
            stdout="",
            stderr="ERROR_INITIALIZATION_FAILED\n",
        )
        with (
            patch("simbox.doctor.shutil.which", return_value="/usr/bin/vulkaninfo"),
            patch("simbox.doctor.subprocess.run", return_value=fake_proc),
        ):
            check, gpus = _check_vulkan()

        assert check.severity is Severity.FAIL
        assert "exit 1" in check.summary
        assert gpus == ()


class TestMountFstypeParsing:
    SAMPLE_MOUNTS = """\
rootfs / rootfs rw 0 0
/dev/mapper/omarchy_root / btrfs rw,noatime,subvol=/@ 0 0
/dev/mapper/omarchy_root /home btrfs rw,noatime,subvol=/@home 0 0
/dev/nvme0n1p4 /home/ansh/fast xfs rw,noatime 0 0
/dev/sda1 /home2 ext4 rw,relatime 0 0
/dev/sdb1 /mnt/my\\040drive btrfs rw 0 0
"""

    def test_nested_btrfs_and_xfs_longest_match(self) -> None:
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/var/lib/simbox")) == "btrfs"
        assert (
            parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home/ansh/.local/share/simbox"))
            == "btrfs"
        )
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home/ansh/fast/vms")) == "xfs"

    def test_prefix_boundary_not_confused(self) -> None:
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home2/data")) == "ext4"
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home20/data")) == "btrfs"

    def test_octal_escaped_mountpoint(self) -> None:
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/mnt/my drive/simbox")) == "btrfs"

    def test_handles_double_slash_dotdot_and_relative_paths(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("//home/ansh/fast")) == "xfs"
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home/ansh/fast/sub/..")) == "xfs"
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home2/..")) == "btrfs"
        monkeypatch.setattr(Path, "cwd", classmethod(lambda cls: Path("/home/ansh/fast")))
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("vms/disk")) == "xfs"
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("../other")) == "btrfs"

    def test_empty_mounts_returns_none(self) -> None:
        assert parse_mount_fstype("", Path("/home/ansh")) is None


class TestLdconfigParsingAndHostLibs:
    def test_extracts_64bit_libs_and_skips_32bit_including_fedora_usr_lib(self) -> None:
        sample = """\
3497 libs found in cache `/etc/ld.so.cache'
\tlibvulkan.so.1 (libc6,x86-64) => /usr/lib64/libvulkan.so.1
\tlibvulkan.so.1 (libc6) => /usr/lib32/libvulkan.so.1
\tlibonly32fedora.so.0 (libc6) => /usr/lib/libonly32fedora.so.0
\tlibonly32.so.0 (libc6) => /usr/lib32/libonly32.so.0
\tlibi386.so.1 (libc6) => /usr/lib/i386-linux-gnu/libi386.so.1
\tlibSDL3.so.0 (libc6,x86-64) => /usr/lib/libSDL3.so.0
"""
        libs = parse_ldconfig_libs(sample, machine="x86_64")
        assert "libvulkan.so.1" in libs
        assert "libSDL3.so.0" in libs
        assert "libonly32fedora.so.0" not in libs
        assert "libonly32.so.0" not in libs
        assert "libi386.so.1" not in libs

    def test_extracts_aarch64_abi_libs(self) -> None:
        sample = """\
\tlibvulkan.so.1 (libc6,AArch64) => /usr/lib/aarch64-linux-gnu/libvulkan.so.1
\tlibarm32.so.0 (libc6,hard-float) => /usr/lib/arm-linux-gnueabihf/libarm32.so.0
"""
        libs = parse_ldconfig_libs(sample, machine="aarch64")
        assert libs == {"libvulkan.so.1"}

    def test_check_host_libs_handles_nonzero_ldconfig_and_sets_locale(self) -> None:
        fake_proc = subprocess.CompletedProcess(
            args=["/sbin/ldconfig", "-p"],
            returncode=1,
            stdout="",
            stderr="Can't open cache file /etc/ld.so.cache",
        )
        with (
            patch("simbox.doctor.shutil.which", return_value="/sbin/ldconfig"),
            patch("simbox.doctor.subprocess.run", return_value=fake_proc) as mock_run,
        ):
            result = _check_host_libs()

        assert result.severity is Severity.WARN
        assert "exit 1" in result.summary
        assert "Missing 8" not in result.summary
        assert mock_run.call_args.kwargs["env"]["LC_ALL"] == "C"


class TestDoctorReportAndRunner:
    def test_report_ok_and_formatting(self) -> None:
        host = HostInfo(
            kernel_release="7.2.15-4-omarchy",
            kernel_version=(7, 2, 15),
            arch="x86_64",
            cpu_count=12,
            ram_total_gib=15.0,
            swap_total_gib=30.0,
            disk_free_gib=250.0,
            disk_fstype="btrfs",
            gpus=({"id": "GPU0", "device_name": "AMD RADV"},),
        )
        ok_report = DoctorReport(
            host=host,
            checks=(
                CheckResult("kernel", Severity.OK, "Linux 7.2.15-4-omarchy"),
                CheckResult("engine", Severity.WARN, "Not installed", fix_hint="Run install"),
            ),
            profile_name="macos27-arm64",
        )
        assert ok_report.ok is True
        assert ok_report.has_warnings is True
        formatted = format_doctor_report(ok_report)
        assert "macos27-arm64" in formatted
        assert "[OK]" in formatted
        assert "[WARN]" in formatted
        assert "READY WITH WARNINGS" in formatted

        fail_report = DoctorReport(
            host=host,
            checks=(CheckResult("kernel", Severity.FAIL, "Too old", fix_hint="Upgrade kernel"),),
        )
        assert fail_report.ok is False
        assert "FAILED" in format_doctor_report(fail_report)
        data = fail_report.to_dict()
        assert data["ok"] is False
        assert data["checks"][0]["severity"] == "fail"

    def test_run_doctor_detects_old_kernel_failure_with_targeted_mocks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        fake_kvm = tmp_path / "dev_kvm"
        fake_udmabuf = tmp_path / "dev_udmabuf"
        fake_meminfo = tmp_path / "proc_meminfo"
        fake_mounts = tmp_path / "proc_mounts"
        fake_kvm.write_text("", encoding="utf-8")
        fake_udmabuf.write_text("", encoding="utf-8")
        fake_meminfo.write_text(
            "MemTotal:       16777216 kB\nSwapTotal:       8388608 kB\n", encoding="utf-8"
        )
        fake_mounts.write_text("/dev/root / btrfs rw 0 0\n", encoding="utf-8")

        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._DEV_UDMABUF", fake_udmabuf)
        monkeypatch.setattr("simbox.doctor._PROC_MEMINFO", fake_meminfo)
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", fake_mounts)

        disk_ok = type("Usage", (), {"total": 500 * 1024**3, "used": 0, "free": 250 * 1024**3})()
        with (
            patch("simbox.doctor.platform.release", return_value="6.8.12-generic"),
            patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
            patch("simbox.doctor.shutil.which", return_value=None),
            patch(
                "simbox.doctor._check_host_libs",
                return_value=CheckResult(
                    name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                ),
            ),
        ):
            report = run_doctor(paths)

        assert report.ok is False
        kernel_check = next(c for c in report.checks if c.name == "kernel")
        assert kernel_check.severity is Severity.FAIL
        assert report.host.ram_total_gib == pytest.approx(16.0)
        assert report.host.disk_fstype == "btrfs"
        assert os.path.exists(tmp_path)

    def test_run_doctor_with_profile_does_not_crash_when_meminfo_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        fake_kvm = tmp_path / "dev_kvm"
        fake_udmabuf = tmp_path / "dev_udmabuf"
        missing_meminfo = tmp_path / "nonexistent_meminfo"
        fake_mounts = tmp_path / "proc_mounts"
        fake_kvm.write_text("", encoding="utf-8")
        fake_udmabuf.write_text("", encoding="utf-8")
        fake_mounts.write_text("/dev/root / btrfs rw 0 0\n", encoding="utf-8")

        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._DEV_UDMABUF", fake_udmabuf)
        monkeypatch.setattr("simbox.doctor._PROC_MEMINFO", missing_meminfo)
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", fake_mounts)

        disk_ok = type("Usage", (), {"total": 500 * 1024**3, "used": 0, "free": 250 * 1024**3})()
        with (
            patch("simbox.doctor.platform.release", return_value="7.2.15-4-omarchy"),
            patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
            patch("simbox.doctor.shutil.which", return_value=None),
            patch(
                "simbox.doctor._check_host_libs",
                return_value=CheckResult(
                    name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                ),
            ),
        ):
            report = run_doctor(paths, profile_name="macos27-arm64")

        res_check = next(c for c in report.checks if c.name == "resources")
        assert res_check.severity is Severity.FAIL
        assert "/proc/meminfo" in res_check.summary

    def test_check_disk_catches_oserror(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path)
        with patch("simbox.doctor.shutil.disk_usage", side_effect=OSError("stale NFS handle")):
            check, free_gib, fstype = _check_disk(paths, 80)
        assert check.severity is Severity.FAIL
        assert "stale NFS handle" in check.detail
        assert free_gib == 0.0
        assert fstype is None

    def test_check_engine_verifies_profile_required_qemu_arch(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path)
        rel = paths.engine_releases_dir / "1.0.0"
        for rel_path in (
            "bin/reims-ctl",
            "bin/reims-restore",
            "bin/reims-util",
            "qemu/bin/qemu-system-x86_64",
            "qemu/bin/reims-vgpu-compile",
        ):
            target = rel / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("#!/bin/sh\n", encoding="utf-8")
            target.chmod(0o755)
        os.symlink(Path("releases") / "1.0.0", paths.engine_current_link)

        # x86_64 profile sees qemu-system-x86_64 -> OK
        res_x64 = _check_engine(paths, profile=get_profile("macos26-x64"))
        assert res_x64.severity is Severity.OK

        # arm64 profile requires qemu-system-aarch64 -> WARN
        res_arm64 = _check_engine(paths, profile=get_profile("macos27-arm64"))
        assert res_arm64.severity is Severity.WARN
        assert "qemu-system-aarch64" in res_arm64.summary
