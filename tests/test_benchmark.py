from __future__ import annotations

import contextlib
import json
import math
import socket
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from simbox.benchmark import (
    GpuTelemetry,
    _read_qemu_log,
    classify_smooth_verdict,
    parse_reims_qemu_log,
    run_vm_benchmark,
)
from simbox.errors import QmpError, SshError, VmError
from simbox.iphone import SshConfig
from simbox.paths import SimboxPaths
from simbox.vm import VmManager, VmRecord, register_vm


@contextlib.contextmanager
def _fake_qmp_session(
    screendump_fn: Callable[[Path, str], Path],
) -> Iterator[MagicMock]:
    fake_qmp = MagicMock()
    fake_qmp.screendump.side_effect = lambda out_path, fmt="ppm": screendump_fn(out_path, fmt)
    yield fake_qmp


_SAMPLE_REIMS_LOG = (
    "\n".join(
        [
            "reims-ctl 2026-12-08.8935e14 started macos27 at 2026-12-08 19:06:03 +0530",
            (
                "reims-vgpu INFO reims_vgpu_vulkan::device_choice: Vulkan device 0: "
                "AMD Radeon Graphics (RADV RENOIR) (integrated, 1002:1638, Vulkan 1.4, "
                "driver 0x6802005, 5.31 GiB device-local)"
            ),
            (
                "reims-vgpu INFO reims_vgpu_vulkan::rt_platform: the rt platform's device: "
                "AMD Radeon Graphics (RADV RENOIR) (1002:1638), driver radv Mesa 26.2.5-arch1.1, "
                "registry ID 0x400000000"
            ),
            (
                "reims-vgpu INFO reims_vgpu_vulkan::rt_platform: "
                "newBufferWithBytesNoCopy:length:options:deallocator:: "
                "imported as dma-buf (vkAllocateMemory failed: ERROR_INVALID_EXTERNAL_HANDLE); "
                "each such import is counted from here (rt-imports-dma-buf)"
            ),
            "reims-vgpu: rt-diag import-paths: rt-imports-scanout: pointer 0 (0 KiB), dma-buf 1",
            (
                "reims-vgpu: degradation counts: rt-dispatches-direct 400, "
                "rt-finished-pipelines 12, rt-imports-scanout 1, "
                "rt-imports-scanout-live-most 1, rt-over-copies 5, "
                "rt-over-copies-dma-buf 5, rt-pipelines-created 12"
            ),
            (
                "reims-vgpu INFO reims_vgpu::graphics: "
                "surface order: 5 command buffers named 0 buffers"
            ),
            (
                "reims-vgpu: degradation counts: rt-dispatches-direct 12607, "
                "rt-finished-pipelines 59, rt-imports-scanout 2, rt-over-copies 2558, "
                "rt-over-copies-dma-buf 2558, rt-pipelines-created 59"
            ),
            (
                "reims-vgpu INFO reims_vgpu::graphics: "
                "surface order: 64 command buffers named 0 buffers"
            ),
        ]
    )
    + "\n"
)


class TestParseReimsQemuLog:
    def test_parses_real_reims_log_counters_and_ignores_benign_dmabuf_info(self) -> None:
        tel = parse_reims_qemu_log(_SAMPLE_REIMS_LOG)
        assert tel.gpu_name == "AMD Radeon Graphics (RADV RENOIR)"
        assert tel.driver == "radv Mesa 26.2.5-arch1.1"
        assert tel.metal_pipelines_created == 59
        assert tel.metal_pipelines_finished == 59
        assert tel.direct_dispatches == 12607
        assert tel.command_buffers == 64
        assert tel.over_copies == 2558
        assert tel.scanout_imports == 2
        assert tel.swap_errors == 0

    def test_counts_fatal_and_swapchain_errors(self) -> None:
        bad_log = (
            _SAMPLE_REIMS_LOG
            + "reims-vgpu ERROR reims_vgpu_vulkan::swapchain: present failed: "
            + "VK_ERROR_OUT_OF_DATE\n"
            + "FATAL: VK_ERROR_DEVICE_LOST during queue submit\n"
        )
        tel = parse_reims_qemu_log(bad_log)
        assert tel.swap_errors == 2

    def test_empty_log_returns_zeroed_telemetry(self) -> None:
        assert parse_reims_qemu_log("") == GpuTelemetry()

    def test_multi_gpu_prefers_rt_platform_and_library_gpu_over_device_zero(self) -> None:
        multi_gpu_log = "\n".join(
            [
                "reims-vgpu INFO: Vulkan device 0: llvmpipe (LLVM 18.1) (cpu, 10005:0000)",
                "reims-vgpu INFO: Vulkan device 1: AMD Radeon RX 7900 XTX (discrete, 1002:744c)",
                (
                    "reims-vgpu INFO: the library's GPU is Vulkan device 1, "
                    "AMD Radeon RX 7900 XTX (discrete, 1002:744c)"
                ),
                (
                    "reims-vgpu INFO: the rt platform's device: AMD Radeon RX 7900 XTX "
                    "(1002:744c), driver radv Mesa 26.2"
                ),
            ]
        )
        tel = parse_reims_qemu_log(multi_gpu_log)
        assert tel.gpu_name == "AMD Radeon RX 7900 XTX"
        assert tel.driver == "radv Mesa 26.2"

        # Real reims-vgpu device_choice.rs format (preserves parenthesized driver suffix,
        # stops before ':' reason and passed-over devices)
        real_single_gpu = "\n".join(
            [
                "reims-vgpu INFO: Vulkan device 0: llvmpipe (cpu, 10005:0000)",
                (
                    "reims-vgpu INFO reims_vgpu_vulkan::device_choice: the library's GPU is "
                    "Vulkan device 0, AMD Radeon Graphics (RADV RENOIR): the only candidate"
                ),
            ]
        )
        assert parse_reims_qemu_log(real_single_gpu).gpu_name == "AMD Radeon Graphics (RADV RENOIR)"

        real_multi_gpu = "\n".join(
            [
                "reims-vgpu INFO: Vulkan device 0: llvmpipe (cpu, 10005:0000)",
                (
                    "reims-vgpu INFO reims_vgpu_vulkan::device_choice: the library's GPU is "
                    "Vulkan device 1, AMD Radeon RX 7900 XTX: discrete GPU; "
                    "passed over Vulkan device 0, llvmpipe: software"
                ),
            ]
        )
        assert parse_reims_qemu_log(real_multi_gpu).gpu_name == "AMD Radeon RX 7900 XTX"

        # Without rt_platform line, typed library's GPU line still wins over Vulkan device 0
        lib_only = "\n".join(
            [
                "reims-vgpu INFO: Vulkan device 0: llvmpipe (cpu, 10005:0000)",
                (
                    "reims-vgpu INFO: the library's GPU is Vulkan device 1, "
                    "AMD Radeon RX 7900 XTX (discrete, 1002:744c)"
                ),
            ]
        )
        assert parse_reims_qemu_log(lib_only).gpu_name == "AMD Radeon RX 7900 XTX"

    def test_ignores_guest_driver_info_line_and_fatal_in_vm_path_header(self) -> None:
        log = "\n".join(
            [
                "reims-ctl started vm at 2026-12-08",
                "exec qemu-system-x86_64 -drive file=/home/user/FATAL-vm/disk.img",
                "----",
                "reims-vgpu INFO: the guest's driver went on 10 us after its read of VERSION",
                "reims-vgpu INFO: opened /home/user/fatal-vm/nvram.fd",
            ]
        )
        tel = parse_reims_qemu_log(log)
        assert tel.driver is None
        assert tel.swap_errors == 0

    def test_long_log_reads_both_head_and_tail(self, tmp_path: Path) -> None:
        vm_dir = tmp_path / "longvm"
        (vm_dir / "logs").mkdir(parents=True)
        head = (
            "exec qemu-system-x86_64 -accel kvm\n"
            "----\n"
            "reims-vgpu INFO: the rt platform's device: AMD Radeon Graphics (RADV RENOIR) "
            "(1002:1638), driver radv Mesa 26.2.5\n"
        )
        filler_line = (
            "reims-vgpu INFO: the guest's driver went on 10 us after its read of VERSION\n"
        )
        filler = filler_line * 130_000
        tail = (
            "reims-vgpu: degradation counts: rt-pipelines-created 77, rt-dispatches-direct 9001\n"
        )
        log_path = vm_dir / "logs" / "qemu.log"
        log_path.write_text(head + filler + tail, encoding="utf-8")
        assert log_path.stat().st_size > 8 * 1024 * 1024

        combined = _read_qemu_log(vm_dir)
        tel = parse_reims_qemu_log(combined)
        assert tel.gpu_name == "AMD Radeon Graphics (RADV RENOIR)"
        assert tel.driver == "radv Mesa 26.2.5"
        assert tel.metal_pipelines_created == 77
        assert tel.direct_dispatches == 9001

    def test_single_pass_equivalence_and_redos_safety(self) -> None:
        # Adversarial ReDoS inputs (long space runs & repeated 'swap ' prefixes) must finish fast.
        adversarial = (
            "exec qemu-system-x86_64 -accel kvm\r\n"
            "  ----  \r\n"
            + ("swap" + " " * 256_000 + "ok\n")
            + ("swap " * 50_000 + "lost\n")
            + ("swapchain" + " " * 256_000 + "healthy\n")
            + ("reims-vgpu" + " " * 256_000 + "INFO ok\n")
            + "reims-vgpu: degradation counts: rt-pipelines-created 12, rt-finished-pipelines 11, "
            "rt-dispatches-direct 345, rt-over-copies 6, rt-imports-scanout 3\n"
            + "reims-vgpu INFO: surface order: 9 command buffers named 0 buffers\n"
            + "FATAL: boom; VK_ERROR_DEVICE_LOST on same line counts once\n"
            + "reims-vgpu ERROR: duplicate swapchain fail on same line counts once\n"
            + "swapchain   present   lost\n"
            + "swap\tbuffer\tfail\n"
        )
        t0 = time.perf_counter()
        tel = parse_reims_qemu_log(adversarial)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.25, f"parse_reims_qemu_log took {elapsed:.3f}s (possible ReDoS)"
        assert tel.metal_pipelines_created == 12
        assert tel.metal_pipelines_finished == 11
        assert tel.direct_dispatches == 345
        assert tel.over_copies == 6
        assert tel.scanout_imports == 3
        assert tel.command_buffers == 9
        assert tel.swap_errors == 4

    def test_gpu_name_and_driver_regexes_immune_to_quadratic_redos(self) -> None:
        adversarial = (
            "the rt platform's device:"
            + " " * 50_000
            + "\n"
            + "the library's GPU is Vulkan device 0,"
            + " " * 50_000
            + "\n"
            + "Vulkan device 0:"
            + " " * 50_000
            + "\n"
            + "the rt platform's device:"
            + " ," * 25_000
            + "\n"
            + "the rt platform's device: " * 5_000
            + "\n"
        )
        t0 = time.perf_counter()
        tel = parse_reims_qemu_log(adversarial)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.05, f"GPU regex parsing took {elapsed:.3f}s (expected < 50ms)"
        assert tel.gpu_name is None
        assert tel.driver is None


class TestSmoothVerdictClassification:
    def test_not_booted_when_qmp_missing(self) -> None:
        verdict, notes = classify_smooth_verdict("x86_64", None, None, GpuTelemetry())
        assert verdict == "not_booted"
        assert notes

    def test_smooth_for_fast_kvm(self) -> None:
        tel = GpuTelemetry(gpu_name="AMD Radeon", driver="radv", metal_pipelines_created=50)
        verdict, _ = classify_smooth_verdict("x86_64", 42.5, 85.0, tel)
        assert verdict == "smooth"

    def test_missing_gpu_returns_degraded_on_x86_64(self) -> None:
        verdict, _ = classify_smooth_verdict("x86_64", 30.0, 40.0, GpuTelemetry())
        assert verdict == "degraded"

    @pytest.mark.parametrize(
        "bad_val",
        [math.nan, math.inf, -math.inf, -1.0, True, False],
    )
    def test_rejects_non_finite_negative_or_bool_latencies(self, bad_val: object) -> None:
        tel = GpuTelemetry(gpu_name="AMD Radeon")
        with pytest.raises(VmError):
            classify_smooth_verdict("x86_64", bad_val, 10.0, tel)  # type: ignore[arg-type]
        with pytest.raises(VmError):
            classify_smooth_verdict("x86_64", 10.0, bad_val, tel)  # type: ignore[arg-type]

    def test_slow_tcg_for_arm64_elevated_latency(self) -> None:
        tel = GpuTelemetry(gpu_name="AMD Radeon", driver="radv", metal_pipelines_created=50)
        verdict, notes = classify_smooth_verdict("arm64", 350.0, 620.0, tel)
        assert verdict == "slow_tcg"
        assert any("ARM64 multi-threaded TCG" in n for n in notes)

    def test_tcg_notes_are_architecture_neutral(self) -> None:
        tel = GpuTelemetry(gpu_name="AMD Radeon", driver="radv", metal_pipelines_created=50)
        verdict_x64_slow, notes_x64_slow = classify_smooth_verdict(
            "x86_64", 350.0, 620.0, tel, accel="tcg"
        )
        assert verdict_x64_slow == "slow_tcg"
        assert any("x86_64 multi-threaded TCG" in n for n in notes_x64_slow)
        assert not any("ARM64" in n for n in notes_x64_slow)

        verdict_x64_smooth, notes_x64_smooth = classify_smooth_verdict(
            "x86_64", 80.0, 120.0, tel, accel="tcg"
        )
        assert verdict_x64_smooth == "smooth"
        assert any("x86_64 TCG VM responding smoothly" in n for n in notes_x64_smooth)
        assert not any("ARM64" in n for n in notes_x64_smooth)

        verdict_other, notes_other = classify_smooth_verdict(
            "riscv64", 80.0, 120.0, tel, accel="tcg"
        )
        assert verdict_other == "smooth"
        assert any("Guest TCG VM responding smoothly" in n for n in notes_other)

    def test_degraded_when_swap_errors_present(self) -> None:
        tel = GpuTelemetry(gpu_name="AMD Radeon", driver="radv", swap_errors=1)
        verdict, _ = classify_smooth_verdict("x86_64", 35.0, 50.0, tel)
        assert verdict == "degraded"


class TestRunVmBenchmark:
    def test_rejects_invalid_and_excessive_samples_and_format(self, tmp_path: Path) -> None:
        mgr = VmManager(SimboxPaths(home=tmp_path / "simbox"))
        for bad in (True, False, 0, -2, 101, 1000):
            with pytest.raises(VmError, match="samples"):
                run_vm_benchmark(mgr, "macos26", samples=bad)
        for bad_fmt in ("", "jpg", "PNG", 123):
            with pytest.raises(VmError, match="screendump_format"):
                run_vm_benchmark(mgr, "macos26", screendump_format=bad_fmt)  # type: ignore[arg-type]

    def test_unlinks_temp_frame_immediately_per_iteration_and_detects_unregistered_arm64_tcg(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "unreg-arm"
        (vm_dir / "logs").mkdir(parents=True)
        (vm_dir / "logs" / "qemu.log").write_text(
            "exec qemu-system-aarch64 -accel 'tcg,thread=multi'\n"
            "----\n"
            "reims-vgpu INFO: the rt platform's device: AMD Radeon (1002:1638), driver radv\n",
            encoding="utf-8",
        )

        seen_paths: list[Path] = []

        def fake_screendump(out_path: Path, fmt: str = "ppm") -> Path:
            assert fmt == "ppm"
            assert out_path.suffix == ".ppm"
            # Every previous sample frame must ALREADY be unlinked!
            for prev in seen_paths:
                assert not prev.exists()
            seen_paths.append(out_path)
            out_path.write_bytes(b"P6\n1 1\n255\n" + b"x" * 512)
            return out_path

        # Simulate ~300ms screendump latency so ARM64 TCG classifies as slow_tcg
        perf_ticks = iter([1.0, 1.3, 2.0, 2.3, 3.0, 3.3])
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(
                mgr, "qmp_session", side_effect=lambda _n: _fake_qmp_session(fake_screendump)
            ),
            patch("simbox.benchmark.time.perf_counter", side_effect=lambda: next(perf_ticks)),
        ):
            report = run_vm_benchmark(mgr, "unreg-arm", samples=3)

        assert len(seen_paths) == 3
        assert all(not p.exists() for p in seen_paths)
        assert report.arch == "arm64"
        assert report.screendump_format == "ppm"
        assert report.smooth_verdict == "slow_tcg"

    def test_benchmark_full_flow_with_qmp_and_ssh(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        register_vm(
            paths,
            VmRecord(name="macos26", profile="macos26-x64", arch="x86_64", ssh_port=2223),
        )
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "macos26"
        (vm_dir / "logs").mkdir(parents=True)
        (vm_dir / "logs" / "qemu.log").write_text(_SAMPLE_REIMS_LOG, encoding="utf-8")

        def fake_screendump(out_path: Path, fmt: str = "png") -> Path:
            assert fmt == "png"
            out_path.write_bytes(b"\x89PNG" + b"x" * 1020)
            return out_path

        ssh_cfg = SshConfig(host="127.0.0.1", port=2223, user="simbox")

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(
                mgr, "qmp_session", side_effect=lambda _n: _fake_qmp_session(fake_screendump)
            ),
            patch("simbox.benchmark.GuestSshClient.run") as mock_ssh_run,
        ):
            report = run_vm_benchmark(
                mgr, "macos26", ssh_config=ssh_cfg, samples=3, screendump_format="png"
            )

        assert report.vm_name == "macos26"
        assert report.profile == "macos26-x64"
        assert report.arch == "x86_64"
        assert report.screendump_format == "png"
        assert report.qmp_screendump_ms is not None
        assert report.screendump_bytes == 1024
        assert report.ssh_rtt_ms is not None
        assert report.simctl_list_ms is not None
        assert report.gpu_telemetry.metal_pipelines_created == 59
        assert report.smooth_verdict == "smooth"
        # 3 SSH RTT samples + 1 simctl list probe = 4 calls.
        assert mock_ssh_run.call_count == 4
        for rtt_call in mock_ssh_run.call_args_list[:3]:
            assert rtt_call.args == ("true",)
            assert rtt_call.kwargs == {"timeout": 10.0, "retry_on_stale_mux": True}
        simctl_call = mock_ssh_run.call_args_list[3]
        assert simctl_call.args == ("xcrun simctl list devices --json",)
        assert simctl_call.kwargs == {"timeout": 60.0, "retry_on_stale_mux": True}
        assert report.to_dict()["smooth_verdict"] == "smooth"
        assert report.to_dict()["screendump_format"] == "png"

    def test_benchmark_reuses_single_qmp_connection_across_all_samples(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)
        with tempfile.TemporaryDirectory(prefix="sbx-b-", dir="/tmp") as td:
            vm_dir = Path(td) / "vm"
            (vm_dir / "logs").mkdir(parents=True)
            (vm_dir / "logs" / "qemu.log").write_text(_SAMPLE_REIMS_LOG, encoding="utf-8")
            qmp_sock = vm_dir / "qmp.sock"

            conn_count = 0
            received_cmds: list[dict[str, Any]] = []
            stop_evt = threading.Event()
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(qmp_sock))
            srv.listen(4)
            srv.settimeout(0.05)

            def _serve() -> None:
                nonlocal conn_count
                while not stop_evt.is_set():
                    try:
                        conn, _ = srv.accept()
                    except TimeoutError:
                        continue
                    except OSError:
                        break
                    conn_count += 1
                    with conn:
                        conn.sendall(
                            json.dumps({"QMP": {"version": {}, "capabilities": []}}).encode()
                            + b"\n"
                        )
                        buf = b""
                        conn.settimeout(0.05)
                        while not stop_evt.is_set():
                            try:
                                chunk = conn.recv(4096)
                            except TimeoutError:
                                continue
                            except OSError:
                                break
                            if not chunk:
                                break
                            buf += chunk
                            while b"\n" in buf:
                                line, buf = buf.split(b"\n", 1)
                                if not line.strip():
                                    continue
                                req = json.loads(line.decode())
                                received_cmds.append(req)
                                if req.get("execute") == "screendump":
                                    fname = Path(req["arguments"]["filename"])
                                    fname.write_bytes(b"P6\n2 2\n255\n" + b"\x00" * 12)
                                conn.sendall(b'{"return": {}}\n')

            thread = threading.Thread(target=_serve, daemon=True)
            thread.start()
            try:
                with (
                    patch.object(mgr, "vm_dir", return_value=vm_dir),
                    patch("simbox.vm.discover_qmp_socket", return_value=qmp_sock),
                ):
                    report = run_vm_benchmark(mgr, "reusedvm", samples=5)
            finally:
                stop_evt.set()
                thread.join(timeout=2.0)
                srv.close()

        assert conn_count == 1
        screendumps = [c for c in received_cmds if c.get("execute") == "screendump"]
        assert len(screendumps) == 5
        assert all(c["arguments"]["format"] == "ppm" for c in screendumps)
        assert report.qmp_screendump_ms is not None
        assert report.screendump_bytes == 23

    def test_benchmark_handles_qmp_and_ssh_unavailable(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "stoppedvm"
        vm_dir.mkdir(parents=True)
        ssh_cfg = SshConfig(host="127.0.0.1", port=2222, user="simbox")

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "qmp_session", side_effect=QmpError("no socket")),
            patch("simbox.benchmark.GuestSshClient.run", side_effect=SshError("conn refused")),
        ):
            report = run_vm_benchmark(mgr, "stoppedvm", ssh_config=ssh_cfg, samples=2)

        assert report.qmp_screendump_ms is None
        assert report.screendump_bytes == 0
        assert report.ssh_rtt_ms is None
        assert report.simctl_list_ms is None
        assert report.smooth_verdict == "not_booted"

    def test_registered_vm_uses_detected_tcg_accel_from_qemu_log(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        register_vm(
            paths,
            VmRecord(name="tcg-x64", profile="macos26-x64", arch="x86_64", ssh_port=2224),
        )
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "tcg-x64"
        (vm_dir / "logs").mkdir(parents=True)
        (vm_dir / "logs" / "qemu.log").write_text(
            "exec qemu-system-x86_64 -accel tcg\n"
            "----\n"
            "reims-vgpu INFO: the rt platform's device: AMD Radeon (1002:1638), driver radv\n",
            encoding="utf-8",
        )

        def fake_screendump(out_path: Path, fmt: str = "ppm") -> Path:
            out_path.write_bytes(b"P6\n1 1\n255\n" + b"x" * 256)
            return out_path

        # 240 ms screendump: would be "smooth" on KVM (<=250ms), but must be "slow_tcg" on TCG!
        perf_ticks = iter([1.0, 1.24, 2.0, 2.24])
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(
                mgr, "qmp_session", side_effect=lambda _n: _fake_qmp_session(fake_screendump)
            ),
            patch("simbox.benchmark.time.perf_counter", side_effect=lambda: next(perf_ticks)),
        ):
            report = run_vm_benchmark(mgr, "tcg-x64", samples=2)

        assert report.smooth_verdict == "slow_tcg"

    def test_requested_ssh_failure_prevents_smooth_verdict(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "kvmvm"
        (vm_dir / "logs").mkdir(parents=True)
        (vm_dir / "logs" / "qemu.log").write_text(
            "exec qemu-system-x86_64 -accel kvm\n----\n" + _SAMPLE_REIMS_LOG,
            encoding="utf-8",
        )

        def fake_screendump(out_path: Path, fmt: str = "ppm") -> Path:
            out_path.write_bytes(b"P6\n1 1\n255\n" + b"x" * 256)
            return out_path

        # Without ssh_config -> smooth
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(
                mgr, "qmp_session", side_effect=lambda _n: _fake_qmp_session(fake_screendump)
            ),
        ):
            no_ssh = run_vm_benchmark(mgr, "kvmvm", samples=1)
        assert no_ssh.smooth_verdict == "smooth"

        # With ssh_config when SSH probe raises SshError -> degraded (not smooth)
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(
                mgr, "qmp_session", side_effect=lambda _n: _fake_qmp_session(fake_screendump)
            ),
            patch("simbox.benchmark.GuestSshClient.run", side_effect=SshError("timeout")),
        ):
            failed_ssh = run_vm_benchmark(mgr, "kvmvm", ssh_config=SshConfig(port=2222), samples=1)
        assert failed_ssh.ssh_rtt_ms is None
        assert failed_ssh.smooth_verdict == "degraded"
        assert any("ssh" in note.lower() for note in failed_ssh.notes)

    def test_partial_qmp_failure_keeps_earlier_samples_and_reports_count(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "partialvm"
        (vm_dir / "logs").mkdir(parents=True)
        (vm_dir / "logs" / "qemu.log").write_text(
            "exec qemu-system-x86_64 -accel kvm\n----\n" + _SAMPLE_REIMS_LOG,
            encoding="utf-8",
        )

        calls = {"n": 0}

        def flaky_screendump(out_path: Path, fmt: str = "ppm") -> Path:
            calls["n"] += 1
            if calls["n"] == 3:
                raise QmpError("transient QMP disconnect")
            out_path.write_bytes(b"P6\n1 1\n255\n" + b"x" * 501)
            return out_path

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(
                mgr, "qmp_session", side_effect=lambda _n: _fake_qmp_session(flaky_screendump)
            ),
        ):
            report = run_vm_benchmark(mgr, "partialvm", samples=5)

        assert report.qmp_screendump_ms is not None
        assert report.screendump_bytes == 512
        assert report.smooth_verdict == "degraded"
        assert any("2/5 samples" in note for note in report.notes)
        assert any("sample 3 failed" in note for note in report.notes)
        assert any("stopped early" in note.lower() for note in report.notes)

    def test_partial_ssh_failure_marks_degraded_with_note_and_skips_simctl(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "partialssh"
        (vm_dir / "logs").mkdir(parents=True)
        (vm_dir / "logs" / "qemu.log").write_text(
            "exec qemu-system-x86_64 -accel kvm\n----\n" + _SAMPLE_REIMS_LOG,
            encoding="utf-8",
        )

        def fake_screendump(out_path: Path, fmt: str = "ppm") -> Path:
            out_path.write_bytes(b"P6\n1 1\n255\n" + b"x" * 256)
            return out_path

        seen_cmds: list[str] = []

        def flaky_ssh_run(
            cmd: str, *, timeout: float = 60.0, retry_on_stale_mux: bool = False
        ) -> object:
            assert retry_on_stale_mux is True
            seen_cmds.append(cmd)
            if len(seen_cmds) == 2:
                raise SshError("connection dropped mid-benchmark")
            return MagicMock(stdout="", stderr="", returncode=0)

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(
                mgr, "qmp_session", side_effect=lambda _n: _fake_qmp_session(fake_screendump)
            ),
            patch("simbox.benchmark.GuestSshClient.run", side_effect=flaky_ssh_run),
        ):
            report = run_vm_benchmark(mgr, "partialssh", ssh_config=SshConfig(port=2222), samples=3)

        assert report.ssh_rtt_ms is not None
        assert report.simctl_list_ms is None
        assert report.smooth_verdict == "degraded"
        assert seen_cmds == ["true", "true"]
        assert not any("simctl" in c for c in seen_cmds)
        assert any("sample 2 failed" in note for note in report.notes)
        assert any("1/3 samples" in note and "SSH error" in note for note in report.notes)

    def test_outer_qmp_error_reports_accurate_sample_number(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "outerqmp"
        (vm_dir / "logs").mkdir(parents=True)
        (vm_dir / "logs" / "qemu.log").write_text(
            "exec qemu-system-x86_64 -accel kvm\n----\n" + _SAMPLE_REIMS_LOG,
            encoding="utf-8",
        )

        @contextlib.contextmanager
        def failing_exit_qmp(_name: str) -> Iterator[MagicMock]:
            fake_qmp = MagicMock()

            def one_good(out_path: Path, fmt: str = "ppm") -> Path:
                out_path.write_bytes(b"P6\n1 1\n255\n" + b"x" * 256)
                return out_path

            fake_qmp.screendump.side_effect = one_good
            yield fake_qmp
            raise QmpError("session close error")

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "qmp_session", side_effect=failing_exit_qmp),
        ):
            report = run_vm_benchmark(mgr, "outerqmp", samples=1)

        assert any("QMP screendump sample 2 failed: session close error" in n for n in report.notes)
