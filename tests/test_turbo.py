from __future__ import annotations

import json
import os
import signal
import struct
import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest

from simbox.errors import HostCheckError, IphoneBridgeError
from simbox.paths import SimboxPaths
from simbox.turbo import (
    TRANSLATOR_PRESETS,
    NativeTurboClient,
    audit_host_turbo,
    build_turbo_gpu_env,
    clear_app_bundle_cache,
    diff_app_bundle_cache,
    inspect_app_bundle,
    parse_aot_features_list,
    parse_macho_uuids,
    record_app_bundle_cache,
)


def _make_macho64_bytes(slice_uuid: uuid.UUID, extra: bytes = b"code") -> bytes:
    """Build a minimal valid 64-bit little-endian Mach-O header with one LC_UUID command."""
    # mach_header_64: magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved
    lc_uuid = struct.pack("<II", 0x1B, 24) + slice_uuid.bytes
    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64 (little-endian -> bytes CF FA ED FE -> >I = 0xCFFAEDFE)
        0x0100000C,  # CPU_TYPE_ARM64
        0,
        2,  # MH_EXECUTE
        1,  # ncmds
        len(lc_uuid),
        0,
        0,
    )
    return header + lc_uuid + extra


def _make_fat_macho_bytes(uuids: list[uuid.UUID]) -> bytes:
    """Build a minimal valid Universal Fat Mach-O containing multiple 64-bit slices."""
    slices = [_make_macho64_bytes(u, extra=f"slice-{i}".encode()) for i, u in enumerate(uuids)]
    header_len = 8 + 20 * len(slices)
    fat_hdr = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    offset = header_len
    body = bytearray()
    for sl in slices:
        fat_hdr.extend(struct.pack(">IIIII", 0x0100000C, 0, offset, len(sl), 0))
        body.extend(sl)
        offset += len(sl)
    return bytes(fat_hdr) + bytes(body)


def _make_fake_exe(tmp_path: Path) -> Path:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    return exe


def test_parse_macho_uuids_thin_fat_and_non_macho(tmp_path: Path) -> None:
    u1 = uuid.UUID("11111111-2222-3333-4444-555555555555")
    u2 = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")

    thin = tmp_path / "AppBin"
    thin.write_bytes(_make_macho64_bytes(u1))
    is_m, found = parse_macho_uuids(thin)
    assert is_m is True
    assert found == (str(u1).upper(),)

    fat = tmp_path / "Universal.dylib"
    fat.write_bytes(_make_fat_macho_bytes([u1, u2]))
    is_fat, found_fat = parse_macho_uuids(fat)
    assert is_fat is True
    assert found_fat == (str(u1).upper(), str(u2).upper())

    txt = tmp_path / "Info.plist"
    txt.write_text("<plist></plist>", encoding="utf-8")
    assert parse_macho_uuids(txt) == (False, ())

    # Symlink is rejected by O_NOFOLLOW.
    link = tmp_path / "LinkBin"
    link.symlink_to(thin)
    assert parse_macho_uuids(link) == (False, ())


def test_inspect_app_bundle_diff_cache_lru_and_smart_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(tmp_path / "simbox-home")
    exe = _make_fake_exe(tmp_path)

    u_main = uuid.UUID("10000000-0000-0000-0000-000000000001")
    u_fw = uuid.UUID("20000000-0000-0000-0000-000000000002")
    u_main_v2 = uuid.UUID("10000000-0000-0000-0000-000000000099")

    app_dir = tmp_path / "DemoApp.app"
    fw_dir = app_dir / "Frameworks" / "Hermes.framework"
    fw_dir.mkdir(parents=True)
    (app_dir / "DemoApp").write_bytes(_make_macho64_bytes(u_main, b"main-v1" * 100))
    (fw_dir / "Hermes").write_bytes(_make_macho64_bytes(u_fw, b"hermes" * 1000))
    (app_dir / "Info.plist").write_text("plist", encoding="utf-8")
    # Symlink escaping bundle must be ignored safely.
    outside = tmp_path / "secret.bin"
    outside.write_bytes(_make_macho64_bytes(u_main_v2))
    (app_dir / "EscapeLink").symlink_to(outside)

    fp1 = inspect_app_bundle(app_dir)
    assert fp1.bundle_name == "DemoApp.app"
    assert [s.rel_path for s in fp1.slices] == ["DemoApp", "Frameworks/Hermes.framework/Hermes"]
    assert fp1.slices[0].kind == "main"
    assert fp1.slices[1].kind == "framework"
    assert fp1.slices[0].uuids == (str(u_main).upper(),)

    # First diff: everything is added.
    d1 = diff_app_bundle_cache(paths, "iphone18", fp1)
    assert d1.identical is False
    assert len(d1.added_slices) == 2

    install_calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        install_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "installed ok\n", "")

    monkeypatch.setattr("simbox.x86sim.subprocess.run", fake_run)
    client = NativeTurboClient(binary_path=exe, paths=paths)

    r1 = client.install_app_smart("iphone18", app_dir, if_changed=True)
    assert r1["skipped"] is False
    assert len(install_calls) == 1

    # Re-running install_app_smart with identical bundle skips reinstall completely!
    r2 = client.install_app_smart("iphone18", app_dir, if_changed=True)
    assert r2["skipped"] is True
    assert r2["reason"] == "bundle_unchanged"
    assert len(install_calls) == 1

    # Mutate ONLY the small main binary -> Hermes framework remains unchanged (~90% reusable).
    (app_dir / "DemoApp").write_bytes(_make_macho64_bytes(u_main_v2, b"main-v2" * 100))
    fp2 = inspect_app_bundle(app_dir)
    d2 = diff_app_bundle_cache(paths, "iphone18", fp2)
    assert d2.identical is False
    assert d2.unchanged_slices == ("Frameworks/Hermes.framework/Hermes",)
    assert d2.changed_slices == ("DemoApp",)
    assert d2.reuse_ratio > 0.8

    # Record & clear cache per device.
    record_app_bundle_cache(paths, "ipad13", fp2)
    assert clear_app_bundle_cache(paths, device="iphone18") == 1
    assert clear_app_bundle_cache(paths) == 1


def test_freeze_and_thaw_cgroup_v2_and_sigstop_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(tmp_path / "simbox-home")
    exe = _make_fake_exe(tmp_path)
    uid = os.geteuid()

    fake_proc = tmp_path / "proc"
    fake_cg = tmp_path / "cgroup"
    pid_dir = fake_proc / "42424"
    pid_dir.mkdir(parents=True)
    (pid_dir / "status").write_text(f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    # /proc/<pid>/stat: 20 fields after ')'; field index 19 is starttime=98765
    (pid_dir / "stat").write_text("42424 (x86sim) S " + " ".join(["0"] * 18) + " 98765 0 0\n")
    (pid_dir / "cmdline").write_bytes(
        b"/home/user/.local/share/x86sim/var/device-a64-iphone18/simhost\x00"
    )
    cg_leaf = fake_cg / "user.slice" / "x86sim-iphone18.scope"
    cg_leaf.mkdir(parents=True)
    cg_freeze = cg_leaf / "cgroup.freeze"
    cg_freeze.write_text("0\n", encoding="utf-8")
    (pid_dir / "cgroup").write_text("0::/user.slice/x86sim-iphone18.scope\n")

    ps_json = json.dumps({"processes": [{"linux_pid": 42424, "name": "SpringBoard"}]})
    monkeypatch.setattr(
        "simbox.x86sim.subprocess.run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, ps_json, ""),
    )

    client = NativeTurboClient(binary_path=exe, paths=paths)
    rec = client.freeze_device("iphone18", proc_root=fake_proc, cgroup_root=fake_cg)
    assert rec.method == "cgroup_v2"
    assert cg_freeze.read_text(encoding="utf-8").strip() == "1"
    assert len(client.list_frozen_devices()) == 1

    wake = client.thaw_device("iphone18", proc_root=fake_proc)
    assert wake["method"] == "cgroup_v2"
    assert cg_freeze.read_text(encoding="utf-8").strip() == "0"
    assert client.list_frozen_devices() == []

    # Now place process in a SHARED session cgroup -> MUST refuse cgroup freeze & use SIGSTOP.
    (pid_dir / "cgroup").write_text("0::/user.slice/session-1.scope\n")
    signals_sent: list[tuple[int, int]] = []
    monkeypatch.setattr("simbox.turbo.os.kill", lambda p, sig: signals_sent.append((p, int(sig))))

    rec_sig = client.freeze_device("iphone18", proc_root=fake_proc, cgroup_root=fake_cg)
    assert rec_sig.method == "sigstop"
    assert signals_sent == [(42424, int(signal.SIGSTOP))]

    # If PID starttime changed (PID recycled), thaw must NOT signal the unrelated process!
    (pid_dir / "stat").write_text("42424 (other) S " + " ".join(["0"] * 18) + " 11111 0 0\n")
    signals_sent.clear()
    wake_recycled = client.thaw_device("iphone18", proc_root=fake_proc)
    assert wake_recycled["resumed_processes"] == 0
    assert signals_sent == []


def test_audit_host_turbo_multi_vendor_amd_intel_nvidia_arm64(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(tmp_path / "simbox-home")
    fake_sys = tmp_path / "sys"
    ksm_dir = fake_sys / "ksm"
    ksm_dir.mkdir(parents=True)
    (ksm_dir / "run").write_text("1\n")
    (ksm_dir / "pages_sharing").write_text("65536\n")
    thp = fake_sys / "thp"
    thp.write_text("always [madvise] never\n")
    avic = fake_sys / "avic"
    avic.write_text("1\n")
    apicv = fake_sys / "apicv"
    apicv.write_text("Y\n")
    uring = fake_sys / "io_uring_disabled"
    uring.write_text("0\n")
    swaps = fake_sys / "swaps"
    swaps.write_text("Filename\tType\tSize\n/dev/zram0\tpartition\t8388604\n")
    mounts = fake_sys / "mounts"
    mounts.write_text("/dev/nvme0n1p2 / btrfs rw 0 0\n")
    cpuinfo = fake_sys / "cpuinfo"

    monkeypatch.setattr("simbox.turbo._SYS_KSM_DIR", ksm_dir)
    monkeypatch.setattr("simbox.turbo._SYS_THP_ENABLED", thp)
    monkeypatch.setattr("simbox.turbo._SYS_KVM_AMD_AVIC", avic)
    monkeypatch.setattr("simbox.turbo._SYS_KVM_INTEL_APICV", apicv)
    monkeypatch.setattr("simbox.turbo._PROC_IO_URING_DISABLED", uring)
    monkeypatch.setattr("simbox.turbo._PROC_SWAPS", swaps)
    monkeypatch.setattr("simbox.turbo._PROC_MOUNTS", mounts)
    monkeypatch.setattr("simbox.turbo._PROC_CPUINFO", cpuinfo)
    monkeypatch.setattr("simbox.turbo.has_usable_udmabuf", lambda: True)

    # 1. AMD CPU + AMD RADV GPU + apply_userspace=True -> 100% score & env.sh created.
    cpuinfo.write_text("vendor_id\t: AuthenticAMD\n")
    monkeypatch.setattr("simbox.turbo.platform.machine", lambda: "x86_64")
    rep_amd = audit_host_turbo(
        paths,
        gpus=({"vendor_id": "0x1002", "device_name": "AMD Radeon", "driver_name": "radv"},),
        apply_userspace=True,
    )
    assert rep_amd.cpu_vendor == "amd"
    assert rep_amd.gpu_vendor == "amd"
    assert rep_amd.score_pct == 100
    assert (paths.shader_cache_dir / "env.sh").is_file()
    assert "MESA_SHADER_CACHE_DIR" in rep_amd.shader_cache_env

    # 2. Intel CPU + NVIDIA GPU (udmabuf False still optimal for NVIDIA!).
    cpuinfo.write_text("vendor_id\t: GenuineIntel\n")
    monkeypatch.setattr("simbox.turbo.has_usable_udmabuf", lambda: False)
    nv_paths = SimboxPaths(tmp_path / "nv-home")
    rep_nv = audit_host_turbo(
        nv_paths,
        gpus=({"vendor_id": "0x10de", "device_name": "NVIDIA RTX 4090", "driver_name": "NVIDIA"},),
        apply_userspace=True,
    )
    assert rep_nv.cpu_vendor == "intel"
    assert rep_nv.gpu_vendor == "nvidia"
    assert rep_nv.score_pct == 100
    assert "__GL_SHADER_DISK_CACHE_PATH" in build_turbo_gpu_env(nv_paths, "nvidia")

    # 3. ARM64 Linux host reports native ARM64 KVM item cleanly.
    cpuinfo.write_text("Features\t: fp asimd\n")
    monkeypatch.setattr("simbox.turbo.platform.machine", lambda: "aarch64")
    rep_arm = audit_host_turbo(paths, gpus=(), apply_userspace=False)
    assert rep_arm.cpu_vendor == "arm64"
    assert any(it.key == "kvm_irq_accel" and "ARM64" in it.title for it in rep_arm.items)


def test_parse_aot_features_list_and_turbo_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = (
        "device /var/device-a64 (preset: full); changes apply at the next boot\n"
        "  [ ] wallpaper  ~ 207 MB (every boot)  Wallpaper\n"
        "  [x] xctest     ~ 440 MB (when used)   UI testing\n"
    )
    preset, items = parse_aot_features_list(sample)
    assert preset == "full"
    assert len(items) == 2
    assert items[0].name == "wallpaper" and items[0].enabled is False and items[0].approx_mb == 207
    assert items[1].name == "xctest" and items[1].enabled is True and items[1].approx_mb == 440

    exe = _make_fake_exe(tmp_path)
    client = NativeTurboClient(binary_path=exe, paths=SimboxPaths(tmp_path / "home"))

    # Strict input validation checks across all turbo methods.
    with pytest.raises(HostCheckError, match="Unsupported host limit key"):
        client.limits_set({"BAD_KEY": "1"})
    with pytest.raises(HostCheckError, match="Invalid translator setting key"):
        client.translator_set("iphone18", {"PATH": "/tmp"})
    with pytest.raises(HostCheckError, match="Unknown translator preset"):
        client.translator_apply_preset("iphone18", "turbo_invalid")
    with pytest.raises(HostCheckError, match="Specify at most one tunnel"):
        client.serve_start(tailscale=True, cloudflared=True)
    with pytest.raises(HostCheckError, match="Invalid privacy service"):
        client.apply_env("iphone18", grants=["root=com.example.app"])
    with pytest.raises(HostCheckError, match="Specify at least one test source"):
        client.run_xctest("iphone18")
    with pytest.raises(IphoneBridgeError, match="Invalid"):
        client.tap("iphone18", "--evil-flag")
    assert "performance" in TRANSLATOR_PRESETS

    # Verify translator preset dispatches expected X86SIM_A64_* knobs.
    seen: list[list[str]] = []
    monkeypatch.setattr(
        "simbox.x86sim.subprocess.run",
        lambda cmd, **_kw: (
            seen.append(list(cmd)),
            subprocess.CompletedProcess(cmd, 0, "ok\n", ""),
        )[1],
    )
    res = client.translator_apply_preset("iphone18", "performance")
    assert res["preset"] == "performance"
    assert "X86SIM_A64_SIDE_EXITS=2" in seen[-1]
    assert "X86SIM_A64_SKIP_RET=1" in seen[-1]


def test_cli_host_turbo_and_dev_full_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from simbox.cli import main

    # 1. simbox host tune --json
    monkeypatch.setattr("simbox.doctor._check_vulkan", lambda: (None, ()))
    assert main(["host", "tune", "--apply", "--json"]) == 0
    host_out = json.loads(capsys.readouterr().out)
    assert host_out["ok"] is True
    assert "score_pct" in host_out

    # 2. Stub NativeTurboClient and verify every CLI subcommand under `turbo` and `dev`.
    class StubTurbo:
        def __init__(self, **_kw: Any) -> None:
            pass

        def pool_status(self, **_kw: Any) -> dict[str, Any]:
            return {"pool": "pool", "free": 2, "ok": False}

        def pool_up(self, count: int, **_kw: Any) -> dict[str, Any]:
            return {"count": count}

        def pool_take(self, **_kw: Any) -> dict[str, Any]:
            return {"device": "pool-1"}

        def pool_release(self, device: str, **_kw: Any) -> dict[str, Any]:
            return {"device": device}

        def pool_renew(self, device: str, **_kw: Any) -> dict[str, Any]:
            return {"device": device}

        def pool_down(self, **_kw: Any) -> dict[str, Any]:
            return {"stopped": 2}

        def pool_ksm(self, _mode: Any = None) -> dict[str, Any]:
            return {"running": True}

        def freeze_device(self, device: str) -> Any:
            from simbox.turbo import FrozenDeviceRecord

            return FrozenDeviceRecord(
                device, "cgroup_v2", "2026-12-10T00:00:00Z", "/cg", ((10, 1),)
            )

        def thaw_device(self, device: str) -> dict[str, Any]:
            return {"device": device, "method": "cgroup_v2", "resumed_processes": 1, "wake_ms": 4.2}

        def list_frozen_devices(self) -> list[Any]:
            return []

        def saved_list(self, **_kw: Any) -> dict[str, Any]:
            return {"saved": []}

        def saved_save(self, *_a: Any, **_kw: Any) -> str:
            return "saved"

        def saved_restore(self, *_a: Any, **_kw: Any) -> str:
            return "restored"

        def saved_delete(self, *_a: Any, **_kw: Any) -> str:
            return "deleted"

        def limits_status(self) -> dict[str, Any]:
            return {"can_boot": True}

        def limits_set(self, _kv: Any) -> dict[str, Any]:
            return {"can_boot": True}

        def limits_device(self, *_a: Any, **_kw: Any) -> str:
            return "updated"

        def snapshot(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"elements": []}

        def tap(self, *_a: Any, **_kw: Any) -> str:
            return "tapped"

        def type_text(self, *_a: Any, **_kw: Any) -> str:
            return "typed"

        def wait_for(self, *_a: Any, **_kw: Any) -> str:
            return "found"

        def expect(self, *_a: Any, **_kw: Any) -> tuple[bool, str]:
            return True, "PASS"

        def ax_audit(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"issues": []}

        def ps(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"processes": []}

        def logs(self, *_a: Any, **_kw: Any) -> str:
            return "log line"

        def fidelity(self, *_a: Any, **_kw: Any) -> str:
            return "high"

        def compare_screen(self, *_a: Any, **_kw: Any) -> tuple[bool, dict[str, Any]]:
            return True, {"diff_pixels": 0}

        def record_start(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"recording": True}

        def record_stop(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"recording": False}

        def record_status(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"recording": False}

        def serve_start(self, **_kw: Any) -> str:
            return "http://127.0.0.1:8080"

        def serve_status(self) -> str:
            return "running"

        def serve_stop(self) -> str:
            return "stopped"

        def serve_link(self, **_kw: Any) -> str:
            return "http://127.0.0.1:8080/?t=abc"

        def translator_show(self, _d: str) -> str:
            return "X86SIM_A64_SIDE_EXITS=2"

        def translator_apply_preset(self, d: str, preset: str) -> dict[str, Any]:
            return {"device": d, "preset": preset, "settings": {"X86SIM_A64_SIDE_EXITS": "2"}}

        def translator_set(self, *_a: Any, **_kw: Any) -> str:
            return "set"

        def translator_clear(self, *_a: Any, **_kw: Any) -> str:
            return "cleared"

        def aot_config(self) -> dict[str, Any]:
            return {"scope": "hot"}

        def aot_features_list(self, d: str) -> dict[str, Any]:
            return {"device": d, "preset": "full", "features": []}

        def aot_features_preset(self, *_a: Any) -> str:
            return "lean"

        def aot_features_set(self, *_a: Any) -> str:
            return "off"

        def profile_app(self, *_a: Any, **_kw: Any) -> str:
            return "top symbols"

        def install_app_smart(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"skipped": True, "reason": "bundle_unchanged"}

        def net_capture(self, *_a: Any, **_kw: Any) -> str:
            return "capture on"

        def net_log(self, *_a: Any, **_kw: Any) -> str:
            return "GET /api 200"

        def net_mock_add(self, *_a: Any, **_kw: Any) -> str:
            return "mock 1"

        def net_mock_list(self, *_a: Any) -> str:
            return "1: https://example.com"

        def net_mock_clear(self, *_a: Any) -> str:
            return "cleared"

        def apply_env(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"applied": True}

        def dev_status(self) -> dict[str, Any]:
            return {"schema": 2, "ready_sim": True}

        def dev_setup(self, *_a: Any, **_kw: Any) -> str:
            return "setup ok"

        def dev_new(self, *_a: Any, **_kw: Any) -> str:
            return "created"

        def dev_build(self, *_a: Any, **_kw: Any) -> str:
            return "/tmp/Demo.app"

        def dev_run(self, *_a: Any, **_kw: Any) -> str:
            return "running"

        def dev_test(self, *_a: Any, **_kw: Any) -> tuple[bool, str]:
            return True, "tests passed"

        def run_xctest(self, *_a: Any, **_kw: Any) -> tuple[bool, str]:
            return True, "xctest passed"

        def dev_convert(self, *_a: Any, **_kw: Any) -> str:
            return "converted"

        def dev_metro(self, *_a: Any, **_kw: Any) -> str:
            return "metro started"

        def dev_reload(self) -> str:
            return "reloaded"

        def dev_ship(self, *_a: Any, **_kw: Any) -> str:
            return "shipped"

    monkeypatch.setattr("simbox.turbo.NativeTurboClient", StubTurbo)
    for argv in (
        ["turbo", "pool", "status", "--json"],
        ["turbo", "pool", "up", "2", "--model", "iPhone 18 Pro", "--preset", "lean", "--json"],
        ["turbo", "pool", "take", "--ttl", "600", "--json"],
        ["turbo", "pool", "release", "pool-1", "--json"],
        ["turbo", "pool", "renew", "pool-1", "--ttl", "900", "--json"],
        ["turbo", "pool", "down", "--delete", "--json"],
        ["turbo", "pool", "ksm", "idle", "--json"],
        ["turbo", "freeze", "iphone18", "--json"],
        ["turbo", "thaw", "iphone18", "--json"],
        ["turbo", "frozen", "--json"],
        ["turbo", "saved", "list", "--sizes", "--json"],
        ["turbo", "saved", "save", "iphone18", "clean", "--json"],
        ["turbo", "saved", "restore", "clean", "iphone18-copy", "--json"],
        ["turbo", "saved", "delete", "clean", "--json"],
        ["turbo", "limits", "status", "--json"],
        ["turbo", "limits", "set", "X86SIM_MAX_DEVICES=4", "--json"],
        ["turbo", "limits", "device", "iphone18", "--mem-max", "4G", "--json"],
        ["turbo", "snapshot", "iphone18", "--compact", "--json"],
        ["turbo", "tap", "iphone18", "@e3", "--json"],
        ["turbo", "type", "iphone18", "hello", "--submit", "--json"],
        ["turbo", "wait-for", "iphone18", "button:Continue", "--json"],
        ["turbo", "expect", "iphone18", "button:Continue", "--json"],
        ["turbo", "ax-audit", "iphone18", "--all", "--json"],
        ["turbo", "ps", "iphone18", "--sort", "rss", "--json"],
        ["turbo", "logs", "iphone18", "com.example.app", "--lines", "50", "--json"],
        ["turbo", "fidelity", "iphone18", "high", "--json"],
        ["turbo", "compare", "iphone18", "--baseline", "/tmp/base.png", "--json"],
        ["turbo", "record", "start", "iphone18", "--out", "/tmp/v.mp4", "--json"],
        ["turbo", "record", "status", "iphone18", "--json"],
        ["turbo", "record", "stop", "iphone18", "--json"],
        ["turbo", "serve", "start", "--listen", "127.0.0.1:8080", "--json"],
        ["turbo", "serve", "status", "--json"],
        ["turbo", "serve", "link", "--device", "iphone18", "--control", "--json"],
        ["turbo", "serve", "stop", "--json"],
        ["turbo", "translator", "show", "iphone18", "--json"],
        ["turbo", "translator", "preset", "iphone18", "performance", "--json"],
        ["turbo", "translator", "set", "iphone18", "X86SIM_A64_SIDE_EXITS=2", "--json"],
        ["turbo", "translator", "clear", "iphone18", "--json"],
        ["turbo", "aot-config", "--json"],
        ["turbo", "aot-features", "list", "iphone18", "--json"],
        ["turbo", "aot-features", "preset", "iphone18", "lean", "--json"],
        ["turbo", "aot-features", "set", "iphone18", "widgets", "off", "--json"],
        ["turbo", "profile", "iphone18", "com.example.app", "--secs", "5", "--json"],
        ["turbo", "app-cache", "install", "iphone18", "/tmp/Demo.app", "--if-changed", "--json"],
        ["turbo", "app-cache", "clear", "--json"],
        ["turbo", "net", "capture", "iphone18", "com.example.app", "on", "--json"],
        ["turbo", "net", "log", "iphone18", "--json"],
        [
            "turbo",
            "net",
            "mock-add",
            "iphone18",
            "https://api.example.com/v1",
            "--status",
            "200",
            "--json",
        ],
        ["turbo", "net", "mock-list", "iphone18", "--json"],
        ["turbo", "net", "mock-clear", "iphone18", "--json"],
        ["turbo", "env", "iphone18", "--appearance", "dark", "--locale", "en_US", "--json"],
        ["dev", "status", "--json"],
        ["dev", "setup", "swift", "--json"],
        ["dev", "new", "MyApp", "--json"],
        ["dev", "build", "/tmp/MyApp", "--device", "iphone18", "--json"],
        ["dev", "run", "/tmp/MyApp", "--device", "iphone18", "--start", "--json"],
        ["dev", "test", "/tmp/MyApp", "--device", "iphone18", "--xctest", "--json"],
        ["dev", "xctest", "iphone18", "--spm", "/tmp/MyApp", "--json"],
        ["dev", "convert", "/tmp/App.xcodeproj", "--json"],
        ["dev", "metro", "/tmp/MyApp", "--json"],
        ["dev", "reload", "--json"],
        ["dev", "ship", "/tmp/MyApp", "--simulator", "--json"],
    ):
        assert main(argv) == 0, f"CLI failed for {argv}"
        parsed = json.loads(capsys.readouterr().out)
        if isinstance(parsed, dict):
            assert parsed.get("ok") is True, f"Expected ok=True for {argv}, got {parsed}"
