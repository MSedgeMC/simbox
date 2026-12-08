from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox import __version__
from simbox.cli import main
from simbox.doctor import CheckResult, DoctorReport, HostInfo, Severity
from simbox.engine import EngineStatus, LibCheckResult
from simbox.iphone import GuestEnvironmentInfo, SimulatorDevice
from simbox.vm import EacsResult, VmRecord


def _sample_report(*, ok: bool) -> DoctorReport:
    host = HostInfo(
        kernel_release="7.2.15-4-omarchy",
        kernel_version=(7, 2, 15),
        arch="x86_64",
        cpu_count=12,
        ram_total_gib=15.0,
        swap_total_gib=30.0,
        disk_free_gib=250.0,
        disk_fstype="btrfs",
        gpus=(),
    )
    checks = (
        CheckResult(
            "kernel",
            Severity.OK if ok else Severity.FAIL,
            "Linux 7.2.15" if ok else "Linux 6.8.0 too old",
        ),
    )
    return DoctorReport(host=host, checks=checks)


class TestCliCommands:
    def test_version_command(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["version"])
        assert rc == 0
        assert capsys.readouterr().out.strip() == f"simbox {__version__}"

    def test_doctor_exit_codes_and_json(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("simbox.cli.run_doctor", return_value=_sample_report(ok=True)):
            assert main(["doctor"]) == 0
            assert "ALL CHECKS PASSED" in capsys.readouterr().out

        with patch("simbox.cli.run_doctor", return_value=_sample_report(ok=False)):
            assert main(["doctor", "--json"]) == 1
            payload = json.loads(capsys.readouterr().out)
            assert payload["ok"] is False

    def test_profiles_list_and_show(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert main(["profiles", "list", "--json"]) == 0
        items = json.loads(capsys.readouterr().out)
        assert [item["name"] for item in items] == [
            "macos27-arm64",
            "macos26-x64",
            "macos27-x64-hybrid",
        ]

        assert main(["profiles", "show", "macos27-arm64", "--json"]) == 0
        profile = json.loads(capsys.readouterr().out)
        assert profile["ssh_port"] == 2222
        assert profile["arch"] == "arm64"

        assert main(["profiles", "show", "does-not-exist"]) == 1
        err = capsys.readouterr().err
        assert "Unknown VM profile" in err

        assert main(["profiles", "show", "does-not-exist", "--json"]) == 1
        err_json = json.loads(capsys.readouterr().out)
        assert err_json["ok"] is False
        assert err_json["type"] == "ProfileError"

    def test_engine_status_and_check_libs_exit_codes(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        fake_status = EngineStatus(
            installed=False,
            version=None,
            tag=None,
            source=None,
            engine_root=None,
            reims_ctl=None,
            qemu_x86_64=None,
            qemu_aarch64=None,
            tools={"reims-vgpu-compile": None, "reims-restore": None, "reims-util": None},
            manifest_path=None,
        )
        with patch("simbox.cli.get_engine_status", return_value=fake_status):
            assert main(["engine", "status", "--json"]) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["installed"] is False

        clean_libs = [
            LibCheckResult("reims-ctl", Path("/bin/reims-ctl"), present=True, missing_libs=()),
            LibCheckResult(
                "qemu-system-x86_64",
                Path("/bin/qemu-system-x86_64"),
                present=True,
                missing_libs=(),
            ),
            LibCheckResult("qemu-system-aarch64", None, present=False),
        ]
        with patch("simbox.cli.check_engine_libs", return_value=clean_libs):
            assert main(["engine", "check-libs", "--json"]) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["ok"] is True

        no_qemu_libs = [
            LibCheckResult("reims-ctl", Path("/bin/reims-ctl"), present=True, missing_libs=()),
            LibCheckResult("qemu-system-x86_64", None, present=False),
            LibCheckResult("qemu-system-aarch64", None, present=False),
        ]
        with patch("simbox.cli.check_engine_libs", return_value=no_qemu_libs):
            assert main(["engine", "check-libs", "--json"]) == 1
            data = json.loads(capsys.readouterr().out)
            assert data["ok"] is False

        with patch("simbox.cli.check_engine_libs", return_value=no_qemu_libs):
            assert main(["engine", "check-libs"]) == 1
            assert "no QEMU binary installed" in capsys.readouterr().out

        broken_libs = [
            LibCheckResult(
                "reims-ctl",
                Path("/bin/reims-ctl"),
                present=True,
                missing_libs=("libslirp.so.0",),
            ),
            LibCheckResult(
                "qemu-system-x86_64",
                Path("/bin/qemu-system-x86_64"),
                present=True,
                missing_libs=(),
            ),
        ]
        with patch("simbox.cli.check_engine_libs", return_value=broken_libs):
            assert main(["engine", "check-libs"]) == 1
            assert "libslirp.so.0" in capsys.readouterr().out

    def test_engine_install_routes_prebuilt_and_source(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        fake_status = EngineStatus(
            installed=True,
            version="1.0.0",
            tag="v1.0.0",
            source="prebuilt",
            engine_root=Path("/tmp/engine"),
            reims_ctl=Path("/tmp/engine/bin/reims-ctl"),
            qemu_x86_64=None,
            qemu_aarch64=None,
            tools={},
            manifest_path=None,
        )
        with patch("simbox.cli.install_prebuilt_engine", return_value=fake_status) as mock_pre:
            assert (
                main(
                    [
                        "engine",
                        "install",
                        "--tag",
                        "v1.0.0",
                        "--force",
                        "--prerelease",
                        "--json",
                    ]
                )
                == 0
            )
            mock_pre.assert_called_once()
            _, kwargs = mock_pre.call_args
            assert kwargs == {"tag": "v1.0.0", "force": True, "include_prerelease": True}
            assert json.loads(capsys.readouterr().out)["version"] == "1.0.0"

        with patch("simbox.cli.install_engine_from_source", return_value=fake_status) as mock_src:
            assert main(["engine", "install", "--from-source", "--ref", "main"]) == 0
            mock_src.assert_called_once()
            _, kwargs = mock_src.call_args
            assert kwargs == {"ref": "main"}

        with patch("simbox.cli.install_engine_from_source", return_value=fake_status) as mock_src:
            assert main(["engine", "install", "--from-source"]) == 0
            mock_src.assert_called_once()
            _, kwargs = mock_src.call_args
            assert kwargs == {"ref": "master"}

    @pytest.mark.parametrize(
        "argv",
        [
            ["engine", "install", "--ref", "main", "--json"],
            ["engine", "install", "--from-source", "--tag", "v1.0.0", "--json"],
            ["engine", "install", "--from-source", "--force", "--json"],
            ["engine", "install", "--from-source", "--prerelease", "--json"],
        ],
    )
    def test_engine_install_rejects_conflicting_flags(
        self, argv: list[str], capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(argv) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["type"] == "SimboxError"

    def test_oserror_formatted_as_json_error(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("simbox.cli.install_prebuilt_engine", side_effect=PermissionError("denied")):
            assert main(["engine", "install", "--json"]) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["type"] == "PermissionError"
        assert "denied" in payload["error"]


class TestVmAndSnapshotCliCommands:
    def test_vm_list_create_pause_unpause_screendump(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        sample_vms = [
            {
                "name": "ios27",
                "state": "paused",
                "running": False,
                "dir": "/vms/ios27",
                "present_in_reims": True,
                "registered": True,
                "profile": "macos27-arm64",
                "arch": "arm64",
                "ssh_port": 2222,
            },
            {
                "name": "orphaned",
                "state": "missing",
                "running": False,
                "dir": None,
                "present_in_reims": False,
                "registered": True,
                "profile": "macos26-x64",
                "arch": "x86_64",
                "ssh_port": 2223,
            },
        ]
        with patch("simbox.cli.VmManager.list_vms", return_value=sample_vms):
            assert main(["vm", "list", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)[0]["state"] == "paused"
            assert main(["vm", "list"]) == 0
            table = capsys.readouterr().out
            assert "macos27-arm64" in table
            assert "paused" in table
            assert "simbox-only" in table

        rec = VmRecord(
            name="ios27",
            profile="macos27-arm64",
            arch="arm64",
            ssh_port=2222,
            created_at="2026-12-08T00:00:00+00:00",
        )
        with patch("simbox.cli.VmManager.create_vm", return_value=rec) as mock_create:
            assert (
                main(
                    [
                        "vm",
                        "create",
                        "ios27",
                        "--profile",
                        "macos27-arm64",
                        "--ipsw",
                        "latest",
                        "--cpus",
                        "4",
                        "--memory",
                        "8",
                        "--resolution",
                        "1280x800",
                        "--ssh-port",
                        "2245",
                        "--ssh-user",
                        "builder",
                        "--no-network",
                        "--start",
                        "--json",
                    ]
                )
                == 0
            )
            payload = json.loads(capsys.readouterr().out)
            assert payload["name"] == "ios27"
            _, kwargs = mock_create.call_args
            assert kwargs["network"] is False
            assert kwargs["start"] is True
            assert kwargs["cpus"] == 4
            assert kwargs["ssh_port"] == 2245
            assert kwargs["ssh_user"] == "builder"

        with patch(
            "simbox.cli.VmManager.pause_vm_qmp",
            return_value={"running": False, "status": "paused"},
        ):
            assert main(["vm", "pause", "ios27", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["status"] == "paused"

        with patch(
            "simbox.cli.VmManager.resume_vm_qmp",
            return_value={"running": True, "status": "running"},
        ):
            assert main(["vm", "unpause", "ios27", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["running"] is True

        out_png = tmp_path / "screen.png"
        with patch("simbox.cli.VmManager.screendump_vm", return_value=out_png):
            assert main(["vm", "screendump", "ios27", "--out", str(out_png), "--json"]) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["ok"] is True
            assert data["format"] == "png"

    def test_vm_lifecycle_debloat_bootstrap_and_snapshots(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        eacs_res = EacsResult(
            vm_name="ios27",
            completed=False,
            needs_another_boot=True,
            message="needs another boot\n",
            raw_output="retry",
        )
        snap_raw = "name   taken                space\nclean  2026-12-08 10:00:00  4.2 GiB\n"
        with (
            patch("simbox.cli.VmManager.show_vm", return_value="VM: ios27\n"),
            patch("simbox.cli.VmManager.start_vm", return_value="started\n"),
            patch("simbox.cli.VmManager.stop_vm", return_value="stopped\n"),
            patch("simbox.cli.VmManager.resume_vm", return_value="resumed\n"),
            patch("simbox.cli.VmManager.delete_vm", return_value="deleted\n"),
            patch("simbox.cli.VmManager.eject_installer", return_value="ejected\n"),
            patch("simbox.cli.VmManager.dump_command", return_value="qemu-system-aarch64 ...\n"),
            patch("simbox.cli.VmManager.finish_eacs", return_value=eacs_res),
            patch(
                "simbox.cli.IphoneBridge.run_guest_script",
                return_value="script ok\n",
            ) as mock_script,
            patch("simbox.cli.VmManager.snapshot_list", return_value=snap_raw),
            patch("simbox.cli.VmManager.snapshot_take", return_value="taken\n"),
            patch("simbox.cli.VmManager.snapshot_restore", return_value="restored\n"),
            patch("simbox.cli.VmManager.snapshot_delete", return_value="deleted\n"),
        ):
            assert main(["vm", "show", "ios27"]) == 0
            assert main(["vm", "start", "ios27", "--headless"]) == 0
            assert main(["vm", "stop", "ios27", "--force", "--timeout", "15"]) == 0
            assert main(["vm", "resume", "ios27"]) == 0
            assert main(["vm", "delete", "ios27", "--keep-files"]) == 0
            assert main(["vm", "eject", "ios27"]) == 0
            assert main(["vm", "command", "ios27"]) == 0
            assert main(["vm", "finish-eacs", "ios27"]) == 0
            capsys.readouterr()
            assert main(["vm", "finish-eacs", "ios27", "--json"]) == 0
            eacs_json = json.loads(capsys.readouterr().out)
            assert eacs_json["needs_another_boot"] is True
            assert main(["vm", "debloat", "ios27", "--user", "dev", "--port", "2229"]) == 0
            assert main(["vm", "bootstrap", "ios27", "--boot"]) == 0
            assert main(["snapshot", "list", "ios27"]) == 0
            capsys.readouterr()
            assert main(["snapshot", "list", "ios27", "--json"]) == 0
            snap_json = json.loads(capsys.readouterr().out)
            assert snap_json[0]["name"] == "clean"
            assert snap_json[0]["created_at"] == "2026-12-08 10:00:00"
            assert main(["snapshot", "take", "ios27", "clean"]) == 0
            assert main(["snapshot", "restore", "ios27", "clean"]) == 0
            assert main(["snapshot", "delete", "ios27", "clean"]) == 0

            assert mock_script.call_count == 2
            assert mock_script.call_args_list[0].args[0].name == "debloat-macos.sh"
            assert mock_script.call_args_list[1].args[0].name == "bootstrap-simulator.sh"
            assert mock_script.call_args_list[1].kwargs["args"] == ["--boot"]

    @pytest.mark.parametrize(
        "argv",
        [
            ["vm", "create", "ios27", "--profile", "macos26-x64", "--disk", "", "--json"],
            ["vm", "create", "ios27", "--profile", "macos26-x64", "--opencore", "", "--json"],
            ["vm", "create", "ios27", "--profile", "macos27-arm64", "--ipsw", "", "--json"],
            ["vm", "create", "ios27", "--profile", "macos26-x64", "--macos", "", "--json"],
            ["vm", "command", "ios27", "--output", ""],
            ["iphone", "status", "ios27", "--identity", "", "--json"],
        ],
    )
    def test_empty_string_cli_flags_are_rejected(
        self,
        argv: list[str],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Ensure disk check / binary lookup aren't what fail for --ipsw / --macos
        with (
            patch("simbox.vm.VmManager._require_reims_ctl", return_value=Path("/bin/reims-ctl")),
            patch("simbox.vm._ensure_free_disk_space"),
        ):
            rc = main(argv)
        assert rc == 1
        captured = capsys.readouterr()
        if "--json" in argv:
            payload = json.loads(captured.out)
            assert payload["ok"] is False
        else:
            assert "error:" in captured.err


class TestIphoneCliCommands:
    def test_iphone_subcommands(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        env = GuestEnvironmentInfo(
            macos_version="27.2.1",
            macos_build="26B131",
            arch="arm64",
            xcode_version="Xcode 18.0",
            simctl_available=True,
            runtimes=["iOS 27.2"],
        )
        devices = [
            SimulatorDevice(
                udid="12345678-1234-1234-1234-1234567890AB",
                name="simbox-iphone",
                state="Booted",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            )
        ]
        shot_path = tmp_path / "sim.png"

        with (
            patch("simbox.cli.IphoneBridge.check_environment", return_value=env),
            patch("simbox.cli.IphoneBridge.list_devices", return_value=devices),
            patch("simbox.cli.IphoneBridge.boot", return_value="Booted"),
            patch("simbox.cli.IphoneBridge.shutdown", return_value="Shutdown"),
            patch("simbox.cli.IphoneBridge.install_app", return_value="Installed"),
            patch("simbox.cli.IphoneBridge.launch_app", return_value="com.x10x.app: 123"),
            patch("simbox.cli.IphoneBridge.open_url", return_value="Opened"),
            patch("simbox.cli.IphoneBridge.screenshot", return_value=shot_path),
        ):
            assert main(["iphone", "status", "ios27", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["macos_version"] == "27.2.1"

            assert main(["iphone", "list", "ios27", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)[0]["name"] == "simbox-iphone"

            assert main(["iphone", "boot", "ios27", "simbox-iphone"]) == 0
            assert main(["iphone", "shutdown", "ios27", "booted"]) == 0
            assert main(["iphone", "install", "ios27", "booted", str(tmp_path / "A.app")]) == 0
            assert main(["iphone", "launch", "ios27", "booted", "com.x10x.app"]) == 0
            assert main(["iphone", "open-url", "ios27", "booted", "exp://127.0.0.1:8081"]) == 0
            assert main(["iphone", "screenshot", "ios27", "booted", "--out", str(shot_path)]) == 0
            assert "Saved iOS Simulator screenshot" in capsys.readouterr().out

            assert (
                main(["iphone", "screenshot", "ios27", "booted", "--out", str(shot_path), "--json"])
                == 0
            )
            shot_json = json.loads(capsys.readouterr().out)
            assert shot_json == {"ok": True, "path": str(shot_path)}

        assert main(["iphone", "ssh-config", "ios27", "--port", "2225", "--user", "admin"]) == 0
        stanza = capsys.readouterr().out
        assert "Host simbox-ios27" in stanza
        assert "Port 2225" in stanza
        assert "User admin" in stanza
