from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox import __version__
from simbox.cli import main
from simbox.doctor import CheckResult, DoctorReport, HostInfo, Severity
from simbox.engine import EngineStatus, LibCheckResult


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
