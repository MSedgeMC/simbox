"""Unit tests for simbox.config ($XDG_CONFIG_HOME/simbox/config.toml & precedence)."""

from __future__ import annotations

from pathlib import Path

import pytest

from simbox.config import (
    SIMBOX_CONFIG_ENV,
    SimboxConfig,
    default_config_path,
    load_config,
    resolve_option,
)
from simbox.errors import SimboxError


class TestConfigLoading:
    def test_missing_default_config_returns_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(SIMBOX_CONFIG_ENV, raising=False)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        assert default_config_path() == tmp_path / "xdg" / "simbox" / "config.toml"
        cfg = load_config()
        assert cfg == SimboxConfig()

    def test_explicit_missing_config_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        missing = tmp_path / "does-not-exist.toml"
        with pytest.raises(SimboxError, match="not found"):
            load_config(missing)

        monkeypatch.setenv(SIMBOX_CONFIG_ENV, str(missing))
        with pytest.raises(SimboxError, match="not found"):
            load_config()

    def test_flat_and_sectioned_config_parsing(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "config.toml"
        cfg_file.write_text(
            """
gpu = "nvidia"
profile = "macos27-arm64"
vm_name = "macos27"
device = "iPhone 17 Pro"
ssh_user = "devuser"
timeout = 45.5

[upstream]
x86sim_tag = "v0.12.6"
reims_tag = "v0.4.0"
""".strip()
            + "\n",
            encoding="utf-8",
        )
        cfg = load_config(cfg_file)
        assert cfg.gpu == "nvidia"
        assert cfg.profile == "macos27-arm64"
        assert cfg.vm_name == "macos27"
        assert cfg.device == "iPhone 17 Pro"
        assert cfg.ssh_user == "devuser"
        assert cfg.timeout == 45.5
        assert cfg.x86sim_tag == "v0.12.6"
        assert cfg.reims_tag == "v0.4.0"
        assert cfg.source_path == cfg_file
        assert cfg.to_dict()["ssh_user"] == "devuser"

    def test_invalid_toml_or_values_raise_simbox_error(self, tmp_path: Path) -> None:
        bad_toml = tmp_path / "bad.toml"
        bad_toml.write_text("gpu = [unclosed\n", encoding="utf-8")
        with pytest.raises(SimboxError, match="Failed to read or parse"):
            load_config(bad_toml)

        bad_vm = tmp_path / "bad_vm.toml"
        bad_vm.write_text('vm_name = "../escape"\n', encoding="utf-8")
        with pytest.raises(SimboxError, match="Invalid"):
            load_config(bad_vm)

        bad_timeout = tmp_path / "bad_timeout.toml"
        bad_timeout.write_text("timeout = -5\n", encoding="utf-8")
        with pytest.raises(SimboxError, match="timeout"):
            load_config(bad_timeout)

        bad_user = tmp_path / "bad_user.toml"
        bad_user.write_text('ssh_user = "bad user!"\n', encoding="utf-8")
        with pytest.raises(SimboxError, match="SSH username"):
            load_config(bad_user)

    def test_resolve_setting_precedence_cli_env_config_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SIMBOX_TEST_PRECEDENCE", "from-env")
        assert (
            resolve_option(
                cli_value="from-cli",
                env_var="SIMBOX_TEST_PRECEDENCE",
                config_value="from-config",
                default="from-default",
            )
            == "from-cli"
        )
        assert (
            resolve_option(
                cli_value=None,
                env_var="SIMBOX_TEST_PRECEDENCE",
                config_value="from-config",
                default="from-default",
            )
            == "from-env"
        )
        monkeypatch.delenv("SIMBOX_TEST_PRECEDENCE")
        assert (
            resolve_option(
                cli_value=None,
                env_var="SIMBOX_TEST_PRECEDENCE",
                config_value="from-config",
                default="from-default",
            )
            == "from-config"
        )
        assert (
            resolve_option(
                cli_value=None,
                env_var="SIMBOX_TEST_PRECEDENCE",
                config_value=None,
                default="from-default",
            )
            == "from-default"
        )

    def test_dangling_symlink_and_leading_dash_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg_dir = tmp_path / "xdg" / "simbox"
        cfg_dir.mkdir(parents=True)
        dangling = cfg_dir / "config.toml"
        dangling.symlink_to(tmp_path / "missing-target.toml")
        monkeypatch.delenv(SIMBOX_CONFIG_ENV, raising=False)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        with pytest.raises(SimboxError, match="Failed to read or parse"):
            load_config()

        dash_cfg = tmp_path / "dash.toml"
        dash_cfg.write_text('gpu = "--evil"\n', encoding="utf-8")
        with pytest.raises(SimboxError, match="must not start with"):
            load_config(dash_cfg)

    def test_cli_end_to_end_config_and_env_precedence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest.mock import MagicMock, patch

        from simbox.cli import main

        cfg = tmp_path / "config.toml"
        cfg.write_text(
            'profile = "macos27-arm64"\nvm_name = "myvm"\nssh_user = "cfguser"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv(SIMBOX_CONFIG_ENV, str(cfg))

        mock_report = MagicMock(ok=True)
        mock_report.to_dict.return_value = {"ok": True}
        with patch("simbox.cli.run_doctor", return_value=mock_report) as mock_doc:
            assert main(["doctor", "--json"]) == 0
            assert mock_doc.call_args.kwargs["profile_name"] == "macos27-arm64"

            monkeypatch.setenv("SIMBOX_PROFILE", "macos26-x64")
            assert main(["doctor", "--json"]) == 0
            assert mock_doc.call_args.kwargs["profile_name"] == "macos26-x64"

            assert main(["doctor", "--profile", "macos27-x64-hybrid", "--json"]) == 0
            assert mock_doc.call_args.kwargs["profile_name"] == "macos27-x64-hybrid"

        with patch("simbox.cli.VmManager.show_vm", return_value="VM: myvm\n") as mock_show:
            assert main(["vm", "show"]) == 0
            mock_show.assert_called_once_with("myvm")

        # Non-directory ancestor (ENOTDIR) must fail closed via os.lstat instead of silent empty.
        not_a_dir = tmp_path / "plainfile"
        not_a_dir.write_text("x", encoding="utf-8")
        with pytest.raises(SimboxError, match="Failed to inspect"):
            load_config(not_a_dir / "config.toml")

        # `native gpus` read-only listing must ignore spaced `config.device`.
        cfg.write_text('device = "iPhone 17 Pro"\ntimeout = 42.0\n', encoding="utf-8")
        mock_gpu_rep = MagicMock()
        mock_gpu_rep.to_dict.return_value = {"gpus": []}
        with patch(
            "simbox.cli.NativeSimulatorClient.list_gpus", return_value=mock_gpu_rep
        ) as mock_gpus:
            assert main(["native", "gpus", "--json"]) == 0
            mock_gpus.assert_called_once_with(device=None)

        # `iphone launch` must honor `config.timeout`.
        with patch("simbox.cli.IphoneBridge.launch_app", return_value="ok\n") as mock_launch:
            assert main(["iphone", "launch", "myvm", "booted", "com.example.App"]) == 0
            assert mock_launch.call_args.kwargs["timeout"] == 42.0

        # `vm register` must NOT pass config.profile / config.ssh_user to clobber existing state.
        cfg.write_text('profile = "macos27-arm64"\nssh_user = "cfguser"\n', encoding="utf-8")
        existing = MagicMock(
            name="old-x64",
            profile="macos26-x64",
            arch="x86_64",
            ssh_port=2222,
            ssh_user="origuser",
            ssh_identity=None,
        )
        existing.to_dict.return_value = {"name": "old-x64"}
        with (
            patch("simbox.cli.get_vm_record", return_value=existing),
            patch("simbox.cli.VmManager.register_existing_vm", return_value=existing) as mock_reg,
        ):
            assert main(["vm", "register", "old-x64", "--notes", "updated", "--json"]) == 0
            assert mock_reg.call_args.kwargs["profile_name"] is None
            assert mock_reg.call_args.kwargs["ssh_user"] is None
