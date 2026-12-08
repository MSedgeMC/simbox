from __future__ import annotations

import importlib.resources
import io
import json
import logging
import os
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from simbox.errors import IphoneBridgeError, SshError
from simbox.iphone import (
    _CONTROL_SOCKET_PATH_LIMIT,
    _ENV_AND_DEVICES_PROBE_CMD,
    _ENV_PROBE_CMD,
    GuestSshClient,
    IphoneBridge,
    SshConfig,
    _close_or_unlink_control_socket,
    _CountingBinaryWriter,
    _ensure_control_dir,
    _ssh_host_tag,
    _validate_app_bundle_tree,
    close_ssh_masters_for_port,
    parse_guest_environment,
    parse_guest_environment_and_devices,
    parse_simctl_devices,
    render_ssh_config_entry,
    validate_bundle_id,
    validate_open_url,
    validate_udid,
)

SAMPLE_UDID = "12345678-1234-1234-1234-1234567890AB"
SAMPLE_UDID_2 = "ABCDEFAB-1234-5678-90AB-CDEFABCDEF12"


def _bash_executable() -> str:
    return shutil.which("bash") or "/bin/bash"


def _controlled_bash_env(bin_dir: Path | None = None) -> dict[str, str]:
    path_entries = [str(bin_dir)] if bin_dir is not None else []
    path_entries.extend(["/usr/bin", "/bin"])
    env = {
        "PATH": ":".join(path_entries),
        "LC_ALL": "C",
    }
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    return env


def _write_python3_wrapper(bin_dir: Path) -> None:
    wrapper = bin_dir / "python3"
    wrapper.write_text(
        f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)


def _completed(
    stdout: str = "", stderr: str = "", returncode: int = 0
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["ssh"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def _completed_bytes(
    stdout: bytes = b"", stderr: bytes = b"", returncode: int = 0
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(
        args=["ssh"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def _minimal_valid_png() -> bytes:
    """Build a valid RFC 2083 1x1 RGB PNG (>= 67 bytes) ending with mandatory IEND chunk."""

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = _chunk(b"IDAT", zlib.compress(b"\x00\x11\x22\x33"))
    iend = _chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + ihdr + idat + iend


class TestSshConfigAndArgvSafety:
    def test_build_ssh_and_scp_argv_including_identities_only_and_devnull_config(
        self, tmp_path: Path
    ) -> None:
        key = tmp_path / "id_ed25519"
        kh = tmp_path / "known_hosts"
        cfg = SshConfig(
            host="127.0.0.1",
            port=2222,
            user="simbox",
            identity_file=key,
            known_hosts_file=kh,
            connect_timeout=15,
        )
        client = GuestSshClient(cfg)

        ssh_argv = client.build_ssh_argv("uname -a")
        ctrl_path = client.control_path
        assert ctrl_path is not None
        assert len(os.fsencode(ctrl_path)) < _CONTROL_SOCKET_PATH_LIMIT
        assert ssh_argv == [
            "ssh",
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f'UserKnownHostsFile="{kh}"',
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ControlMaster=auto",
            "-o",
            f'ControlPath="{ctrl_path}"',
            "-o",
            "ControlPersist=300",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            str(key),
            "-p",
            "2222",
            "--",
            "simbox@127.0.0.1",
            "uname -a",
        ]

        # multiplex=False omits ControlMaster / ControlPath / ControlPersist / ServerAlive options.
        no_mux_cfg = SshConfig(
            host="127.0.0.1",
            port=2222,
            user="simbox",
            identity_file=key,
            known_hosts_file=kh,
            connect_timeout=15,
            multiplex=False,
        )
        no_mux_client = GuestSshClient(no_mux_cfg)
        assert no_mux_client.control_path is None
        no_mux_argv = no_mux_client.build_ssh_argv("uname -a")
        assert "ControlMaster=auto" not in no_mux_argv
        assert not any(tok.startswith("ControlPath=") for tok in no_mux_argv)
        assert not any(tok.startswith("ControlPersist=") for tok in no_mux_argv)

        local_app = tmp_path / "Demo.app"
        local_app.mkdir()
        scp_up = client.build_scp_to_guest_argv(local_app, "/tmp/demo", recursive=True)
        assert scp_up[0] == "scp"
        assert "-F" in scp_up and "/dev/null" in scp_up
        assert "IdentitiesOnly=yes" in scp_up
        assert "-P" in scp_up and "2222" in scp_up
        assert "-r" in scp_up
        sep = scp_up.index("--")
        assert scp_up[sep + 1 :] == [str(local_app.resolve()), "simbox@127.0.0.1:/tmp/demo"]

        scp_down = client.build_scp_from_guest_argv("/tmp/shot.png", tmp_path / "out.png")
        sep_down = scp_down.index("--")
        assert scp_down[sep_down + 1 :] == [
            "simbox@127.0.0.1:/tmp/shot.png",
            str((tmp_path / "out.png").resolve()),
        ]

    def test_ipv6_hosts_are_bracketed_in_scp_argv(self, tmp_path: Path) -> None:
        cfg = SshConfig(host="::1", port=2222, user="simbox", known_hosts_file=tmp_path / "kh")
        client = GuestSshClient(cfg)
        local_file = tmp_path / "a.txt"
        local_file.write_text("hi", encoding="utf-8")

        ssh_argv = client.build_ssh_argv("true")
        assert ssh_argv[-2] == "simbox@::1"

        up = client.build_scp_to_guest_argv(local_file, "/tmp/a.txt")
        assert up[-1] == "simbox@[::1]:/tmp/a.txt"

        down = client.build_scp_from_guest_argv("/tmp/a.txt", tmp_path / "out.txt")
        assert down[-2] == "simbox@[::1]:/tmp/a.txt"

    @pytest.mark.parametrize(
        "bad_host",
        ["-oProxyCommand=id", "--evil", "127.0.0.1 -p 22", "user@host", "host/path", ""],
    )
    def test_rejects_option_injection_in_host(self, bad_host: str) -> None:
        with pytest.raises(SshError, match="Invalid SSH host"):
            SshConfig(host=bad_host)

    @pytest.mark.parametrize(
        "bad_user",
        ["-oProxyCommand=id", "Admin", "bad user", "user;id", "", "0digit"],
    )
    def test_rejects_invalid_user(self, bad_user: str) -> None:
        with pytest.raises(SshError, match="Invalid SSH username"):
            SshConfig(user=bad_user)

    @pytest.mark.parametrize("bad_port", [0, -1, 65536, True])
    def test_rejects_invalid_port(self, bad_port: int) -> None:
        with pytest.raises(SshError, match="SSH port"):
            SshConfig(port=bad_port)

    def test_rejects_unsafe_remote_local_and_ssh_config_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("-oProxyCommand=id"))
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path('/tmp/bad"key'))
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            SshConfig(known_hosts_file=Path("/tmp/%h/known_hosts"))
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            SshConfig(known_hosts_file=Path("/tmp/${HOME}/known_hosts"))
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("/tmp/${USER}_key"))

        # Validation must run AFTER expanduser() too (including default SIMBOX_HOME/known_hosts!).
        monkeypatch.setenv("HOME", "/tmp/evil\nProxyCommand id")
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("~/.ssh/id_ed25519"))

        monkeypatch.setenv("HOME", "/tmp/${HOME}/dir")
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("~/.ssh/id_ed25519"))

        monkeypatch.setenv("SIMBOX_HOME", '/tmp/bad"simbox')
        client_bad_default = GuestSshClient(SshConfig())
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            _ = client_bad_default.known_hosts_path
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            render_ssh_config_entry("ios27", SshConfig())

        monkeypatch.delenv("SIMBOX_HOME", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))

        client = GuestSshClient(SshConfig(known_hosts_file=tmp_path / "kh"))
        with pytest.raises(SshError, match="Invalid remote path"):
            client.build_scp_from_guest_argv("/tmp/a;rm -rf /", tmp_path / "out.png")
        with pytest.raises(SshError, match="Invalid remote path"):
            client.build_scp_from_guest_argv("-evil", tmp_path / "out.png")
        # NUL validated BEFORE Path.resolve() (must raise SshError, not raw ValueError).
        with pytest.raises(SshError, match="Invalid local path"):
            client.build_scp_to_guest_argv(Path("/tmp/bad\x00file"), "/tmp/ok")
        with pytest.raises(SshError, match="Invalid local path"):
            client.build_scp_from_guest_argv("/tmp/ok", Path("/tmp/bad\x00file"))

    def test_spaces_apostrophes_and_backslashes_in_ssh_paths_are_quoted_cleanly(
        self, tmp_path: Path
    ) -> None:
        special = tmp_path / "O'Brien dir"
        special.mkdir()
        kh = special / "known hosts"
        key = special / "my's key"
        cfg = SshConfig(identity_file=key, known_hosts_file=kh)
        client = GuestSshClient(cfg)

        ssh_argv = client.build_ssh_argv("true")
        assert f'UserKnownHostsFile="{kh}"' in ssh_argv
        # Direct -i argv value remains unquoted as a separate argv token.
        i_idx = ssh_argv.index("-i")
        assert ssh_argv[i_idx + 1] == str(key)

        stanza = render_ssh_config_entry("ios27", cfg)
        assert f'    UserKnownHostsFile "{kh}"' in stanza
        assert f'    IdentityFile "{key}"' in stanza
        assert "    IdentitiesOnly yes" in stanza

        # Backslashes are escaped inside double quotes for SSH config serialization.
        bs_kh = Path(r"/tmp/a\b/known_hosts")
        bs_cfg = SshConfig(known_hosts_file=bs_kh)
        bs_stanza = render_ssh_config_entry("ios27", bs_cfg)
        assert r'    UserKnownHostsFile "/tmp/a\\b/known_hosts"' in bs_stanza

    def test_known_hosts_mkdir_oserror_raises_path_specific_ssh_error(self, tmp_path: Path) -> None:
        blocker = tmp_path / "not_a_dir"
        blocker.write_text("file", encoding="utf-8")
        bad_kh = blocker / "sub" / "known_hosts"
        client = GuestSshClient(SshConfig(known_hosts_file=bad_kh))

        with pytest.raises(
            SshError, match=f"Failed to create known_hosts directory .*{blocker.name}"
        ):
            client.run("true")

        with pytest.raises(
            SshError, match=f"Failed to create known_hosts directory .*{blocker.name}"
        ):
            client.wait_ready(timeout_seconds=1.0, poll_interval=0.0)

    def test_wait_ready_retries_times_out_and_respects_subsecond_budget(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(known_hosts_file=tmp_path / "kh", connect_timeout=10))
        attempts = {"n": 0}

        def flaky_run(_cmd: str, *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise SshError("connection refused")
            return _completed()

        with patch.object(client, "run", side_effect=flaky_run):
            assert client.wait_ready(timeout_seconds=5.0, poll_interval=0.0) is True
        assert attempts["n"] == 3

        seen_timeouts: list[float] = []

        def record_timeout(_cmd: str, *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            seen_timeouts.append(timeout)
            raise SshError("down")

        with patch.object(client, "run", side_effect=record_timeout):
            assert client.wait_ready(timeout_seconds=0.08, poll_interval=0.01) is False
        assert seen_timeouts
        assert all(0.0 < t <= 0.08 for t in seen_timeouts)


class TestParsersAndValidators:
    def test_env_probe_cmd_uses_no_tmp_files(self) -> None:
        assert "/tmp/" not in _ENV_PROBE_CMD

    def test_parse_simctl_devices(self) -> None:
        sample = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "simbox-iphone",
                            "state": "Booted",
                            "isAvailable": True,
                        },
                        {
                            "udid": SAMPLE_UDID_2,
                            "name": "iPhone 17 Pro",
                            "state": "Shutdown",
                            "isAvailable": False,
                        },
                    ]
                }
            }
        )
        devices = parse_simctl_devices(sample)
        assert len(devices) == 2
        assert devices[0].udid == SAMPLE_UDID
        assert devices[0].state == "Booted"
        assert devices[0].is_available is True
        assert devices[1].is_available is False

        with pytest.raises(IphoneBridgeError, match="Malformed JSON"):
            parse_simctl_devices("{not-json")
        with pytest.raises(IphoneBridgeError, match="missing 'devices'"):
            parse_simctl_devices("{}")

    def test_parse_guest_environment_probe_and_json(self) -> None:
        probe_out = (
            "MACOS_VERSION=27.2.1\n"
            "MACOS_BUILD=26B131\n"
            "ARCH=arm64\n"
            "XCODE_VERSION=Xcode 18.0\n"
            "SIMCTL_AVAILABLE=1\n"
            "RUNTIMES_JSON_BEGIN\n"
            '{"runtimes": [{"name": "iOS 27.2", "isAvailable": true}]}\n'
            "RUNTIMES_JSON_END\n"
        )
        env = parse_guest_environment(probe_out)
        assert env.macos_version == "27.2.1"
        assert env.macos_build == "26B131"
        assert env.arch == "arm64"
        assert env.xcode_version == "Xcode 18.0"
        assert env.simctl_available is True
        assert env.runtimes == ["iOS 27.2"]

        env_json = parse_guest_environment(json.dumps(env.to_dict()))
        assert env_json == env

        # Malformed non-list 'runtimes' payloads must not crash with TypeError.
        for bad_json in ('{"runtimes": null}', '{"runtimes": 123}', '{"runtimes": "iOS"}'):
            bad_probe = (
                "MACOS_VERSION=27.2.1\n"
                "ARCH=arm64\n"
                "SIMCTL_AVAILABLE=1\n"
                "RUNTIMES_JSON_BEGIN\n"
                f"{bad_json}\n"
                "RUNTIMES_JSON_END\n"
            )
            parsed_bad = parse_guest_environment(bad_probe)
            assert parsed_bad.simctl_available is True
            assert parsed_bad.runtimes == []

    def test_udid_bundle_id_and_url_validators(self) -> None:
        assert validate_udid("booted") == "booted"
        assert validate_udid(SAMPLE_UDID) == SAMPLE_UDID
        with pytest.raises(IphoneBridgeError):
            validate_udid("not-a-uuid; id")

        assert validate_bundle_id("com.x10xcapital.app") == "com.x10xcapital.app"
        with pytest.raises(IphoneBridgeError):
            validate_bundle_id("-bad.bundle")
        with pytest.raises(IphoneBridgeError):
            validate_bundle_id("com.app;rm -rf /")

        assert validate_open_url("https://x10xcapital.com/app") == "https://x10xcapital.com/app"
        assert validate_open_url("exp://127.0.0.1:8081") == "exp://127.0.0.1:8081"
        assert validate_open_url("x10x://portfolio/holdings") == "x10x://portfolio/holdings"
        with pytest.raises(IphoneBridgeError):
            validate_open_url("javascript:alert(1)")
        with pytest.raises(IphoneBridgeError):
            validate_open_url("https://example.com/a b")


class TestIphoneBridge:
    def _make_bridge(self) -> tuple[IphoneBridge, MagicMock]:
        ssh = MagicMock(spec=GuestSshClient)
        return IphoneBridge(ssh), ssh

    def test_boot_by_name_and_launch_and_open_url(self) -> None:
        bridge, ssh = self._make_bridge()
        devices_json = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "simbox-iphone",
                            "state": "Shutdown",
                            "isAvailable": True,
                        }
                    ]
                }
            }
        )
        ssh.run.side_effect = [
            _completed(devices_json),
            _completed(""),
            _completed("com.x10x.app: 4242\n"),
            _completed(""),
            _completed(""),
        ]

        assert "Booted" in bridge.boot("simbox-iphone")
        assert bridge.launch_app(SAMPLE_UDID, "com.x10x.app", args=("--env", "staging")) == (
            "com.x10x.app: 4242"
        )
        bridge.open_url("booted", "exp://127.0.0.1:8081")
        bridge.shutdown("booted")

        cmds = [call.args[0] for call in ssh.run.call_args_list]
        assert cmds[1] == f"xcrun simctl boot {SAMPLE_UDID}"
        assert cmds[2] == f"xcrun simctl launch {SAMPLE_UDID} com.x10x.app --env staging"
        assert cmds[3] == "xcrun simctl openurl booted exp://127.0.0.1:8081"
        assert cmds[4] == "xcrun simctl shutdown booted"

    def test_install_app_rejects_ipa_and_nul_and_uploads_validated_tar_preserving_symlinks(
        self, tmp_path: Path
    ) -> None:
        bridge, ssh = self._make_bridge()

        # NUL rejected BEFORE resolve() (must raise IphoneBridgeError, not ValueError).
        with pytest.raises(IphoneBridgeError, match="Invalid app bundle path"):
            bridge.install_app(SAMPLE_UDID, Path("/tmp/bad\x00.app"))

        # .ipa explicitly rejected with helpful message (direct or via .app symlink).
        ipa_file = tmp_path / "MyApp.ipa"
        ipa_file.write_bytes(b"PK\x03\x04")
        with pytest.raises(IphoneBridgeError, match=r"simulator-built \.app bundle directory"):
            bridge.install_app(SAMPLE_UDID, ipa_file)

        ipa_symlink = tmp_path / "Tricky.app"
        ipa_symlink.symlink_to(ipa_file)
        with pytest.raises(IphoneBridgeError, match=r"simulator-built \.app bundle directory"):
            bridge.install_app(SAMPLE_UDID, ipa_symlink)

        # Non-directory target behind .app symlink is rejected.
        plain_file = tmp_path / "not_a_dir"
        plain_file.write_text("hi", encoding="utf-8")
        file_link = tmp_path / "FileTarget.app"
        file_link.symlink_to(plain_file)
        with pytest.raises(IphoneBridgeError, match=r"expected a simulator-built"):
            bridge.install_app(SAMPLE_UDID, file_link)

        # Symlink Latest.app -> build/output_dir (without .app on target) is accepted,
        # and internal framework symlinks are preserved in the uploaded tar archive.
        output_dir = tmp_path / "build" / "output_dir"
        fw_ver_a = output_dir / "Frameworks" / "Core.framework" / "Versions" / "A"
        fw_ver_a.mkdir(parents=True)
        (fw_ver_a / "Core").write_bytes(b"\xcf\xfa\xed\xfe")
        (fw_ver_a / "Core").chmod(0o755)
        (output_dir / "Frameworks" / "Core.framework" / "Versions" / "Current").symlink_to("A")
        (output_dir / "Frameworks" / "Core.framework" / "Core").symlink_to("Versions/Current/Core")
        (output_dir / "Info.plist").write_text("<plist/>", encoding="utf-8")

        link_app = tmp_path / "Latest.app"
        link_app.symlink_to(output_dir)

        captured_members: dict[str, tarfile.TarInfo] = {}
        captured_cmd: list[str] = []

        def inspect_tar_stream(
            cmd: str, writer: object, **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            captured_cmd.append(cmd)
            buf = io.BytesIO()
            assert callable(writer)
            writer(buf)
            buf.seek(0)
            with tarfile.open(fileobj=buf, mode="r|") as tf:
                for member in tf:
                    captured_members[member.name] = member
            return _completed()

        ssh.run_stream_stdin.side_effect = inspect_tar_stream

        result = bridge.install_app(SAMPLE_UDID, link_app)
        assert "Latest.app" in result
        ssh.copy_to_guest.assert_not_called()
        ssh.run.assert_not_called()
        ssh.run_stream_stdin.assert_called_once()

        # Verify tar contents preserve relative internal symlinks strictly under app.app/.
        assert "app.app" in captured_members
        assert "app.app/Info.plist" in captured_members
        assert captured_members["app.app/Info.plist"].isreg()
        cur_link = captured_members["app.app/Frameworks/Core.framework/Versions/Current"]
        assert cur_link.issym()
        assert cur_link.linkname == "A"
        bin_link = captured_members["app.app/Frameworks/Core.framework/Core"]
        assert bin_link.issym()
        assert bin_link.linkname == "Versions/Current/Core"

        cmd = captured_cmd[0]
        assert "mkdir -p -- /tmp/simbox-app-" in cmd
        assert "chmod -- 700 /tmp/simbox-app-" in cmd
        assert "trap 'chmod -R -- u+w /tmp/simbox-app-" in cmd
        assert "trap 'exit 129' HUP" in cmd
        assert "trap 'exit 130' INT" in cmd
        assert "trap 'exit 143' TERM" in cmd
        assert "tar -xf - -C /tmp/simbox-app-" in cmd
        assert f"xcrun simctl install {SAMPLE_UDID} /tmp/simbox-app-" in cmd
        assert "/app.app" in cmd

    def test_validate_app_bundle_tree_rejects_escaping_symlinks_and_special_files(
        self, tmp_path: Path
    ) -> None:
        bridge, ssh = self._make_bridge()
        outside_file = tmp_path / "secret.txt"
        outside_file.write_text("top-secret", encoding="utf-8")
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()

        # 1. Absolute symlink rejected.
        app_abs = tmp_path / "Abs.app"
        app_abs.mkdir()
        (app_abs / "leak").symlink_to(outside_file)
        with pytest.raises(IphoneBridgeError, match="absolute target"):
            _validate_app_bundle_tree(app_abs)
        with pytest.raises(IphoneBridgeError, match="absolute target"):
            bridge.install_app(SAMPLE_UDID, app_abs)
        ssh.run.assert_not_called()

        # 2. Relative file symlink escaping bundle root rejected.
        app_rel_file = tmp_path / "RelFile.app"
        (app_rel_file / "Sub").mkdir(parents=True)
        (app_rel_file / "Sub" / "leak").symlink_to("../../secret.txt")
        with pytest.raises(IphoneBridgeError, match="escapes bundle root"):
            _validate_app_bundle_tree(app_rel_file)

        # 3. Relative directory symlink escaping bundle root rejected.
        app_rel_dir = tmp_path / "RelDir.app"
        (app_rel_dir / "Frameworks").mkdir(parents=True)
        (app_rel_dir / "Frameworks" / "Escape").symlink_to("../../outside_dir")
        with pytest.raises(IphoneBridgeError, match="escapes bundle root"):
            _validate_app_bundle_tree(app_rel_dir)

        # 4. Symlink escaping and re-entering via host bundle name rejected.
        app_reenter = tmp_path / "Reenter.app"
        (app_reenter / "Sub").mkdir(parents=True)
        (app_reenter / "Info.plist").write_text("<plist/>", encoding="utf-8")
        (app_reenter / "Sub" / "sneaky").symlink_to("../../Reenter.app/Info.plist")
        with pytest.raises(IphoneBridgeError, match="escapes bundle root"):
            _validate_app_bundle_tree(app_reenter)

        # 5. FIFO special node inside bundle rejected.
        app_fifo = tmp_path / "Fifo.app"
        app_fifo.mkdir()
        os.mkfifo(app_fifo / "pipe")
        with pytest.raises(IphoneBridgeError, match="Unsupported special file"):
            _validate_app_bundle_tree(app_fifo)

    def test_install_app_cleans_up_remote_temp_on_failure_and_logs_cleanup_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        bridge, ssh = self._make_bridge()
        app_dir = tmp_path / "MyApp.app"
        app_dir.mkdir()

        ssh.run_stream_stdin.side_effect = SshError("install failed")
        ssh.run.side_effect = SshError("cleanup denied")

        with (
            caplog.at_level(logging.WARNING, logger="simbox.iphone"),
            pytest.raises(SshError, match="install failed"),
        ):
            bridge.install_app(SAMPLE_UDID, app_dir)

        ssh.run_stream_stdin.assert_called_once()
        last_cmd = ssh.run.call_args_list[-1].args[0]
        assert "chmod -R -- u+w /tmp/simbox-app-" in last_cmd
        assert "rm -rf -- /tmp/simbox-app-" in last_cmd
        assert any(
            "Failed to remove temporary guest path /tmp/simbox-app-" in rec.message
            for rec in caplog.records
        )

    def test_install_app_mid_stream_iphone_bridge_error_cleans_up_remote_temp(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        bridge, ssh = self._make_bridge()
        app_dir = tmp_path / "Flaky.app"
        app_dir.mkdir()
        (app_dir / "Info.plist").write_text("<plist/>", encoding="utf-8")

        ssh.run_stream_stdin.side_effect = IphoneBridgeError("TOCTOU read failure mid-stream")
        ssh.run.return_value = _completed()

        with pytest.raises(IphoneBridgeError, match="TOCTOU read failure mid-stream"):
            bridge.install_app(SAMPLE_UDID, app_dir)

        ssh.run.assert_called_once()
        cleanup_cmd = ssh.run.call_args.args[0]
        assert "chmod -R -- u+w /tmp/simbox-app-" in cleanup_cmd
        assert "rm -rf -- /tmp/simbox-app-" in cleanup_cmd

        # Even if cleanup fails, primary IphoneBridgeError is not masked and warning is logged.
        ssh.reset_mock()
        ssh.run_stream_stdin.side_effect = IphoneBridgeError("bundle vanished")
        ssh.run.side_effect = SshError("cleanup ssh dropped")
        with (
            caplog.at_level(logging.WARNING, logger="simbox.iphone"),
            pytest.raises(IphoneBridgeError, match="bundle vanished"),
        ):
            bridge.install_app(SAMPLE_UDID, app_dir)
        assert any(
            "Failed to remove temporary guest path /tmp/simbox-app-" in rec.message
            for rec in caplog.records
        )

    def test_screenshot_atomic_save_short_staging_name_and_isolated_cleanup(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        bridge, ssh = self._make_bridge()
        with pytest.raises(IphoneBridgeError, match="Invalid screenshot output path"):
            bridge.screenshot("booted", Path("/tmp/bad\x00.png"))

        # Long filename (>240 bytes) must still succeed using a short independent staging name
        # in a single streaming SSH call.
        long_name = f"{'s' * 240}.png"
        out_png = tmp_path / "screens" / long_name
        seen_local_tmp: list[Path] = []
        orig_replace = os.replace

        def spy_replace(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
            seen_local_tmp.append(Path(src))
            orig_replace(src, dst)

        valid_png = _minimal_valid_png()
        ssh.run_bytes.return_value = _completed_bytes(stdout=valid_png)

        with patch("simbox.iphone.os.replace", side_effect=spy_replace):
            saved = bridge.screenshot("booted", out_png)
        assert saved == out_png.resolve()
        assert out_png.read_bytes() == valid_png
        assert len(seen_local_tmp) == 1
        assert len(seen_local_tmp[0].name) < 64
        assert seen_local_tmp[0].name.startswith(".simbox-shot-")
        ssh.run_bytes.assert_called_once()
        shot_cmd = ssh.run_bytes.call_args.args[0]
        assert "trap 'rm -f -- /tmp/simbox-shot-" in shot_cmd
        assert "trap 'exit 129' HUP" in shot_cmd
        assert "trap 'exit 130' INT" in shot_cmd
        assert "trap 'exit 143' TERM" in shot_cmd
        assert "xcrun simctl io booted screenshot /tmp/simbox-shot-" in shot_cmd
        assert ">&2 && cat -- /tmp/simbox-shot-" in shot_cmd
        ssh.run.assert_not_called()
        ssh.copy_from_guest.assert_not_called()

        # Empty or non-PNG output raises IphoneBridgeError without writing destination.
        ssh.reset_mock()
        ssh.run_bytes.return_value = _completed_bytes(stdout=b"not a png")
        bad_png = tmp_path / "screens" / "nonpng.png"
        with pytest.raises(IphoneBridgeError, match="empty or non-PNG"):
            bridge.screenshot("booted", bad_png)
        assert not bad_png.exists()

        # Truncated PNG without mandatory RFC 2083 IEND chunk raises and preserves existing dest.
        existing_dest = tmp_path / "screens" / "existing.png"
        existing_dest.write_bytes(b"original-good-screenshot")
        for truncated in (
            b"\x89PNG\r\n\x1a\nshort",
            valid_png[:-1],
            b"\x89PNG\r\n\x1a\n" + b"\x00" * 100,
        ):
            ssh.reset_mock()
            ssh.run_bytes.return_value = _completed_bytes(stdout=truncated)
            with pytest.raises(IphoneBridgeError, match="empty or non-PNG"):
                bridge.screenshot("booted", existing_dest)
            assert existing_dest.read_bytes() == b"original-good-screenshot"

        # On run_bytes SshError, defensive remote cleanup runs and logs warning without masking.
        ssh.reset_mock()
        ssh.run_bytes.side_effect = SshError("stream failed")
        ssh.run.side_effect = SshError("remote rm failed")
        bad_out = tmp_path / "screens" / "failed.png"
        with (
            caplog.at_level(logging.WARNING, logger="simbox.iphone"),
            pytest.raises(SshError, match="stream failed"),
        ):
            bridge.screenshot("booted", bad_out)
        assert not bad_out.exists()
        assert ssh.run.call_args_list[-1].args[0].startswith("rm -f -- /tmp/simbox-shot-")
        assert any(
            "Failed to remove temporary guest path /tmp/simbox-shot-" in rec.message
            for rec in caplog.records
        )

    def test_run_guest_script_streams_over_stdin_and_validates_local_file(
        self, tmp_path: Path
    ) -> None:
        bridge, ssh = self._make_bridge()
        with pytest.raises(IphoneBridgeError, match="Invalid guest script path"):
            bridge.run_guest_script(Path("/tmp/bad\x00.sh"))
        with pytest.raises(IphoneBridgeError, match="Guest script not found"):
            bridge.run_guest_script(tmp_path / "missing.sh")

        script = tmp_path / "hello.sh"
        script_body = "#!/usr/bin/env bash\necho ok\n"
        script.write_text(script_body, encoding="utf-8")

        # Symlink script must be rejected by O_NOFOLLOW.
        sym_script = tmp_path / "link.sh"
        sym_script.symlink_to(script)
        with pytest.raises(IphoneBridgeError, match="Failed to open guest script"):
            bridge.run_guest_script(sym_script)

        # Single-call stdin-streamed execution with arguments.
        ssh.run_bytes.return_value = _completed_bytes(stdout=b"script output\n")
        out = bridge.run_guest_script(script, args=("--boot", "arg with space"), timeout=90.0)
        assert out == "script output\n"
        ssh.run.assert_not_called()
        ssh.copy_to_guest.assert_not_called()
        ssh.run_bytes.assert_called_once_with(
            "bash -s -- --boot 'arg with space'",
            stdin_bytes=script_body.encode("utf-8"),
            timeout=90.0,
        )

        # Remote SshError propagates directly.
        ssh.reset_mock()
        ssh.run_bytes.side_effect = SshError("script boom")
        with pytest.raises(SshError, match="script boom"):
            bridge.run_guest_script(script, args=("--boot",))


class TestSshConfigRenderAndGuestScripts:
    def test_render_ssh_config_entry(self, tmp_path: Path) -> None:
        cfg = SshConfig(
            host="127.0.0.1",
            port=2222,
            user="simbox",
            identity_file=tmp_path / "id_ed25519",
            known_hosts_file=tmp_path / "known_hosts",
        )
        stanza = render_ssh_config_entry("ios27", cfg)
        assert "Host simbox-ios27" in stanza
        assert "HostName 127.0.0.1" in stanza
        assert "Port 2222" in stanza
        assert "User simbox" in stanza
        assert "IdentitiesOnly yes" in stanza
        assert f'    UserKnownHostsFile "{tmp_path / "known_hosts"}"' in stanza
        assert f'    IdentityFile "{tmp_path / "id_ed25519"}"' in stanza
        assert "RemoteForward 8081" in stanza
        assert "LocalForward 8081" in stanza

    @pytest.mark.parametrize("script_name", ["debloat-macos.sh", "bootstrap-simulator.sh"])
    def test_packaged_guest_scripts_executable_and_valid_bash_syntax(
        self, script_name: str
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath(script_name)
        with importlib.resources.as_file(resource) as script_path:
            assert script_path.is_file(), f"Missing packaged guest script: {script_name}"
            assert os.access(script_path, os.X_OK), f"Guest script not executable: {script_path}"
            proc = subprocess.run(
                [_bash_executable(), "-n", str(script_path)],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(),
                check=False,
            )
            assert proc.returncode == 0, f"bash -n failed for {script_name}: {proc.stderr}"

    def test_bootstrap_script_compat32_with_failing_python3_stub_escapes_json(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "stub_bin"
        bin_dir.mkdir()

        # Simulate Apple's /usr/bin/python3 xcselect stub that exists on PATH but exits 1.
        py_stub = bin_dir / "python3"
        py_stub.write_text("#!/bin/sh\necho 'xcrun: error: no CLT' >&2\nexit 1\n", encoding="utf-8")
        py_stub.chmod(0o755)

        sw_stub = bin_dir / "sw_vers"
        sw_stub.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "-productVersion" ]; then\n'
            '  printf "%s" \'27.2\\"a\'\n'
            '  printf "\\tb\\rc\\nd"\n'
            "else\n"
            "  printf '26B131'\n"
            "fi\n",
            encoding="utf-8",
        )
        sw_stub.chmod(0o755)

        for name in ("xcode-select", "xcodebuild", "xcrun"):
            stub = bin_dir / name
            stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            stub.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [
                    _bash_executable(),
                    "-c",
                    'script="$1" && shift && shopt -s compat32 && source "$script"',
                    "_",
                    str(script_path),
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["macos_version"] == '27.2\\"a\tb\rc\nd'
        assert parsed["macos_build"] == "26B131"
        assert parsed["simctl_available"] is False
        assert parsed["runtimes"] == []
        assert parsed["simulator"] is None
        assert parsed["xcode_path"] is None
        assert parsed["xcode_version"] is None

    def test_bootstrap_script_python_path_uses_supported_device_types_and_single_runtime_call(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "py_bin"
        bin_dir.mkdir()
        _write_python3_wrapper(bin_dir)
        call_log = tmp_path / "xcrun_calls.log"

        sw_stub = bin_dir / "sw_vers"
        sw_stub.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "-productVersion" ]; then echo "27.2.1"; else echo "26B131"; fi\n',
            encoding="utf-8",
        )
        sw_stub.chmod(0o755)

        xs_stub = bin_dir / "xcode-select"
        xs_stub.write_text("#!/bin/sh\necho /Applications/Xcode.app/Contents/Developer\n")
        xs_stub.chmod(0o755)

        xb_stub = bin_dir / "xcodebuild"
        xb_stub.write_text("#!/bin/sh\necho 'Xcode 18.0'\n")
        xb_stub.chmod(0o755)

        xcrun_stub = bin_dir / "xcrun"
        xcrun_stub.write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> "{call_log}"\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true,'
            '"supportedDeviceTypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro",'
            '"name":"iPhone 17 Pro"}]}]}\n'
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            "  echo '{\"devices\":{}}'\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "create" ]; then\n'
            f'  echo "{SAMPLE_UDID}"\n'
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "boot" ]; then\n'
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        xcrun_stub.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [_bash_executable(), str(script_path), "--boot"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["simctl_available"] is True
        assert parsed["runtimes"] == ["iOS 27.2"]
        assert parsed["simulator"]["udid"] == SAMPLE_UDID
        assert parsed["simulator"]["runtime"] == "com.apple.CoreSimulator.SimRuntime.iOS-27-2"
        assert parsed["simulator"]["created"] is True
        assert parsed["simulator"]["booted"] is True
        assert parsed["simulator"]["boot_status"] == "booted"

        calls = call_log.read_text(encoding="utf-8").splitlines()
        # list runtimes called once; devicetypes skipped because supportedDeviceTypes matched.
        assert calls.count("simctl list runtimes --json") == 1
        assert not any("devicetypes" in c for c in calls)
        assert any("iPhone-17-Pro" in c for c in calls)

    def test_bootstrap_script_strict_supported_device_types_does_not_create_incompatible_iphone(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "strict_bin"
        bin_dir.mkdir()
        _write_python3_wrapper(bin_dir)
        call_log = tmp_path / "strict_calls.log"

        for name in ("sw_vers", "xcode-select", "xcodebuild"):
            stub = bin_dir / name
            stub.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            stub.chmod(0o755)

        xcrun_stub = bin_dir / "xcrun"
        xcrun_stub.write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> "{call_log}"\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true,'
            '"supportedDeviceTypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPad-Pro",'
            '"name":"iPad Pro"}]}]}\n'
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            "  echo '{\"devices\":{}}'\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devicetypes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"devicetypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro",'
            '"name":"iPhone 17 Pro"}]}\n'
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        xcrun_stub.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [_bash_executable(), str(script_path), "--boot"],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["simulator"]["udid"] is None
        assert parsed["simulator"]["created"] is False
        assert parsed["simulator"]["booted"] is False
        assert parsed["simulator"]["boot_status"] == "no_supported_iphone_devicetype"

        calls = call_log.read_text(encoding="utf-8").splitlines()
        assert not any("devicetypes" in c for c in calls)
        assert not any("create " in c for c in calls)

    def test_bootstrap_script_reuses_existing_simulator_actual_runtime(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "reuse_bin"
        bin_dir.mkdir()
        _write_python3_wrapper(bin_dir)
        call_log = tmp_path / "reuse_calls.log"

        for name in ("sw_vers", "xcode-select", "xcodebuild"):
            stub = bin_dir / name
            stub.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            stub.chmod(0o755)

        xcrun_stub = bin_dir / "xcrun"
        xcrun_stub.write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> "{call_log}"\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"runtimes":['
            '{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true},'
            '{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-26-4",'
            '"name":"iOS 26.4","version":"26.4","isAvailable":true}'
            "]}\n"
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            '  cat <<"EOF"\n'
            '{"devices":{"com.apple.CoreSimulator.SimRuntime.iOS-26-4":['
            f'{{"udid":"{SAMPLE_UDID}","name":"simbox-iphone","state":"Booted","isAvailable":true}}'
            "]}}\n"
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        xcrun_stub.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [_bash_executable(), str(script_path), "--boot"],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["simulator"]["udid"] == SAMPLE_UDID
        # Report reused simulator's actual runtime (iOS-26-4), NOT newest selected (iOS-27-2).
        assert parsed["simulator"]["runtime"] == "com.apple.CoreSimulator.SimRuntime.iOS-26-4"
        assert parsed["simulator"]["created"] is False
        assert parsed["simulator"]["booted"] is True
        assert parsed["simulator"]["boot_status"] == "already_booted"
        calls = call_log.read_text(encoding="utf-8").splitlines()
        assert not any("create " in c for c in calls)

    def test_app_bundle_rejects_escape_and_reenter_and_symlink_loop_and_normalizes_0555(
        self, tmp_path: Path
    ) -> None:
        import tarfile as _tarfile

        from simbox.iphone import _pack_app_bundle_tar, _validate_app_bundle_tree

        # 1. Escape-and-reenter chain: Sub/hop -> .., Sub/sneaky -> hop/../Reenter.app/Info.plist
        reenter = tmp_path / "Reenter.app"
        (reenter / "Sub").mkdir(parents=True)
        (reenter / "Info.plist").write_text("<plist/>", encoding="utf-8")
        os.symlink("..", reenter / "Sub" / "hop")
        os.symlink("hop/../Reenter.app/Info.plist", reenter / "Sub" / "sneaky")
        with pytest.raises(IphoneBridgeError, match="escapes bundle root"):
            _validate_app_bundle_tree(reenter)

        # 2. Direct symlink loop: a -> b, b -> a
        loop_app = tmp_path / "Loop.app"
        loop_app.mkdir()
        os.symlink("b", loop_app / "a")
        os.symlink("a", loop_app / "b")
        with pytest.raises(IphoneBridgeError, match="Symlink loop"):
            _validate_app_bundle_tree(loop_app)

        # 3. Read-only 0o555 dir inside bundle gets normalized to owner-writable (| 0o700)
        ro_app = tmp_path / "ReadOnly.app"
        sub = ro_app / "Resources"
        sub.mkdir(parents=True)
        (sub / "data.txt").write_text("hi", encoding="utf-8")
        sub.chmod(0o555)
        tar_out = tmp_path / "ro.tar"
        try:
            _pack_app_bundle_tar(ro_app, tar_out)
            with _tarfile.open(tar_out, "r") as tf:
                res_member = tf.getmember("app.app/Resources")
                assert (res_member.mode & 0o700) == 0o700
                assert (res_member.mode & ~0o777) == 0
        finally:
            sub.chmod(0o755)

    def test_bootstrap_script_respects_explicit_empty_supported_device_types(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "empty_dt_bin"
        bin_dir.mkdir()
        _write_python3_wrapper(bin_dir)
        call_log = tmp_path / "empty_dt_calls.log"

        for name in ("sw_vers", "xcode-select", "xcodebuild"):
            stub = bin_dir / name
            stub.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            stub.chmod(0o755)

        xcrun_stub = bin_dir / "xcrun"
        xcrun_stub.write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> "{call_log}"\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true,'
            '"supportedDeviceTypes":[]}]}\n'
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            "  echo '{\"devices\":{}}'\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        xcrun_stub.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [_bash_executable(), str(script_path)],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["simulator"]["udid"] is None
        assert parsed["simulator"]["boot_status"] == "no_supported_iphone_devicetype"
        calls = call_log.read_text(encoding="utf-8").splitlines()
        assert not any("devicetypes" in c for c in calls)


class TestControlMasterMultiplexing:
    def test_validates_multiplex_and_control_persist(self) -> None:
        with pytest.raises(SshError, match="multiplex must be a boolean"):
            SshConfig(multiplex=1)  # type: ignore[arg-type]
        for bad_persist in (True, False, -1, 86401, "300"):
            with pytest.raises(SshError, match="control_persist"):
                SshConfig(control_persist=bad_persist)  # type: ignore[arg-type]

        client_zero = GuestSshClient(SshConfig(control_persist=0))
        argv_zero = client_zero.build_ssh_argv("true")
        assert "ControlPersist=no" in argv_zero

        client_600 = GuestSshClient(SshConfig(control_persist=600))
        argv_600 = client_600.build_ssh_argv("true")
        assert "ControlPersist=600" in argv_600

    def test_control_path_deterministic_short_and_falls_back_when_long_or_unsafe(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        c1 = GuestSshClient(SshConfig(port=2222, known_hosts_file=tmp_path / "kh"))
        c2 = GuestSshClient(SshConfig(port=2222, known_hosts_file=tmp_path / "kh"))
        c3 = GuestSshClient(SshConfig(port=2223, known_hosts_file=tmp_path / "kh"))
        c_remote = GuestSshClient(
            SshConfig(host="10.0.0.5", port=2222, known_hosts_file=tmp_path / "kh")
        )
        p1 = c1.control_path
        p2 = c2.control_path
        p3 = c3.control_path
        p_remote = c_remote.control_path
        assert p1 is not None and p2 is not None and p3 is not None and p_remote is not None
        assert p1 == p2
        assert p1 != p3
        assert p1 != p_remote
        assert p1.name.startswith("m-l-2222-") and p1.name.endswith(".sock")
        assert len(p1.name) == len("m-l-2222-") + 12 + len(".sock")
        assert len(os.fsencode(p1)) < _CONTROL_SOCKET_PATH_LIMIT
        remote_tag = _ssh_host_tag("10.0.0.5")
        assert remote_tag.startswith("h") and len(remote_tag) == 7
        assert p_remote.name.startswith(f"m-{remote_tag}-2222-")
        assert len(os.fsencode(p_remote)) < _CONTROL_SOCKET_PATH_LIMIT

        # A 90-95 byte XDG_RUNTIME_DIR ControlPath candidate must fall back cleanly (< 86 bytes
        # to leave headroom for OpenSSH muxserver_listen's +17-byte temp suffix).
        filename_len = len(os.fsencode(p1.name))
        # Target candidate length = 92 bytes: len(xdg) + len("/simbox-ssh/") + filename_len == 92.
        xdg_len = 92 - len("/simbox-ssh/") - filename_len
        xdg_92 = "/" + "r" * (xdg_len - 1)
        assert 90 <= len(os.fsencode(Path(xdg_92) / "simbox-ssh" / p1.name)) <= 95
        monkeypatch.setenv("XDG_RUNTIME_DIR", xdg_92)
        p_92_fallback = c1.control_path
        assert p_92_fallback is not None
        assert len(os.fsencode(p_92_fallback)) < _CONTROL_SOCKET_PATH_LIMIT
        assert str(p_92_fallback).startswith(os.environ["TMPDIR"])

        # Long XDG_RUNTIME_DIR (>80 chars) falls back to short TMPDIR candidate.
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/" + "a" * 90)
        p_fallback = c1.control_path
        assert p_fallback is not None
        assert len(os.fsencode(p_fallback)) < _CONTROL_SOCKET_PATH_LIMIT
        assert str(p_fallback).startswith(os.environ["TMPDIR"])

        # Unsafe XDG_RUNTIME_DIR containing '%' or '"' falls back safely.
        monkeypatch.setenv("XDG_RUNTIME_DIR", '/tmp/bad"dir')
        p_safe = c1.control_path
        assert p_safe is not None
        assert '"' not in str(p_safe)
        assert len(os.fsencode(p_safe)) < _CONTROL_SOCKET_PATH_LIMIT

    def test_resolve_control_path_skips_symlinked_and_foreign_uid_squatted_dirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        xdg_dir = Path(os.environ["XDG_RUNTIME_DIR"])
        tmp_dir = Path(os.environ["TMPDIR"])
        client = GuestSshClient(SshConfig(port=2247, known_hosts_file=tmp_path / "kh"))

        # 1. Symlinked XDG_RUNTIME_DIR/simbox-ssh is skipped in favor of TMPDIR candidate.
        decoy = tmp_path / "decoy"
        decoy.mkdir()
        xdg_mux = xdg_dir / "simbox-ssh"
        xdg_mux.symlink_to(decoy)
        p_sym = client.control_path
        assert p_sym is not None
        assert p_sym.parent == tmp_dir / f"simbox-ssh-{os.getuid()}"
        xdg_mux.unlink()

        # 2. Foreign-UID squatted XDG_RUNTIME_DIR/simbox-ssh is skipped in favor of TMPDIR.
        xdg_mux.mkdir(mode=0o700)
        xdg_mux_ino = os.stat(xdg_mux).st_ino
        real_fstat = os.fstat

        def fake_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if st.st_ino == xdg_mux_ino:
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid + 1,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        with patch("simbox.iphone.os.fstat", side_effect=fake_fstat):
            p_squat = client.control_path
        assert p_squat is not None
        assert p_squat.parent == tmp_dir / f"simbox-ssh-{os.getuid()}"

    def test_ensure_control_dir_enforces_0700_and_rejects_symlinks_and_foreign_uid(
        self, tmp_path: Path
    ) -> None:
        mux_dir = tmp_path / "simbox-ssh"
        _ensure_control_dir(mux_dir)
        assert stat.S_IMODE(mux_dir.stat().st_mode) == 0o700

        # Tightens loose permissions back to 0o700.
        mux_dir.chmod(0o755)
        _ensure_control_dir(mux_dir)
        assert stat.S_IMODE(mux_dir.stat().st_mode) == 0o700

        # Rejects symlink.
        sym_dir = tmp_path / "sym-ssh"
        sym_dir.symlink_to(mux_dir)
        with pytest.raises(SshError, match="must not be a symlink"):
            _ensure_control_dir(sym_dir)

        # Rejects regular file.
        reg_file = tmp_path / "not-a-dir"
        reg_file.write_text("x", encoding="utf-8")
        with pytest.raises(SshError, match="not a directory"):
            _ensure_control_dir(reg_file)

        # Rejects foreign UID.
        real_fstat = os.fstat

        def fake_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            return os.stat_result(
                (
                    st.st_mode,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    st.st_uid + 1,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )

        with (
            patch("simbox.iphone.os.fstat", side_effect=fake_fstat),
            pytest.raises(SshError, match="owned by uid"),
        ):
            _ensure_control_dir(mux_dir)

    def test_close_master_and_close_ssh_masters_for_port(self, tmp_path: Path) -> None:
        client = GuestSshClient(SshConfig(port=2244, known_hosts_file=tmp_path / "kh"))
        assert client.close_master() is False  # socket does not exist yet
        assert GuestSshClient(SshConfig(port=2244, multiplex=False)).close_master() is False

        ctrl_path = client.control_path
        assert ctrl_path is not None
        _ensure_control_dir(ctrl_path.parent)

        # Bind a real Unix socket so S_ISSOCK is True.
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)

            # 1. Clean `-O exit` success returns True.
            with patch("simbox.iphone.subprocess.run", return_value=_completed()) as mock_run:
                assert client.close_master() is True
            assert "-O" in mock_run.call_args.args[0]
            assert "exit" in mock_run.call_args.args[0]

            # 2. Failed `-O exit` + failed `-O check` unlinks dead Unix socket and returns True.
            with patch(
                "simbox.iphone.subprocess.run",
                side_effect=[
                    _completed(returncode=255, stderr="Control socket connect: refused"),
                    _completed(returncode=255, stderr="Control socket connect: refused"),
                ],
            ):
                assert client.close_master() is True
            assert not os.path.lexists(ctrl_path)
        finally:
            srv.close()

        # 3. close_ssh_masters_for_port scopes strictly by host tag AND port, ignoring
        # remote hosts on the same port and non-socket regular files.
        remote_tag = _ssh_host_tag("10.0.0.5")
        s1 = ctrl_path.parent / "m-l-2244-111111111111.sock"
        s_other_port = ctrl_path.parent / "m-l-2299-222222222222.sock"
        s_remote_same_port = ctrl_path.parent / f"m-{remote_tag}-2244-444444444444.sock"
        s_regular = ctrl_path.parent / "m-l-2244-333333333333.sock"
        s_regular.write_text("not a socket", encoding="utf-8")

        sock1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock3 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock1.bind(str(s1))
            sock1.listen(1)
            sock2.bind(str(s_other_port))
            sock2.listen(1)
            sock3.bind(str(s_remote_same_port))
            sock3.listen(1)
            with patch(
                "simbox.iphone.subprocess.run",
                side_effect=[
                    _completed(returncode=255, stderr="dead"),
                    _completed(returncode=255, stderr="dead"),
                ],
            ):
                count = close_ssh_masters_for_port(2244)
            assert count == 1
            assert not os.path.lexists(s1)
            assert os.path.lexists(s_other_port)
            # Remote host on the exact same port 2244 must remain untouched!
            assert os.path.lexists(s_remote_same_port)
            assert s_regular.is_file()

            # Closing explicitly for host="10.0.0.5" closes ONLY the remote host socket.
            with patch(
                "simbox.iphone.subprocess.run",
                side_effect=[
                    _completed(returncode=255, stderr="dead"),
                    _completed(returncode=255, stderr="dead"),
                ],
            ):
                remote_count = close_ssh_masters_for_port(2244, host="10.0.0.5")
            assert remote_count == 1
            assert not os.path.lexists(s_remote_same_port)
            assert os.path.lexists(s_other_port)
        finally:
            sock1.close()
            sock2.close()
            sock3.close()
            s_other_port.unlink(missing_ok=True)
            s_remote_same_port.unlink(missing_ok=True)
            s_regular.unlink(missing_ok=True)

        # 4. Loose permissions (!= 0o700) on control dir are ignored safely.
        ctrl_path.parent.chmod(0o755)
        try:
            assert close_ssh_masters_for_port(2244) == 0
        finally:
            ctrl_path.parent.chmod(0o700)

    def test_close_or_unlink_shares_single_monotonic_deadline_and_recovery_honors_budget(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(port=2248, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        _ensure_control_dir(ctrl_path.parent)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)

            # _close_or_unlink_control_socket shares one deadline across -O exit and -O check.
            seen_timeouts: list[float] = []
            clock = {"t": 100.0}

            def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_timeouts.append(float(kwargs["timeout"]))  # type: ignore[arg-type]
                clock["t"] += 0.6
                return _completed(returncode=255, stderr="failed")

            with (
                patch("simbox.iphone.time.monotonic", side_effect=lambda: clock["t"]),
                patch("simbox.iphone.subprocess.run", side_effect=fake_run),
            ):
                assert (
                    _close_or_unlink_control_socket(
                        ctrl_path, target="simbox@127.0.0.1", port=2248, timeout=1.0
                    )
                    is True
                )
            assert len(seen_timeouts) == 2
            assert seen_timeouts[0] == pytest.approx(1.0)
            assert seen_timeouts[1] == pytest.approx(0.4)
        finally:
            srv.close()

        # Re-bind and verify _exec forwards remaining budget (< 5.0s) into stale-socket recovery.
        srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv2.bind(str(ctrl_path))
            srv2.listen(1)
            recorded_timeouts: list[float] = []

            def spy_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                recorded_timeouts.append(float(kwargs["timeout"]))  # type: ignore[arg-type]
                if "-O" in argv:
                    return _completed(returncode=255, stderr="dead")
                if len(recorded_timeouts) == 1:
                    return _completed(returncode=255, stderr="Control socket connect: refused")
                return _completed(returncode=0, stdout="ok\n")

            with patch("simbox.iphone.subprocess.run", side_effect=spy_run):
                assert client.run("true", timeout=0.8).stdout == "ok\n"
            assert len(recorded_timeouts) == 3
            assert recorded_timeouts[1] <= 0.8
        finally:
            srv2.close()

    def test_stale_socket_automatic_recovery_retries_once(self, tmp_path: Path) -> None:
        client = GuestSshClient(SshConfig(port=2245, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        _ensure_control_dir(ctrl_path.parent)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)
            # First ssh call fails (exit 255 + mux stderr) -> -O check fails -> unlinks -> retry!
            with patch(
                "simbox.iphone.subprocess.run",
                side_effect=[
                    _completed(
                        returncode=255,
                        stderr=f"Control socket connect({ctrl_path}): Connection refused",
                    ),
                    _completed(returncode=255, stderr="dead"),  # -O check
                    _completed(returncode=0, stdout="recovered\n"),
                ],
            ) as mock_run:
                proc = client.run("echo hi")
            assert proc.stdout == "recovered\n"
            assert not os.path.lexists(ctrl_path)
            assert mock_run.call_count == 3
        finally:
            srv.close()

        # Non-mux exit 255 AND mid-session mux_client_read_packet must NEVER retry!
        for no_retry_stderr in (
            "Connection closed by remote host",
            "mux_client_read_packet: read header failed: Broken pipe",
        ):
            with (
                patch(
                    "simbox.iphone.subprocess.run",
                    return_value=_completed(returncode=255, stderr=no_retry_stderr),
                ) as mock_no_retry,
                pytest.raises(SshError, match=no_retry_stderr),
            ):
                client.run("echo hi")
            assert mock_no_retry.call_count == 1

            with (
                patch(
                    "simbox.iphone.subprocess.run",
                    return_value=_completed_bytes(
                        returncode=255, stderr=no_retry_stderr.encode("utf-8")
                    ),
                ) as mock_bytes_no_retry,
                pytest.raises(SshError, match=no_retry_stderr),
            ):
                client.run_bytes("echo hi")
            assert mock_bytes_no_retry.call_count == 1

        # run_stream_stdin must NEVER re-invoke writer if bytes were already written, even when
        # stderr matches a pre-session control socket error.
        srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv2.bind(str(ctrl_path))
            srv2.listen(1)
            writer_calls = {"n": 0}

            def counting_writer(fh: object) -> None:
                writer_calls["n"] += 1
                assert hasattr(fh, "write")
                fh.write(b"already-sent-bytes")  # type: ignore[attr-defined]

            py_mux_err = (
                "import sys; sys.stdin.buffer.read(); "
                "sys.stderr.write('Control socket connect: Connection refused\\n'); sys.exit(255)"
            )
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_mux_err]
                ),
                pytest.raises(SshError, match="Control socket connect"),
            ):
                client.run_stream_stdin("ignored", counting_writer, timeout=5.0)
            assert writer_calls["n"] == 1
        finally:
            srv2.close()
            ctrl_path.unlink(missing_ok=True)

    def test_counting_binary_writer_tracks_partial_broken_pipe_writelines_and_blocks_raw_attrs(
        self, tmp_path: Path
    ) -> None:
        # 1. Direct unit checks on _CountingBinaryWriter: empty writes, buffer types, writelines,
        # BrokenPipeError partial writes, and blocked raw-stream bypass attributes.
        buf = io.BytesIO()
        writer = _CountingBinaryWriter(buf)
        assert writer.bytes_written == 0
        assert writer.write_attempted is False

        # Empty write does not mark write_attempted.
        writer.write(b"")
        assert writer.bytes_written == 0
        assert writer.write_attempted is False

        # bytes, bytearray, memoryview all mark write_attempted and accumulate bytes_written.
        writer.write(b"abc")
        assert writer.write_attempted is True
        assert writer.bytes_written == 3
        writer.write(bytearray(b"de"))
        assert writer.bytes_written == 5
        writer.write(memoryview(b"fghij")[1:4])
        assert writer.bytes_written == 8

        # writelines delegates through write() so every chunk marks write_attempted & counts bytes.
        buf2 = io.BytesIO()
        writer2 = _CountingBinaryWriter(buf2)
        writer2.writelines([b"", bytearray(b"12"), memoryview(b"3456")[1:3]])
        assert writer2.write_attempted is True
        assert writer2.bytes_written == 4
        assert buf2.getvalue() == b"1245"

        # BrokenPipeError raised inside write() still leaves write_attempted=True.
        class _FailingPipe:
            def write(self, data: bytes) -> int:
                if not data:
                    return 0
                raise BrokenPipeError("pipe closed mid-write")

            def flush(self) -> None:
                pass

        writer_err = _CountingBinaryWriter(_FailingPipe())  # type: ignore[arg-type]
        with pytest.raises(BrokenPipeError):
            writer_err.writelines([b"", b"payload"])
        assert writer_err.write_attempted is True
        assert writer_err.bytes_written == 0

        # Raw bypass attributes are explicitly blocked.
        for blocked in ("raw", "detach", "fileno", "buffer", "write1"):
            assert not hasattr(writer, blocked)
            with pytest.raises(AttributeError, match=blocked):
                getattr(writer, blocked)

        # 2. End-to-end subprocess regression: child reads 16384 bytes from stdin and exits 255
        # with "Control socket connect: read=16384" while writer performs a single large 512 KiB
        # write hitting BrokenPipeError -> writer MUST be called ONLY ONCE (no retry).
        client = GuestSshClient(SshConfig(port=2250, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        _ensure_control_dir(ctrl_path.parent)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)
            writer_calls = {"n": 0}

            def large_single_write(fh: object) -> None:
                writer_calls["n"] += 1
                assert hasattr(fh, "write")
                fh.write(b"X" * (512 * 1024))  # type: ignore[attr-defined]

            py_partial_read = (
                "import sys\n"
                "buf = bytearray()\n"
                "target = 16384\n"
                "while len(buf) < target:\n"
                "    chunk = sys.stdin.buffer.read(target - len(buf))\n"
                "    if not chunk:\n"
                "        break\n"
                "    buf.extend(chunk)\n"
                "sys.stderr.write(f'Control socket connect: read={len(buf)}\\n')\n"
                "sys.stderr.flush()\n"
                "sys.exit(255)\n"
            )
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_partial_read]
                ),
                pytest.raises(SshError, match="Control socket connect: read=16384"),
            ):
                client.run_stream_stdin("ignored", large_single_write, timeout=10.0)

            assert writer_calls["n"] == 1
            assert os.path.lexists(ctrl_path)
        finally:
            srv.close()
            ctrl_path.unlink(missing_ok=True)

    def test_pinned_control_path_prevents_toctou_mismatch_in_argv_and_recovery(
        self, tmp_path: Path
    ) -> None:
        xdg_dir = Path(os.environ["XDG_RUNTIME_DIR"])
        tmp_dir = Path(os.environ["TMPDIR"])
        kh_file = tmp_path / "nested-kh" / "known_hosts"
        client = GuestSshClient(SshConfig(port=2251, known_hosts_file=kh_file))

        # Public build_*_argv methods must remain completely side-effect-free.
        xdg_mux = xdg_dir / "simbox-ssh"
        tmp_mux = tmp_dir / f"simbox-ssh-{os.getuid()}"
        assert not kh_file.parent.exists()
        assert not xdg_mux.exists()
        _ = client.build_ssh_argv("true")
        local_src = tmp_path / "upload.txt"
        local_src.write_text("hi", encoding="utf-8")
        _ = client.build_scp_to_guest_argv(local_src, "/tmp/upload.txt")
        _ = client.build_scp_from_guest_argv("/tmp/upload.txt", tmp_path / "dl.txt")
        assert not kh_file.parent.exists()
        assert not xdg_mux.exists()

        # Make the highest-priority mux dir unusable (symlinked squat) so _prepare_control_path
        # must fall back to TMPDIR/simbox-ssh-<uid>, create/verify it with 0o700, pin THAT exact
        # fallback path in argv, and pass THAT exact fallback path to stale-socket recovery even
        # if the higher-priority XDG_RUNTIME_DIR becomes usable again before recovery runs!
        decoy = tmp_path / "squat-decoy"
        decoy.mkdir()
        xdg_mux.symlink_to(decoy)

        expected_fallback = tmp_mux / client._control_socket_filename()
        _ensure_control_dir(tmp_mux)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        seen_argvs: list[list[str]] = []
        try:
            srv.bind(str(expected_fallback))
            srv.listen(1)

            def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_argvs.append(list(argv))
                if len(seen_argvs) == 1:
                    # Mid-flight TOCTOU: remove the squat in XDG_RUNTIME_DIR so a fresh
                    # self.control_path lookup would now resolve to XDG_RUNTIME_DIR instead of
                    # the fallback path that was actually passed in argv!
                    if os.path.lexists(xdg_mux):
                        xdg_mux.unlink()
                    return _completed(
                        returncode=255,
                        stderr=f"Control socket connect({expected_fallback}): Connection refused",
                    )
                if "-O" in argv and "check" in argv:
                    return _completed(returncode=255, stderr="dead")
                return _completed(returncode=0, stdout="ok-pinned\n")

            with patch("simbox.iphone.subprocess.run", side_effect=fake_run):
                proc = client.run("echo pinned")

            assert proc.stdout == "ok-pinned\n"
            assert len(seen_argvs) == 3
            expected_opt = f'ControlPath="{expected_fallback}"'
            # Attempt 0 argv, -O check recovery argv, and Attempt 1 retry argv must ALL reference
            # the exact pinned fallback path, never the newly un-squatted XDG_RUNTIME_DIR path.
            assert expected_opt in seen_argvs[0]
            assert expected_opt in seen_argvs[1]
            assert expected_opt in seen_argvs[2]
            assert not os.path.lexists(expected_fallback)
            assert stat.S_IMODE(tmp_mux.stat().st_mode) == 0o700
        finally:
            srv.close()
            expected_fallback.unlink(missing_ok=True)
            if os.path.lexists(xdg_mux):
                xdg_mux.unlink()

        # Also verify fallback when the first candidate fails _ensure_control_dir (e.g., regular
        # file placed at XDG_RUNTIME_DIR/simbox-ssh) across copy_to_guest and run_bytes.
        xdg_mux.write_text("not-a-dir", encoding="utf-8")
        try:
            with patch("simbox.iphone.subprocess.run", return_value=_completed()) as mock_scp:
                client.copy_to_guest(local_src, "/tmp/upload.txt")
            assert f'ControlPath="{expected_fallback}"' in mock_scp.call_args.args[0]

            with patch("simbox.iphone.subprocess.run", return_value=_completed()) as mock_dl:
                client.copy_from_guest("/tmp/upload.txt", tmp_path / "dl.txt")
            assert f'ControlPath="{expected_fallback}"' in mock_dl.call_args.args[0]

            with patch(
                "simbox.iphone.subprocess.run", return_value=_completed_bytes(stdout=b"ok")
            ) as mock_bytes:
                client.run_bytes("true")
            assert f'ControlPath="{expected_fallback}"' in mock_bytes.call_args.args[0]
        finally:
            xdg_mux.unlink(missing_ok=True)

    def test_unwritable_and_dangling_xdg_runtime_dir_agrees_across_control_path_and_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if os.geteuid() == 0:
            pytest.skip("chmod 0o500 remains writable as root")

        with tempfile.TemporaryDirectory(prefix="sbx-ro-", dir="/tmp") as td:
            root = Path(td)
            ro_parent = root / "ro"
            ro_parent.mkdir(mode=0o700)
            ro_parent.chmod(0o500)
            dangling = root / "dangling"
            dangling.symlink_to(root / "does-not-exist")
            tmp_fallback = root / "t"
            tmp_fallback.mkdir(mode=0o700)

            try:
                monkeypatch.setenv("TMPDIR", str(tmp_fallback))
                expected_dir = tmp_fallback / f"simbox-ssh-{os.getuid()}"
                client = GuestSshClient(
                    SshConfig(port=2299, known_hosts_file=tmp_path / "kh", multiplex=True)
                )

                for bad_xdg in (ro_parent / "missing", dangling):
                    monkeypatch.setenv("XDG_RUNTIME_DIR", str(bad_xdg))
                    resolved = client.control_path
                    assert resolved is not None
                    assert resolved.parent == expected_dir
                    assert f'ControlPath="{resolved}"' in client.build_ssh_argv("true")

                    prepared = client._prepare_control_path()
                    assert prepared == resolved
                    assert expected_dir.is_dir()

                    # Bind a real Unix socket at the fallback path and verify BOTH
                    # close_master() and close_ssh_masters_for_port() find and clean it up.
                    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    try:
                        srv.bind(str(resolved))
                        srv.listen(1)
                        with patch(
                            "simbox.iphone.subprocess.run",
                            return_value=_completed(returncode=0),
                        ) as mock_exit:
                            assert client.close_master() is True
                        assert f'ControlPath="{resolved}"' in mock_exit.call_args.args[0]

                        with patch(
                            "simbox.iphone.subprocess.run",
                            return_value=_completed(returncode=0),
                        ) as mock_port_exit:
                            assert close_ssh_masters_for_port(2299) == 1
                        assert f'ControlPath="{resolved}"' in mock_port_exit.call_args.args[0]
                    finally:
                        srv.close()
                        resolved.unlink(missing_ok=True)
            finally:
                ro_parent.chmod(0o700)

    def test_missing_ssh_binary_raises_actionable_hint_in_all_exec_paths(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2249, known_hosts_file=tmp_path / "kh", multiplex=False)
        )
        with (
            patch("simbox.iphone.subprocess.run", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError) as exc_run,
        ):
            client.run("true")
        assert "Install the OpenSSH client ('ssh'/'scp') on the host." in exc_run.value.hint

        with (
            patch("simbox.iphone.subprocess.run", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError) as exc_bytes,
        ):
            client.run_bytes("true")
        assert "Install the OpenSSH client ('ssh'/'scp') on the host." in exc_bytes.value.hint

        with (
            patch("simbox.iphone.subprocess.Popen", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError) as exc_stream,
        ):
            client.run_stream_stdin("true", lambda _fh: None)
        assert "Install the OpenSSH client ('ssh'/'scp') on the host." in exc_stream.value.hint

    def test_run_stream_stdin_real_subprocess_no_deadlock_early_exit_and_timeout(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2246, known_hosts_file=tmp_path / "kh", multiplex=False)
        )

        # 1. Stream 512 KiB stdin while child writes large stdout & stderr concurrently.
        py_echo = (
            "import sys; "
            "data = sys.stdin.buffer.read(); "
            "sys.stderr.write('e' * 131072); sys.stderr.flush(); "
            "sys.stdout.write(f'len={len(data)}\\n'); sys.stdout.flush()"
        )
        payload = b"A" * (512 * 1024)
        with patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_echo]):
            proc = client.run_stream_stdin("ignored", lambda fh: fh.write(payload), timeout=15.0)
        assert proc.stdout.strip() == f"len={len(payload)}"
        assert len(proc.stderr) == 131072

        # 2. Early exit causing BrokenPipeError reports child stderr as SshError.
        py_fail = "import sys; sys.stderr.write('auth denied\\n'); sys.exit(1)"
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_fail]),
            pytest.raises(SshError, match="auth denied"),
        ):
            client.run_stream_stdin(
                "ignored",
                lambda fh: fh.write(b"x" * (2 * 1024 * 1024)),
                timeout=10.0,
            )

        # 3. Timeout kills wedged child cleanly.
        py_hang = "import time; time.sleep(30)"
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_hang]),
            pytest.raises(SshError, match="timed out"),
        ):
            client.run_stream_stdin("ignored", lambda _fh: None, timeout=0.25)

        # 4. Child ignoring SIGTERM while writer blocks on >256 KiB pipe escalates to SIGKILL
        # promptly (< 2.5s) and leaves no zombie child.
        pid_file = tmp_path / "sigign_child.pid"
        py_sigign = (
            "import os, signal, time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            f"open({str(pid_file)!r}, 'w').write(str(os.getpid())); "
            "time.sleep(30)"
        )
        big_chunk = b"Z" * (512 * 1024)

        def write_large(fh: object) -> None:
            assert hasattr(fh, "write")
            # Write > 1 MiB in chunks so write(2) blocks once the 64 KiB kernel pipe fills.
            for _ in range(8):
                fh.write(big_chunk)  # type: ignore[attr-defined]
                fh.flush()  # type: ignore[attr-defined]

        t0 = time.monotonic()
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_sigign]),
            pytest.raises(SshError, match="timed out"),
        ):
            client.run_stream_stdin("ignored", write_large, timeout=0.3)
        elapsed = time.monotonic() - t0
        assert elapsed < 2.5, f"SIGTERM-ignoring streaming child took {elapsed:.2f}s to abort"

        if pid_file.exists():
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            # Must be reaped (not a zombie) and no longer alive.
            with pytest.raises(ChildProcessError):
                os.waitpid(child_pid, os.WNOHANG)
            with pytest.raises(ProcessLookupError):
                os.kill(child_pid, 0)


class TestCompoundProbeFastXcodeAndDebloat:
    def test_env_and_devices_probe_uses_no_tmp_and_parses_both(self) -> None:
        assert "/tmp/" not in _ENV_AND_DEVICES_PROBE_CMD
        sample = (
            "MACOS_VERSION=27.2.1\n"
            "MACOS_BUILD=26B131\n"
            "ARCH=arm64\n"
            "XCODE_VERSION=Xcode 18.2\n"
            "SIMCTL_AVAILABLE=1\n"
            "SIMCTL_JSON_BEGIN\n"
            + json.dumps(
                {
                    "runtimes": [{"name": "iOS 27.2", "isAvailable": True}],
                    "devices": {
                        "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                            {
                                "udid": SAMPLE_UDID,
                                "name": "iPhone Duo",
                                "state": "Booted",
                                "isAvailable": True,
                            }
                        ]
                    },
                }
            )
            + "\nSIMCTL_JSON_END\n"
        )
        env, devices = parse_guest_environment_and_devices(sample)
        assert env.macos_version == "27.2.1"
        assert env.xcode_version == "Xcode 18.2"
        assert env.simctl_available is True
        assert env.runtimes == ["iOS 27.2"]
        assert len(devices) == 1
        assert devices[0].udid == SAMPLE_UDID
        assert devices[0].name == "iPhone Duo"

        no_simctl = "MACOS_VERSION=27.2\nARCH=arm64\nSIMCTL_AVAILABLE=0\n"
        env2, devices2 = parse_guest_environment_and_devices(no_simctl)
        assert env2.simctl_available is False
        assert env2.runtimes == []
        assert devices2 == []

    def test_fast_xcode_version_probe_avoids_xcodebuild_and_falls_back(
        self, tmp_path: Path
    ) -> None:
        bin_dir = tmp_path / "fast_bin"
        bin_dir.mkdir()
        xcode_dev = tmp_path / "Xcode.app" / "Contents" / "Developer"
        xcode_dev.mkdir(parents=True)
        xcode_plist = tmp_path / "Xcode.app" / "Contents" / "Info.plist"
        xcode_plist.write_text("<plist/>", encoding="utf-8")
        xb_called = tmp_path / "xb_called"

        (bin_dir / "sw_vers").write_text("#!/bin/sh\necho 27.2\n", encoding="utf-8")
        (bin_dir / "sw_vers").chmod(0o755)
        (bin_dir / "xcode-select").write_text(
            f"#!/bin/sh\necho {shlex.quote(str(xcode_dev))}\n", encoding="utf-8"
        )
        (bin_dir / "xcode-select").chmod(0o755)
        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            'if [ "$3" = "CFBundleIdentifier" ]; then echo "com.apple.dt.Xcode"; '
            'elif [ "$3" = "CFBundleShortVersionString" ]; then echo "27.2"; fi\n',
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        (bin_dir / "xcodebuild").write_text(
            f"#!/bin/sh\ntouch {shlex.quote(str(xb_called))}\necho 'Xcode 99.0'\n",
            encoding="utf-8",
        )
        (bin_dir / "xcodebuild").chmod(0o755)
        (bin_dir / "xcrun").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "xcrun").chmod(0o755)

        proc = subprocess.run(
            [_bash_executable(), "-O", "compat32", "-c", _ENV_PROBE_CMD],
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        env = parse_guest_environment(proc.stdout)
        assert env.xcode_version == "Xcode 27.2"
        assert not xb_called.exists()

        # Wrong bundle ID (e.g. CommandLineTools) falls back to xcodebuild.
        (bin_dir / "defaults").write_text('#!/bin/sh\necho "com.apple.other"\n', encoding="utf-8")
        (bin_dir / "defaults").chmod(0o755)
        proc2 = subprocess.run(
            [_bash_executable(), "-O", "compat32", "-c", _ENV_PROBE_CMD],
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            check=False,
        )
        assert proc2.returncode == 0, proc2.stderr
        env2 = parse_guest_environment(proc2.stdout)
        assert env2.xcode_version == "Xcode 99.0"
        assert xb_called.exists()

    def test_fast_xcode_probe_handles_spaces_clt_only_and_bootstrap_script(
        self, tmp_path: Path
    ) -> None:
        # (a) Spaces in XDP (/Applications/Xcode 27 beta.app/Contents/Developer).
        bin_dir = tmp_path / "space_bin"
        bin_dir.mkdir()
        spaced_dev = tmp_path / "Applications" / "Xcode 27 beta.app" / "Contents" / "Developer"
        spaced_dev.mkdir(parents=True)
        (tmp_path / "Applications" / "Xcode 27 beta.app" / "Contents" / "Info.plist").write_text(
            "<plist/>", encoding="utf-8"
        )
        xb_called = tmp_path / "xb_space_called"
        defaults_args_log = tmp_path / "defaults_args.log"

        (bin_dir / "sw_vers").write_text("#!/bin/sh\necho 27.2\n", encoding="utf-8")
        (bin_dir / "sw_vers").chmod(0o755)
        (bin_dir / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(spaced_dev))}\n", encoding="utf-8"
        )
        (bin_dir / "xcode-select").chmod(0o755)
        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            f'printf "%s|%s|%s\\n" "$1" "$2" "$3" >> {shlex.quote(str(defaults_args_log))}\n'
            'if [ "$3" = "CFBundleIdentifier" ]; then echo "com.apple.dt.Xcode"; '
            'elif [ "$3" = "CFBundleShortVersionString" ]; then echo "27.2"; fi\n',
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        (bin_dir / "xcodebuild").write_text(
            f"#!/bin/sh\ntouch {shlex.quote(str(xb_called))}\necho 'Xcode 99.0'\n",
            encoding="utf-8",
        )
        (bin_dir / "xcodebuild").chmod(0o755)
        (bin_dir / "xcrun").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "xcrun").chmod(0o755)

        proc_space = subprocess.run(
            [_bash_executable(), "-O", "compat32", "-c", _ENV_PROBE_CMD],
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            check=False,
        )
        assert proc_space.returncode == 0, proc_space.stderr
        assert parse_guest_environment(proc_space.stdout).xcode_version == "Xcode 27.2"
        assert not xb_called.exists()
        assert "Xcode 27 beta.app/Contents/Developer/../Info" in defaults_args_log.read_text(
            encoding="utf-8"
        )

        # (c) Verify the fast-probe block in bootstrap-simulator.sh avoids xcodebuild with spaces.
        _write_python3_wrapper(bin_dir)
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        with importlib.resources.as_file(resource) as script_path:
            proc_bs_fast = subprocess.run(
                [_bash_executable(), "-O", "compat32", "-s", "--"],
                input=script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
        assert proc_bs_fast.returncode == 0, proc_bs_fast.stderr
        parsed_bs_fast = json.loads(proc_bs_fast.stdout)
        assert parsed_bs_fast["xcode_path"] == str(spaced_dev)
        assert parsed_bs_fast["xcode_version"] == "Xcode 27.2"
        assert not xb_called.exists()

        # (b) CLT-only (/Library/Developer/CommandLineTools) without ../Info.plist skips defaults
        # and falls back to xcodebuild cleanly in both _ENV_PROBE_CMD and bootstrap-simulator.sh.
        clt_dir = tmp_path / "Library" / "Developer" / "CommandLineTools"
        clt_dir.mkdir(parents=True)
        defaults_called = tmp_path / "defaults_clt_called"
        (bin_dir / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(clt_dir))}\n", encoding="utf-8"
        )
        (bin_dir / "xcode-select").chmod(0o755)
        (bin_dir / "defaults").write_text(
            f"#!/bin/sh\ntouch {shlex.quote(str(defaults_called))}\nexit 0\n", encoding="utf-8"
        )
        (bin_dir / "defaults").chmod(0o755)

        proc_clt = subprocess.run(
            [_bash_executable(), "-O", "compat32", "-c", _ENV_PROBE_CMD],
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            check=False,
        )
        assert proc_clt.returncode == 0, proc_clt.stderr
        assert parse_guest_environment(proc_clt.stdout).xcode_version == "Xcode 99.0"
        assert not defaults_called.exists()
        assert xb_called.exists()

        xb_called.unlink()
        with importlib.resources.as_file(resource) as script_path:
            proc_bs_clt = subprocess.run(
                [_bash_executable(), "-O", "compat32", "-s", "--"],
                input=script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
        assert proc_bs_clt.returncode == 0, proc_bs_clt.stderr
        parsed_bs_clt = json.loads(proc_bs_clt.stdout)
        assert parsed_bs_clt["xcode_path"] == str(clt_dir)
        assert parsed_bs_clt["xcode_version"] == "Xcode 99.0"
        assert not defaults_called.exists()
        assert xb_called.exists()

    def test_guest_scripts_piped_to_bash_compat32_survive_stdin_consuming_commands(
        self, tmp_path: Path
    ) -> None:
        # Stub external commands to drain stdin (`cat >/dev/null`); without `</dev/null` inside
        # the scripts, piped execution via `bash -O compat32 -s --` would lose the rest of the
        # script body and fail or truncate output.
        bin_dir = tmp_path / "pipe_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "pipe_defaults.log"

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            'if [ "$3" = "CFBundleIdentifier" ]; then echo "com.apple.dt.Xcode"; '
            'elif [ "$3" = "CFBundleShortVersionString" ]; then echo "27.2"; fi\n',
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        for tool in ("mdutil", "pmset"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
            (bin_dir / tool).chmod(0o755)
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\ncat >/dev/null\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sudo").chmod(0o755)

        # 1. debloat-macos.sh piped into `bash -O compat32 -s -- --minimal-ui`
        debloat_res = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        with importlib.resources.as_file(debloat_res) as script_path:
            proc_debloat = subprocess.run(
                [_bash_executable(), "-O", "compat32", "-s", "--", "--minimal-ui"],
                input=script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
        assert proc_debloat.returncode == 0, proc_debloat.stderr
        assert "=== simbox macOS debloat summary ===" in proc_debloat.stdout
        logged = defaults_log.read_text(encoding="utf-8")
        assert "autohide-time-modifier" in logged
        assert "reduceMotion" in logged
        assert "idleTime" in logged

        # 2. bootstrap-simulator.sh piped into `bash -O compat32 -s --` (both python3 stub failing
        # and working python3 paths).
        xcode_dev = tmp_path / "Xcode.app" / "Contents" / "Developer"
        xcode_dev.mkdir(parents=True)
        xcode_plist = tmp_path / "Xcode.app" / "Contents" / "Info.plist"
        xcode_plist.write_text("<plist/>", encoding="utf-8")
        (bin_dir / "sw_vers").write_text(
            "#!/bin/sh\ncat >/dev/null\necho 27.2.1\n", encoding="utf-8"
        )
        (bin_dir / "sw_vers").chmod(0o755)
        (bin_dir / "xcode-select").write_text(
            f"#!/bin/sh\ncat >/dev/null\necho {shlex.quote(str(xcode_dev))}\n", encoding="utf-8"
        )
        (bin_dir / "xcode-select").chmod(0o755)
        (bin_dir / "xcodebuild").write_text(
            "#!/bin/sh\ncat >/dev/null\necho 'Xcode 27.2'\n", encoding="utf-8"
        )
        (bin_dir / "xcodebuild").chmod(0o755)
        (bin_dir / "xcrun").write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n", encoding="utf-8")
        (bin_dir / "xcrun").chmod(0o755)
        (bin_dir / "python3").write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n", encoding="utf-8")
        (bin_dir / "python3").chmod(0o755)

        bs_res = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        with importlib.resources.as_file(bs_res) as script_path:
            bs_text = script_path.read_text(encoding="utf-8")
            proc_bs_fallback = subprocess.run(
                [_bash_executable(), "-O", "compat32", "-s", "--"],
                input=bs_text,
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
            assert proc_bs_fallback.returncode == 0, proc_bs_fallback.stderr
            parsed_fb = json.loads(proc_bs_fallback.stdout)
            assert parsed_fb["macos_version"] == "27.2.1"
            assert parsed_fb["xcode_version"] == "Xcode 27.2"
            assert parsed_fb["simctl_available"] is False

            _write_python3_wrapper(bin_dir)
            proc_bs_py = subprocess.run(
                [_bash_executable(), "-O", "compat32", "-s", "--"],
                input=bs_text,
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
            assert proc_bs_py.returncode == 0, proc_bs_py.stderr
            parsed_py = json.loads(proc_bs_py.stdout)
            assert parsed_py["macos_version"] == "27.2.1"
            assert parsed_py["xcode_version"] == "Xcode 27.2"

    def test_debloat_script_lossless_default_vs_minimal_ui_under_compat32(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "debloat_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "defaults.log"

        (bin_dir / "defaults").write_text(
            f'#!/bin/sh\necho "$*" >> {shlex.quote(str(defaults_log))}\n',
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        for tool in ("mdutil", "pmset"):
            t = bin_dir / tool
            t.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            t.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            # 1. Bash 3.2 syntax check
            syn = subprocess.run(
                [_bash_executable(), "-O", "compat32", "-n", str(script_path)],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
            assert syn.returncode == 0, syn.stderr

            # 2. Default lossless run (under compat32 source)
            proc_default = subprocess.run(
                [
                    _bash_executable(),
                    "-c",
                    'script="$1" && shift && shopt -s compat32 && source "$script"',
                    "_",
                    str(script_path),
                ],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
            assert proc_default.returncode == 0, proc_default.stderr
            default_calls = defaults_log.read_text(encoding="utf-8")
            assert "autohide-time-modifier" in default_calls
            assert "Assistant Enabled" in default_calls
            assert "idleTime" in default_calls
            assert "reduceMotion" not in default_calls
            assert "reduceTransparency" not in default_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in default_calls

            # 3. Opt-in --minimal-ui run
            defaults_log.unlink()
            proc_min = subprocess.run(
                [
                    _bash_executable(),
                    "-c",
                    'script="$1" && shift && shopt -s compat32 && source "$script" "$@"',
                    "_",
                    str(script_path),
                    "--minimal-ui",
                ],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
            assert proc_min.returncode == 0, proc_min.stderr
            min_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" in min_calls
            assert "reduceTransparency" in min_calls
            assert "NSAutomaticWindowAnimationsEnabled" in min_calls

            # 4. --help exits 0; unknown flag exits 2.
            help_proc = subprocess.run(
                [_bash_executable(), str(script_path), "--help"],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
            assert help_proc.returncode == 0
            assert "--minimal-ui" in help_proc.stdout

            bad_proc = subprocess.run(
                [_bash_executable(), str(script_path), "--unknown-flag"],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                check=False,
            )
            assert bad_proc.returncode == 2
            assert "unknown option" in bad_proc.stderr
