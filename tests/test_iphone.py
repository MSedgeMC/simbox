from __future__ import annotations

import base64
import contextlib
import errno
import fcntl
import functools
import importlib.resources
import io
import json
import logging
import os
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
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
    _SIMCTL_LIST_TIMEOUT,
    GuestSshClient,
    IphoneBridge,
    SshConfig,
    _close_or_unlink_control_socket,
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


@functools.lru_cache(maxsize=4)
def _bash_supports_compat32(bash_exe: str) -> bool:
    proc = subprocess.run(
        [bash_exe, "-O", "compat32", "-c", "true"],
        capture_output=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        timeout=15,
        check=False,
    )
    return proc.returncode == 0


def _bash_compat32_argv(*args: str) -> list[str]:
    """Build a Bash argv enabling compat32 only on Bash versions that define it."""
    bash_exe = _bash_executable()
    if _bash_supports_compat32(bash_exe):
        return [bash_exe, "-O", "compat32", *args]
    return [bash_exe, *args]


def _controlled_bash_env(bin_dir: Path | None = None) -> dict[str, str]:
    path_entries = [str(bin_dir)] if bin_dir is not None else []
    path_entries.extend(["/usr/bin", "/bin"])
    env = {
        "PATH": ":".join(path_entries),
        "LC_ALL": "C",
        "SIMBOX_SSHD_ETC_DIR": os.environ.get(
            "SIMBOX_SSHD_ETC_DIR",
            str(Path(tempfile.gettempdir()) / "_isolated_etc_ssh"),
        ),
        "SIMBOX_GUEST_STATE_DIR": os.environ.get(
            "SIMBOX_GUEST_STATE_DIR",
            str(Path(tempfile.gettempdir()) / "_isolated_guest_state"),
        ),
        "SIMBOX_DISABLE_DIRECT_SIMCTL": "1",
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

        def flaky_run(
            _cmd: str, *, timeout: float = 60.0, retry_on_stale_mux: bool = False
        ) -> subprocess.CompletedProcess[str]:
            assert retry_on_stale_mux is True
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise SshError("connection refused")
            return _completed()

        with patch.object(client, "run", side_effect=flaky_run):
            assert client.wait_ready(timeout_seconds=5.0, poll_interval=0.0) is True
        assert attempts["n"] == 3

        seen_timeouts: list[float] = []

        def record_timeout(
            _cmd: str, *, timeout: float = 60.0, retry_on_stale_mux: bool = False
        ) -> subprocess.CompletedProcess[str]:
            assert retry_on_stale_mux is True
            seen_timeouts.append(timeout)
            raise SshError("down")

        with patch.object(client, "run", side_effect=record_timeout):
            assert client.wait_ready(timeout_seconds=0.08, poll_interval=0.01) is False
        assert seen_timeouts
        assert all(0.0 < t <= 0.08 for t in seen_timeouts)

    def test_huge_integer_timeout_raises_ssh_error_not_overflow_error(self, tmp_path: Path) -> None:
        client = GuestSshClient(
            SshConfig(port=2247, known_hosts_file=tmp_path / "kh", multiplex=False)
        )
        for huge in (10**400, -(10**400), 10**5000, -(10**5000)):
            with pytest.raises(SshError, match="finite number > 0"):
                client.run("true", timeout=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                client.run_bytes("true", timeout=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                client.run_stream_stdin("true", lambda _fh: None, timeout=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                client.run_stdout_to_file(
                    "true", tmp_path / "out.bin", max_bytes=1024, timeout=huge
                )
            with pytest.raises(SshError, match="finite number > 0"):
                client.wait_ready(timeout_seconds=huge, poll_interval=0.0)
            with pytest.raises(SshError, match="finite number >= 0"):
                client.wait_ready(timeout_seconds=1.0, poll_interval=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                client.close_master(timeout=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                close_ssh_masters_for_port(2247, timeout=huge)

        # Positive ints and subsecond floats remain valid.
        with patch("simbox.iphone.subprocess.run", return_value=_completed(stdout="ok\n")):
            assert client.run("true", timeout=5).stdout == "ok\n"
            assert client.run("true", timeout=0.25).stdout == "ok\n"

    def test_relative_credential_paths_normalize_to_absolute_for_control_path_scoping(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dir_a = tmp_path / "env_a"
        dir_b = tmp_path / "env_b"
        dir_c = tmp_path / "env_c"
        dir_a.mkdir()
        dir_b.mkdir()
        dir_c.mkdir()

        monkeypatch.chdir(dir_a)
        client_a = GuestSshClient(
            SshConfig(
                port=2248,
                identity_file=Path("id_ed25519"),
                known_hosts_file=Path("known_hosts"),
            )
        )

        monkeypatch.chdir(dir_b)
        client_b = GuestSshClient(
            SshConfig(
                port=2248,
                identity_file=Path("id_ed25519"),
                known_hosts_file=Path("known_hosts"),
            )
        )

        # Moving to a third CWD afterwards must not alter either client's pinned paths or mux key.
        monkeypatch.chdir(dir_c)
        assert client_a.config.identity_file == dir_a / "id_ed25519"
        assert client_a.config.known_hosts_file == dir_a / "known_hosts"
        assert client_b.config.identity_file == dir_b / "id_ed25519"
        assert client_b.config.known_hosts_file == dir_b / "known_hosts"

        assert client_a.control_path is not None
        assert client_b.control_path is not None
        assert client_a.control_path != client_b.control_path

        argv_a = client_a.build_ssh_argv("true")
        argv_b = client_b.build_ssh_argv("true")
        assert f'UserKnownHostsFile="{dir_a / "known_hosts"}"' in argv_a
        assert argv_a[argv_a.index("-i") + 1] == str(dir_a / "id_ed25519")
        assert f'UserKnownHostsFile="{dir_b / "known_hosts"}"' in argv_b
        assert argv_b[argv_b.index("-i") + 1] == str(dir_b / "id_ed25519")

        # Symlink + '..' traversal must NOT be lexically collapsed (abspath would corrupt it).
        keys_team = tmp_path / "keys" / "team"
        keys_team.mkdir(parents=True)
        work_dir = tmp_path / "work"
        work_dir.mkdir()
        (work_dir / "link").symlink_to(keys_team)
        monkeypatch.chdir(work_dir)
        sym_client = GuestSshClient(
            SshConfig(
                port=2248,
                identity_file=Path("link/../id_ed25519"),
                known_hosts_file=Path("link/../known_hosts"),
            )
        )
        assert sym_client.config.identity_file == work_dir / "link" / ".." / "id_ed25519"
        assert sym_client.config.known_hosts_file == work_dir / "link" / ".." / "known_hosts"
        assert sym_client.config.identity_file.resolve() == tmp_path / "keys" / "id_ed25519"
        assert sym_client.config.known_hosts_file.resolve() == tmp_path / "keys" / "known_hosts"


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
        booted_devices_json = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "simbox-iphone",
                            "state": "Booted",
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
            _completed(booted_devices_json),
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
        assert f"xcrun simctl boot {SAMPLE_UDID}" in cmds[1]
        assert "exit 124" in cmds[1]
        assert f"xcrun simctl launch {SAMPLE_UDID} com.x10x.app --env staging" in cmds[2]
        assert "exit 124" in cmds[2]
        assert f"xcrun simctl openurl {SAMPLE_UDID} exp://127.0.0.1:8081" in cmds[4]
        assert "exit 124" in cmds[4]
        assert "xcrun simctl shutdown booted" in cmds[5]
        assert "exit 124" in cmds[5]

    def test_status_bar_override_clear_and_validation(self) -> None:
        bridge, ssh = self._make_bridge()
        ssh.run.side_effect = [_completed(""), _completed("")]

        msg = bridge.set_status_bar(
            SAMPLE_UDID,
            operator_name="Simbox Mobile",
            cellular_mode="active",
            cellular_bars=4,
            data_network="5g",
            wifi_mode="active",
            wifi_bars=3,
            time_text="9:41",
            battery_state="charged",
            battery_level=100,
        )
        assert "Applied status-bar overrides" in msg
        bridge.set_status_bar("booted", clear=True)

        cmds = [call.args[0] for call in ssh.run.call_args_list]
        assert f"xcrun simctl status_bar {SAMPLE_UDID} override" in cmds[0]
        assert "--operatorName" in cmds[0]
        assert "Simbox Mobile" in cmds[0]
        assert "--cellularMode active" in cmds[0]
        assert "--cellularBars 4" in cmds[0]
        assert "--dataNetwork 5g" in cmds[0]
        assert "--wifiMode active" in cmds[0]
        assert "--wifiBars 3" in cmds[0]
        assert "--time 9:41" in cmds[0]
        assert "--batteryState charged" in cmds[0]
        assert "--batteryLevel 100" in cmds[0]
        assert "exit 124" in cmds[0]
        assert "xcrun simctl status_bar booted clear" in cmds[1]

        with pytest.raises(IphoneBridgeError, match="No status-bar overrides"):
            bridge.set_status_bar(SAMPLE_UDID)
        with pytest.raises(IphoneBridgeError, match="Cannot combine clear=True"):
            bridge.set_status_bar(SAMPLE_UDID, clear=True, operator_name="X")
        with pytest.raises(IphoneBridgeError, match="cellular bars"):
            bridge.set_status_bar(SAMPLE_UDID, cellular_bars=5)
        with pytest.raises(IphoneBridgeError, match="battery level"):
            bridge.set_status_bar(SAMPLE_UDID, battery_level=101)
        with pytest.raises(IphoneBridgeError, match="operator name"):
            bridge.set_status_bar(SAMPLE_UDID, operator_name="Evil; rm -rf /")
        with pytest.raises(IphoneBridgeError, match="operator name"):
            bridge.set_status_bar(SAMPLE_UDID, operator_name="--flag")
        assert ssh.run.call_count == 2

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
        argv = shlex.split(cmd)
        assert argv[:2] == ["bash", "-c"]
        assert len(argv) == 3
        script = argv[2]
        assert "SECONDS=0;" in script
        assert "mkdir -p -- /tmp/simbox-app-" in script
        assert "chmod -- 700 /tmp/simbox-app-" in script
        assert "trap 'chmod -R -- u+w /tmp/simbox-app-" in script
        assert "trap 'exit 129' HUP" in script
        assert "trap 'exit 130' INT" in script
        assert "trap 'exit 143' TERM" in script
        assert "tar -xf - -C /tmp/simbox-app-" in script
        assert f"xcrun simctl install {SAMPLE_UDID} /tmp/simbox-app-" in script
        assert "/app.app" in script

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

        def _make_writer(payload: bytes) -> object:
            def _writer(
                _cmd: str, dest_path: Path, *, max_bytes: int, timeout: float = 60.0
            ) -> int:
                assert max_bytes == 100 * 1024 * 1024
                dest_path.write_bytes(payload)
                return len(payload)

            return _writer

        # Long filename (>240 bytes) must still succeed using a short independent staging name
        # in a single bounded streaming SSH call.
        long_name = f"{'s' * 240}.png"
        out_png = tmp_path / "screens" / long_name
        seen_local_tmp: list[Path] = []
        orig_replace = os.replace

        def spy_replace(
            src: os.PathLike[str] | str,
            dst: os.PathLike[str] | str,
            **kwargs: object,
        ) -> None:
            seen_local_tmp.append(Path(src))
            orig_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        valid_png = _minimal_valid_png()
        ssh.run_stdout_to_file.side_effect = _make_writer(valid_png)

        with patch("simbox.iphone.os.replace", side_effect=spy_replace):
            saved = bridge.screenshot("booted", out_png)
        assert saved == out_png.resolve()
        assert out_png.read_bytes() == valid_png
        assert len(seen_local_tmp) == 1
        assert len(seen_local_tmp[0].name) < 64
        assert seen_local_tmp[0].name.startswith(".simbox-shot-")
        ssh.run_stdout_to_file.assert_called_once()
        shot_cmd = ssh.run_stdout_to_file.call_args.args[0]
        assert "trap 'rm -f -- /tmp/simbox-shot-" in shot_cmd
        assert "trap 'exit 129' HUP" in shot_cmd
        assert "trap 'exit 130' INT" in shot_cmd
        assert "trap 'exit 143' TERM" in shot_cmd
        assert "xcrun simctl io booted screenshot /tmp/simbox-shot-" in shot_cmd
        assert ">&2 && cat -- /tmp/simbox-shot-" in shot_cmd
        ssh.run.assert_not_called()
        ssh.run_bytes.assert_not_called()
        ssh.copy_from_guest.assert_not_called()

        # Valid solid-black PNG MUST succeed in IphoneBridge.screenshot() (structural check only).
        def _png_chunk(ctype: bytes, data: bytes) -> bytes:
            crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
            return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

        solid_black_png = (
            b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
            + _png_chunk(b"IDAT", zlib.compress((b"\x00" + b"\x00\x00\x00" * 2) * 2))
            + _png_chunk(b"IEND", b"")
        )
        ssh.reset_mock()
        ssh.run_stdout_to_file.side_effect = _make_writer(solid_black_png)
        black_out = tmp_path / "screens" / "solid-black.png"
        assert bridge.screenshot("booted", black_out) == black_out.resolve()
        assert black_out.read_bytes() == solid_black_png

        # Empty or non-PNG output raises IphoneBridgeError without writing destination.
        ssh.reset_mock()
        ssh.run_stdout_to_file.side_effect = _make_writer(b"not a png")
        bad_png = tmp_path / "screens" / "nonpng.png"
        with pytest.raises(IphoneBridgeError, match="empty, non-PNG, or corrupted PNG"):
            bridge.screenshot("booted", bad_png)
        assert not bad_png.exists()

        # Corrupted IDAT CRC (with valid signature + IEND + >= 67 bytes) AND truncated PNGs MUST
        # fail with IphoneBridgeError and preserve any existing destination file.
        bad_crc_idat = bytearray(
            _png_chunk(b"IDAT", zlib.compress((b"\x00" + b"\x11\x22\x33" * 2) * 2))
        )
        bad_crc_idat[-1] ^= 0xFF
        corrupt_crc_png = (
            b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
            + bytes(bad_crc_idat)
            + _png_chunk(b"IEND", b"")
        )
        assert len(corrupt_crc_png) >= 67
        existing_dest = tmp_path / "screens" / "existing.png"
        existing_dest.write_bytes(b"original-good-screenshot")
        for bad_payload, expected_reason in (
            (b"\x89PNG\r\n\x1a\nshort", "file_too_small"),
            (valid_png[:-1], "truncated_chunk_header"),
            (b"\x89PNG\r\n\x1a\n" + b"\x00" * 100, "invalid_chunk_crc"),
            (corrupt_crc_png, "invalid_chunk_crc"),
        ):
            ssh.reset_mock()
            ssh.run_stdout_to_file.side_effect = _make_writer(bad_payload)
            with pytest.raises(IphoneBridgeError, match=expected_reason):
                bridge.screenshot("booted", existing_dest)
            assert existing_dest.read_bytes() == b"original-good-screenshot"

        # On run_stdout_to_file SshError, defensive remote cleanup runs and logs warning cleanly.
        ssh.reset_mock()
        ssh.run_stdout_to_file.side_effect = SshError("stream failed")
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

    def test_run_stdout_to_file_aborts_on_oversized_stream_and_preserves_existing_dest(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2252, known_hosts_file=tmp_path / "kh", multiplex=False)
        )
        out_path = tmp_path / "bounded.bin"
        py_flood = (
            "import sys\n"
            "chunk = b'X' * 65536\n"
            "for _ in range(200):\n"
            "    try:\n"
            "        sys.stdout.buffer.write(chunk)\n"
            "        sys.stdout.buffer.flush()\n"
            "    except BrokenPipeError:\n"
            "        break\n"
        )
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_flood]),
            pytest.raises(SshError, match="exceeded maximum size of 131072 bytes"),
        ):
            client.run_stdout_to_file("ignored", out_path, max_bytes=131072, timeout=10.0)
        assert not out_path.exists()

        # Verify IphoneBridge.screenshot preserves existing dest and runs remote cleanup on
        # oversized stdout abort.
        existing_dest = tmp_path / "existing-shot.png"
        existing_dest.write_bytes(b"keep-existing-png")
        bridge = IphoneBridge(client)
        with (
            patch("simbox.iphone.MAX_PNG_FILE_BYTES", 131072),
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_flood]),
            patch.object(client, "run", return_value=_completed()) as mock_cleanup,
            pytest.raises(SshError, match="exceeded maximum size of 131072 bytes"),
        ):
            bridge.screenshot("booted", existing_dest)
        assert existing_dest.read_bytes() == b"keep-existing-png"
        assert mock_cleanup.call_count == 1
        assert mock_cleanup.call_args.args[0].startswith("rm -f -- /tmp/simbox-shot-")
        # No leftover .simbox-shot-*.tmp files in tmp_path.
        assert list(tmp_path.glob(".simbox-shot-*.tmp")) == []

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
        assert "RemoteForward 127.0.0.1:8081 127.0.0.1:8081" in stanza
        assert "RemoteForward [::1]:8081 127.0.0.1:8081" in stanza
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
                timeout=15,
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
                _bash_compat32_argv(
                    "-c",
                    'script="$1" && shift && source "$script"',
                    "_",
                    str(script_path),
                ),
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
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
                timeout=15,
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
                timeout=15,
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
                timeout=15,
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
                timeout=15,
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
                assert client.run("true", timeout=0.8, retry_on_stale_mux=True).stdout == "ok\n"
            assert len(recorded_timeouts) == 3
            assert recorded_timeouts[1] <= 0.8
        finally:
            srv2.close()

    def test_close_ssh_masters_for_port_shares_monotonic_deadline_across_dirs_and_sockets(
        self,
    ) -> None:
        uid = os.getuid()
        with tempfile.TemporaryDirectory(prefix="sbx-bgt-", dir="/tmp") as root_str:
            root = Path(root_str)
            xdg_root = root / "xdg"
            tmp_root = root / "tmp"
            xdg_root.mkdir(mode=0o700)
            tmp_root.mkdir(mode=0o700)
            dir1 = _ensure_control_dir(xdg_root / "simbox-ssh")
            dir2 = _ensure_control_dir(tmp_root / f"simbox-ssh-{uid}")

            s1 = dir1 / "m-l-2287-aaaaaaaaaaaa.sock"
            s2 = dir1 / "m-l-2287-bbbbbbbbbbbb.sock"
            s3 = dir2 / "m-l-2287-cccccccccccc.sock"
            socks = [socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) for _ in range(3)]
            try:
                for srv, path in zip(socks, (s1, s2, s3), strict=True):
                    srv.bind(str(path))
                    srv.listen(1)

                clock = {"t": 200.0}
                calls: list[tuple[Path, float]] = []

                def fake_close(
                    control_path: Path,
                    *,
                    target: str,
                    port: int | None = None,
                    timeout: float = 5.0,
                ) -> bool:
                    assert target == "simbox@127.0.0.1"
                    assert port == 2287
                    calls.append((control_path, timeout))
                    clock["t"] += 0.6
                    return True

                with (
                    patch.dict(
                        os.environ,
                        {"XDG_RUNTIME_DIR": str(xdg_root), "TMPDIR": str(tmp_root)},
                    ),
                    patch("simbox.iphone.time.monotonic", side_effect=lambda: clock["t"]),
                    patch("simbox.iphone._close_or_unlink_control_socket", side_effect=fake_close),
                ):
                    closed = close_ssh_masters_for_port(2287, timeout=1.0)

                assert closed == 2
                assert len(calls) == 2
                assert calls[0][0] == s1
                assert calls[0][1] == pytest.approx(1.0)
                assert calls[1][0] == s2
                assert calls[1][1] == pytest.approx(0.4)
                # s3 in the second directory must be skipped once budget is exhausted.
            finally:
                for srv in socks:
                    srv.close()

    def test_control_dir_lock_contention_respects_timeout_and_deducts_wait_time(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(port=2288, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        _ensure_control_dir(ctrl_path.parent)
        lock_file = ctrl_path.parent / ".simbox-mux.lock"

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        lock_fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)

            # 1. Held lock causes both helpers to return False promptly within timeout without
            # invoking subprocess.run or unlinking the socket.
            t0 = time.monotonic()
            with patch("simbox.iphone.subprocess.run") as mock_run:
                assert (
                    _close_or_unlink_control_socket(
                        ctrl_path, target="simbox@127.0.0.1", port=2288, timeout=0.12
                    )
                    is False
                )
                assert client._recover_stale_control_socket(timeout=0.12) is False
            elapsed = time.monotonic() - t0
            assert elapsed < 1.5, f"Lock contention took {elapsed:.2f}s (expected < 1.5s)"
            mock_run.assert_not_called()
            assert os.path.lexists(ctrl_path)

            # 2. If the lock is released mid-wait, _recover_stale_control_socket deducts lock wait
            # time deterministically from the subprocess.run probe timeout (no scheduling race).
            clock = {"t": 100.0}
            contention_count = {"n": 0}
            real_flock = fcntl.flock

            def fake_sleep(seconds: float) -> None:
                clock["t"] += seconds

            def deterministic_flock(fd: int, op: int) -> None:
                try:
                    real_flock(fd, op)
                except BlockingIOError:
                    contention_count["n"] += 1
                    if contention_count["n"] == 5:
                        real_flock(lock_fd, fcntl.LOCK_UN)
                    raise

            seen_probe_timeouts: list[float] = []

            def spy_probe(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_probe_timeouts.append(float(kwargs["timeout"]))  # type: ignore[arg-type]
                return _completed(returncode=255, stderr="dead")

            with (
                patch("simbox.iphone.time.monotonic", side_effect=lambda: clock["t"]),
                patch("simbox.iphone.time.sleep", side_effect=fake_sleep),
                patch("simbox.iphone.fcntl.flock", side_effect=deterministic_flock),
                patch("simbox.iphone.subprocess.run", side_effect=spy_probe),
            ):
                recovered = client._recover_stale_control_socket(timeout=0.5)
            assert recovered is True
            assert contention_count["n"] == 5
            assert len(seen_probe_timeouts) == 1
            assert seen_probe_timeouts[0] == pytest.approx(0.40)
            assert not os.path.lexists(ctrl_path)
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(lock_fd)
            srv.close()

    def test_stale_socket_automatic_recovery_requires_opt_in_and_retries_once(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(port=2245, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        _ensure_control_dir(ctrl_path.parent)

        # 1. Default run() and run_bytes() (retry_on_stale_mux=False) MUST NEVER replay or touch
        # the control socket even on pre-session mux connect diagnostics!
        srv_default = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv_default.bind(str(ctrl_path))
            srv_default.listen(1)
            mux_err = f"Control socket connect({ctrl_path}): Connection refused"
            with (
                patch(
                    "simbox.iphone.subprocess.run",
                    return_value=_completed(returncode=255, stderr=mux_err),
                ) as mock_run_default,
                patch.object(
                    client,
                    "_recover_stale_control_socket",
                    wraps=client._recover_stale_control_socket,
                ) as spy_recover,
                pytest.raises(SshError, match="Control socket connect"),
            ):
                client.run("echo non-idempotent")
            assert mock_run_default.call_count == 1
            spy_recover.assert_not_called()
            assert os.path.lexists(ctrl_path)

            with (
                patch(
                    "simbox.iphone.subprocess.run",
                    return_value=_completed_bytes(returncode=255, stderr=mux_err.encode("utf-8")),
                ) as mock_bytes_default,
                patch.object(
                    client,
                    "_recover_stale_control_socket",
                    wraps=client._recover_stale_control_socket,
                ) as spy_recover_bytes,
                pytest.raises(SshError, match="Control socket connect"),
            ):
                client.run_bytes("echo non-idempotent")
            assert mock_bytes_default.call_count == 1
            spy_recover_bytes.assert_not_called()
            assert os.path.lexists(ctrl_path)
        finally:
            srv_default.close()
            ctrl_path.unlink(missing_ok=True)

        # 2. Explicit opt-in retry_on_stale_mux=True DOES recover dead socket and retry once.
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)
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
                proc = client.run("true", retry_on_stale_mux=True)
            assert proc.stdout == "recovered\n"
            assert not os.path.lexists(ctrl_path)
            assert mock_run.call_count == 3
        finally:
            srv.close()

        srv_b = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv_b.bind(str(ctrl_path))
            srv_b.listen(1)
            with patch(
                "simbox.iphone.subprocess.run",
                side_effect=[
                    _completed_bytes(
                        returncode=255,
                        stderr=f"mux_client_hello_exchange({ctrl_path}): broken".encode(),
                    ),
                    _completed(returncode=255, stderr="dead"),  # -O check
                    _completed_bytes(returncode=0, stdout=b"ok-bytes"),
                ],
            ) as mock_run_b:
                proc_b = client.run_bytes("true", retry_on_stale_mux=True)
            assert proc_b.stdout == b"ok-bytes"
            assert not os.path.lexists(ctrl_path)
            assert mock_run_b.call_count == 3
        finally:
            srv_b.close()

        # 3. Non-mux exit 255 AND mid-session mux_client_read_packet MUST NEVER recover or retry
        # even when retry_on_stale_mux=True AND a socket exists on disk!
        srv_neg = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv_neg.bind(str(ctrl_path))
            srv_neg.listen(1)
            for no_retry_stderr in (
                "Connection closed by remote host",
                "mux_client_read_packet: read header failed: Broken pipe",
            ):
                with (
                    patch(
                        "simbox.iphone.subprocess.run",
                        return_value=_completed(returncode=255, stderr=no_retry_stderr),
                    ) as mock_no_retry,
                    patch.object(
                        client,
                        "_recover_stale_control_socket",
                        wraps=client._recover_stale_control_socket,
                    ) as mock_recover,
                    pytest.raises(SshError, match=no_retry_stderr),
                ):
                    client.run("true", retry_on_stale_mux=True)
                assert mock_no_retry.call_count == 1
                mock_recover.assert_not_called()
                assert os.path.lexists(ctrl_path)

                with (
                    patch(
                        "simbox.iphone.subprocess.run",
                        return_value=_completed_bytes(
                            returncode=255, stderr=no_retry_stderr.encode("utf-8")
                        ),
                    ) as mock_bytes_no_retry,
                    patch.object(
                        client,
                        "_recover_stale_control_socket",
                        wraps=client._recover_stale_control_socket,
                    ) as mock_recover_bytes,
                    pytest.raises(SshError, match=no_retry_stderr),
                ):
                    client.run_bytes("true", retry_on_stale_mux=True)
                assert mock_bytes_no_retry.call_count == 1
                mock_recover_bytes.assert_not_called()
                assert os.path.lexists(ctrl_path)
        finally:
            srv_neg.close()
            ctrl_path.unlink(missing_ok=True)

        # 4. run_stream_stdin must NEVER replay or call _recover_stale_control_socket (whether
        # 0 bytes or >0 bytes were written).
        srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv2.bind(str(ctrl_path))
            srv2.listen(1)
            for write_payload in (b"", b"already-sent-bytes"):
                writer_calls = {"n": 0}

                def counting_writer(
                    fh: object,
                    payload: bytes = write_payload,
                    calls: dict[str, int] = writer_calls,
                ) -> None:
                    calls["n"] += 1
                    assert hasattr(fh, "write")
                    if payload:
                        fh.write(payload)  # type: ignore[attr-defined]

                py_mux_err = (
                    "import sys; sys.stdin.buffer.read(); "
                    "sys.stderr.write('Control socket connect: Connection refused\\n'); "
                    "sys.exit(255)"
                )
                with (
                    patch.object(
                        client, "build_ssh_argv", return_value=[sys.executable, "-c", py_mux_err]
                    ),
                    patch.object(
                        client,
                        "_recover_stale_control_socket",
                        return_value=True,
                    ) as mock_stream_recover,
                    pytest.raises(SshError, match="Control socket connect"),
                ):
                    client.run_stream_stdin("ignored", counting_writer, timeout=5.0)
                assert writer_calls["n"] == 1
                mock_stream_recover.assert_not_called()
        finally:
            srv2.close()
            ctrl_path.unlink(missing_ok=True)

        # 5. IphoneBridge opts in ONLY for read-only idempotent probes, never mutating actions.
        ssh_mock = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh_mock)
        ssh_mock.run.return_value = _completed(
            stdout="MACOS_VERSION=27.2\nARCH=arm64\nSIMCTL_AVAILABLE=0\n"
        )
        bridge.check_environment()
        assert ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux") is True
        assert ssh_mock.run.call_args.kwargs.get("timeout") == _SIMCTL_LIST_TIMEOUT + 10.0

        ssh_mock.run.return_value = _completed(stdout=json.dumps({"devices": {}}))
        bridge.list_devices()
        assert ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux") is True
        assert ssh_mock.run.call_args.kwargs.get("timeout") == _SIMCTL_LIST_TIMEOUT + 10.0

        ssh_mock.run.return_value = _completed(
            stdout="MACOS_VERSION=27.2\nARCH=arm64\nSIMCTL_AVAILABLE=0\n"
        )
        bridge.probe_environment_and_devices()
        assert ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux") is True
        assert ssh_mock.run.call_args.kwargs.get("timeout") == _SIMCTL_LIST_TIMEOUT + 10.0

        ssh_mock.run.return_value = _completed(stdout="ok\n")
        bridge.boot(SAMPLE_UDID)
        assert not ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux", False)
        bridge.shutdown(SAMPLE_UDID)
        assert not ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux", False)
        bridge.launch_app(SAMPLE_UDID, "com.example.App")
        assert not ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux", False)
        bridge.open_url(SAMPLE_UDID, "https://example.com")
        assert not ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux", False)

    def test_stale_socket_inode_replacement_race_does_not_unlink_replacement(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(port=2253, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        _ensure_control_dir(ctrl_path.parent)

        # (a) Simulate replacement between -O check and post-check lstat in
        # _recover_stale_control_socket.
        srv_old = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_new: socket.socket | None = None
        try:
            srv_old.bind(str(ctrl_path))
            srv_old.listen(1)
            old_ino = os.lstat(ctrl_path).st_ino
            new_ino_holder: dict[str, int] = {}

            def replace_during_check(
                argv: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                nonlocal srv_new
                assert "-O" in argv and "check" in argv
                ctrl_path.unlink()
                srv_new = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv_new.bind(str(ctrl_path))
                srv_new.listen(1)
                new_ino_holder["ino"] = os.lstat(ctrl_path).st_ino
                return _completed(returncode=255, stderr="stale")

            with patch("simbox.iphone.subprocess.run", side_effect=replace_during_check):
                assert client._recover_stale_control_socket(timeout=2.0) is False

            assert os.path.lexists(ctrl_path)
            assert new_ino_holder["ino"] != old_ino
            assert os.lstat(ctrl_path).st_ino == new_ino_holder["ino"]
        finally:
            srv_old.close()
            if srv_new is not None:
                srv_new.close()
            ctrl_path.unlink(missing_ok=True)

        # (b) Same replacement race in _close_or_unlink_control_socket must keep the live socket.
        srv_old2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_new2: socket.socket | None = None
        try:
            srv_old2.bind(str(ctrl_path))
            srv_old2.listen(1)
            old_ino2 = os.lstat(ctrl_path).st_ino
            new_ino2_holder: dict[str, int] = {}

            def replace_during_close_check(
                argv: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                nonlocal srv_new2
                if "exit" in argv:
                    return _completed(returncode=255, stderr="exit failed")
                assert "check" in argv
                ctrl_path.unlink()
                srv_new2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv_new2.bind(str(ctrl_path))
                srv_new2.listen(1)
                new_ino2_holder["ino"] = os.lstat(ctrl_path).st_ino
                return _completed(returncode=255, stderr="stale")

            with patch("simbox.iphone.subprocess.run", side_effect=replace_during_close_check):
                assert (
                    _close_or_unlink_control_socket(
                        ctrl_path, target="simbox@127.0.0.1", port=2253, timeout=2.0
                    )
                    is False
                )
            assert os.path.lexists(ctrl_path)
            assert new_ino2_holder["ino"] != old_ino2
            assert os.lstat(ctrl_path).st_ino == new_ino2_holder["ino"]
        finally:
            srv_old2.close()
            if srv_new2 is not None:
                srv_new2.close()
            ctrl_path.unlink(missing_ok=True)

    def test_run_stream_stdin_passes_raw_io_and_never_replays_after_partial_broken_pipe(
        self, tmp_path: Path
    ) -> None:
        # End-to-end subprocess regression: writer receives proc.stdin directly (real IO[bytes]),
        # and when the child reads 16384 bytes from stdin and exits 255 with
        # "Control socket connect: read=16384" while writer performs a single large 512 KiB
        # write hitting BrokenPipeError, writer MUST be called ONLY ONCE (no retry).
        client = GuestSshClient(SshConfig(port=2250, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        _ensure_control_dir(ctrl_path.parent)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)
            writer_calls = {"n": 0}
            seen_streams: list[object] = []

            def large_single_write(fh: object) -> None:
                writer_calls["n"] += 1
                seen_streams.append(fh)
                assert isinstance(fh, io.IOBase)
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
                patch.object(
                    client,
                    "_recover_stale_control_socket",
                    return_value=True,
                ) as mock_partial_recover,
                pytest.raises(SshError, match="Control socket connect: read=16384"),
            ):
                client.run_stream_stdin("ignored", large_single_write, timeout=10.0)

            assert writer_calls["n"] == 1
            assert len(seen_streams) == 1
            assert isinstance(seen_streams[0], io.IOBase)
            mock_partial_recover.assert_not_called()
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
                proc = client.run("echo pinned", retry_on_stale_mux=True)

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

    def test_cleanup_finds_fallback_tmpdir_socket_after_xdg_becomes_writable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if os.geteuid() == 0:
            pytest.skip("chmod 0o500 remains writable as root")

        with tempfile.TemporaryDirectory(prefix="sbx-fb-", dir="/tmp") as td:
            root = Path(td)
            xdg_root = root / "rt"
            xdg_root.mkdir(mode=0o700)
            xdg_root.chmod(0o500)
            tmp_fallback = root / "t"
            tmp_fallback.mkdir(mode=0o700)

            try:
                monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg_root))
                monkeypatch.setenv("TMPDIR", str(tmp_fallback))

                client = GuestSshClient(
                    SshConfig(port=2298, known_hosts_file=tmp_path / "kh", multiplex=True)
                )
                fallback_sock = client._prepare_control_path()
                assert fallback_sock is not None
                assert fallback_sock.parent == tmp_fallback / f"simbox-ssh-{os.getuid()}"

                # Bind a real Unix socket in the TMPDIR fallback directory while XDG is unwritable.
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    srv.bind(str(fallback_sock))
                    srv.listen(1)

                    # Now XDG_RUNTIME_DIR becomes writable (and even gets its own simbox-ssh dir),
                    # so client.control_path resolves to XDG_RUNTIME_DIR/simbox-ssh instead!
                    xdg_root.chmod(0o700)
                    _ensure_control_dir(xdg_root / "simbox-ssh")
                    assert client.control_path is not None
                    assert client.control_path.parent == xdg_root / "simbox-ssh"

                    # Both close_master() and close_ssh_masters_for_port() must STILL locate and
                    # close the TMPDIR fallback socket!
                    with patch(
                        "simbox.iphone.subprocess.run",
                        return_value=_completed(returncode=0),
                    ) as mock_close_master:
                        assert client.close_master() is True
                    assert f'ControlPath="{fallback_sock}"' in mock_close_master.call_args.args[0]

                    with patch(
                        "simbox.iphone.subprocess.run",
                        return_value=_completed(returncode=0),
                    ) as mock_close_port:
                        assert close_ssh_masters_for_port(2298) == 1
                    assert f'ControlPath="{fallback_sock}"' in mock_close_port.call_args.args[0]
                finally:
                    srv.close()
                    fallback_sock.unlink(missing_ok=True)
            finally:
                xdg_root.chmod(0o700)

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

        with (
            patch("simbox.iphone.subprocess.Popen", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError) as exc_out_file,
        ):
            client.run_stdout_to_file("true", tmp_path / "missing-ssh.bin", max_bytes=1024)
        assert "Install the OpenSSH client ('ssh'/'scp') on the host." in exc_out_file.value.hint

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
        # promptly (< 2.5s) and leaves no zombie child (synchronized on readiness before timeout).
        pid_file = tmp_path / "sigign_child.pid"
        pid_tmp = tmp_path / "sigign_child.pid.tmp"
        py_sigign = (
            "import os, signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"with open({str(pid_tmp)!r}, 'w') as f:\n"
            "    f.write(str(os.getpid()))\n"
            f"os.replace({str(pid_tmp)!r}, {str(pid_file)!r})\n"
            "time.sleep(30)\n"
        )
        big_chunk = b"Z" * (512 * 1024)

        def write_large(fh: object) -> None:
            assert hasattr(fh, "write")
            # Synchronize on child readiness before blocking on the kernel pipe.
            ready_deadline = time.monotonic() + 2.0
            while not pid_file.is_file() and time.monotonic() < ready_deadline:
                time.sleep(0.01)
            # Write > 1 MiB in chunks so write(2) blocks once the 64 KiB kernel pipe fills.
            for _ in range(8):
                fh.write(big_chunk)  # type: ignore[attr-defined]
                fh.flush()  # type: ignore[attr-defined]

        t0 = time.monotonic()
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_sigign]),
            pytest.raises(SshError, match="timed out"),
        ):
            client.run_stream_stdin("ignored", write_large, timeout=0.5)
        elapsed = time.monotonic() - t0
        assert elapsed < 2.5, f"SIGTERM-ignoring streaming child took {elapsed:.2f}s to abort"

        assert pid_file.is_file()
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        # Must be reaped (not a zombie) and no longer alive.
        with pytest.raises(ChildProcessError):
            os.waitpid(child_pid, os.WNOHANG)
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)

        # 5. Immediate child exits 0 while a backgrounded grandchild keeps stdout open past the
        # deadline -> MUST raise timeout SshError rather than returning truncated stdout with rc=0!
        bg_pid_file = tmp_path / "bg_holder.pid"
        py_bg_stdout = (
            "import subprocess, sys\n"
            "sys.stdout.write('partial-output\\n')\n"
            "sys.stdout.flush()\n"
            "bg = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'], "
            "stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr, "
            "close_fds=True)\n"
            f"with open({str(bg_pid_file)!r}, 'w') as f:\n"
            "    f.write(str(bg.pid))\n"
            "sys.exit(0)\n"
        )
        try:
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_bg_stdout]
                ),
                pytest.raises(SshError, match="timed out"),
            ):
                client.run_stream_stdin("ignored", lambda _fh: None, timeout=0.35)
        finally:
            if bg_pid_file.is_file():
                bg_pid = int(bg_pid_file.read_text(encoding="utf-8").strip())
                with contextlib.suppress(OSError):
                    os.kill(bg_pid, 9)

    def test_run_stdout_to_file_deadline_sigkill_stderr_cap_exact_max_bytes_and_atomic_staging(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2253, known_hosts_file=tmp_path / "kh", multiplex=False)
        )

        # (a) Background grandchild holding stdout open after child exits 0 -> times out promptly
        # without hanging, preserving pre-existing dest_path and cleaning up staging files.
        existing = tmp_path / "existing.bin"
        existing.write_bytes(b"original-content")
        bg_pid_file = tmp_path / "out_bg_holder.pid"
        py_bg_stdout = (
            "import subprocess, sys\n"
            "sys.stdout.buffer.write(b'partial')\n"
            "sys.stdout.buffer.flush()\n"
            "bg = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'], "
            "stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr, "
            "close_fds=True)\n"
            f"with open({str(bg_pid_file)!r}, 'w') as f:\n"
            "    f.write(str(bg.pid))\n"
            "sys.exit(0)\n"
        )
        t0 = time.monotonic()
        try:
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_bg_stdout]
                ),
                pytest.raises(SshError, match="timed out"),
            ):
                client.run_stdout_to_file("ignored", existing, max_bytes=4096, timeout=0.3)
        finally:
            if bg_pid_file.is_file():
                bg_pid = int(bg_pid_file.read_text(encoding="utf-8").strip())
                with contextlib.suppress(OSError):
                    os.kill(bg_pid, 9)
        assert time.monotonic() - t0 < 2.0
        assert existing.read_bytes() == b"original-content"
        assert list(tmp_path.glob(".simbox-out-*.tmp")) == []

        # (b) SIGTERM-ignoring child stalling on stdout -> killed promptly via SIGKILL and reaped,
        # synchronized on child readiness so interpreter startup latency cannot eat the timeout.
        pid_file = tmp_path / "out_sigign.pid"
        pid_tmp = tmp_path / "out_sigign.pid.tmp"
        py_sigign = (
            "import os, signal, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "sys.stdout.buffer.write(b'hello')\n"
            "sys.stdout.buffer.flush()\n"
            f"with open({str(pid_tmp)!r}, 'w') as f:\n"
            "    f.write(str(os.getpid()))\n"
            f"os.replace({str(pid_tmp)!r}, {str(pid_file)!r})\n"
            "time.sleep(30)\n"
        )
        real_popen = subprocess.Popen
        real_monotonic = time.monotonic
        clock_shift = {"delta": 0.0}

        def shifted_monotonic() -> float:
            return real_monotonic() - clock_shift["delta"]

        def wait_ready_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
            launch_t0 = real_monotonic()
            proc = real_popen(*args, **kwargs)  # type: ignore[call-overload]
            ready_deadline = launch_t0 + 5.0
            while not pid_file.is_file() and proc.poll() is None:
                if real_monotonic() >= ready_deadline:
                    break
                time.sleep(0.01)
            clock_shift["delta"] += real_monotonic() - launch_t0
            return proc

        t0_shifted = shifted_monotonic()
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_sigign]),
            patch("simbox.iphone.subprocess.Popen", side_effect=wait_ready_popen),
            patch("simbox.iphone.time.monotonic", side_effect=shifted_monotonic),
            pytest.raises(SshError, match="timed out"),
        ):
            client.run_stdout_to_file("ignored", existing, max_bytes=4096, timeout=0.35)
        elapsed = shifted_monotonic() - t0_shifted
        assert elapsed < 2.5, f"SIGTERM-ignoring stdout child took {elapsed:.2f}s to abort"
        assert existing.read_bytes() == b"original-content"
        assert pid_file.is_file()
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        with pytest.raises(ChildProcessError):
            os.waitpid(child_pid, os.WNOHANG)
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)

        # (c) >64 KiB stderr spam neither deadlocks (rc=0) nor exceeds the 64 KiB stderr cap (rc=1).
        py_stderr_ok = (
            "import sys\n"
            "sys.stderr.buffer.write(b'E' * (256 * 1024))\n"
            "sys.stderr.buffer.flush()\n"
            "sys.stdout.buffer.write(b'good-payload')\n"
            "sys.stdout.buffer.flush()\n"
        )
        stderr_out = tmp_path / "stderr_ok.bin"
        with patch.object(
            client, "build_ssh_argv", return_value=[sys.executable, "-c", py_stderr_ok]
        ):
            written = client.run_stdout_to_file("ignored", stderr_out, max_bytes=4096, timeout=10.0)
        assert written == len(b"good-payload")
        assert stderr_out.read_bytes() == b"good-payload"

        py_stderr_fail = (
            "import sys\n"
            "sys.stderr.buffer.write(b'E' * (256 * 1024))\n"
            "sys.stderr.buffer.flush()\n"
            "sys.stdout.buffer.write(b'new-data')\n"
            "sys.stdout.buffer.flush()\n"
            "sys.exit(1)\n"
        )
        with (
            patch.object(
                client, "build_ssh_argv", return_value=[sys.executable, "-c", py_stderr_fail]
            ),
            pytest.raises(SshError) as exc_fail,
        ):
            client.run_stdout_to_file("ignored", existing, max_bytes=4096, timeout=10.0)
        assert len(str(exc_fail.value)) <= (64 * 1024) + 256
        assert existing.read_bytes() == b"original-content"

        # (d) Small max_bytes (32) where child writes 33 bytes then stalls -> trips IMMEDIATELY!
        py_33_stall = (
            "import sys, time\n"
            "sys.stdout.buffer.write(b'X' * 33)\n"
            "sys.stdout.buffer.flush()\n"
            "time.sleep(30)\n"
        )
        t0 = time.monotonic()
        with (
            patch.object(
                client, "build_ssh_argv", return_value=[sys.executable, "-c", py_33_stall]
            ),
            pytest.raises(SshError, match="exceeded maximum size of 32 bytes"),
        ):
            client.run_stdout_to_file("ignored", existing, max_bytes=32, timeout=10.0)
        assert time.monotonic() - t0 < 2.0
        assert existing.read_bytes() == b"original-content"
        assert list(tmp_path.glob(".simbox-out-*.tmp")) == []

        # (e) Missing ssh binary also leaves existing dest untouched and cleans up temp file.
        with (
            patch("simbox.iphone.subprocess.Popen", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError, match="Failed to run"),
        ):
            client.run_stdout_to_file("ignored", existing, max_bytes=4096, timeout=5.0)
        assert existing.read_bytes() == b"original-content"
        assert list(tmp_path.glob(".simbox-out-*.tmp")) == []

        # (f) Pre-existing FIFO, symlink (valid & dangling), and directory rejected without blocking
        # or invoking subprocess.Popen.
        fifo_path = tmp_path / "dest.fifo"
        os.mkfifo(fifo_path)
        real_target = tmp_path / "real.bin"
        real_target.write_bytes(b"real-target")
        link_path = tmp_path / "dest-link.bin"
        link_path.symlink_to(real_target)
        dangling_link = tmp_path / "dest-dangling.bin"
        dangling_link.symlink_to(tmp_path / "nonexistent-target.bin")
        dir_dest = tmp_path / "dest-dir"
        dir_dest.mkdir()

        with patch("simbox.iphone.subprocess.Popen") as mock_popen:
            with pytest.raises(SshError, match="not a regular file"):
                client.run_stdout_to_file("ignored", fifo_path, max_bytes=1024, timeout=2.0)
            with pytest.raises(SshError, match="must not be a symlink"):
                client.run_stdout_to_file("ignored", link_path, max_bytes=1024, timeout=2.0)
            with pytest.raises(SshError, match="must not be a symlink"):
                client.run_stdout_to_file("ignored", dangling_link, max_bytes=1024, timeout=2.0)
            with pytest.raises(SshError, match="not a regular file"):
                client.run_stdout_to_file("ignored", dir_dest, max_bytes=1024, timeout=2.0)
            mock_popen.assert_not_called()
        assert real_target.read_bytes() == b"real-target"

        # (g) Tilde expansion and missing parent directory creation work atomically.
        py_ok = "import sys; sys.stdout.buffer.write(b'tilde-ok')"
        with (
            patch.dict(os.environ, {"HOME": str(tmp_path)}),
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_ok]),
        ):
            nbytes = client.run_stdout_to_file(
                "ignored", Path("~/sub/tilde-out.bin"), max_bytes=1024, timeout=5.0
            )
        assert nbytes == len(b"tilde-ok")
        assert (tmp_path / "sub" / "tilde-out.bin").read_bytes() == b"tilde-ok"

    def test_streaming_timeout_with_grandchild_holding_pipes_leaks_zero_threads_and_fds(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2254, known_hosts_file=tmp_path / "kh", multiplex=False)
        )
        real_popen = subprocess.Popen
        real_monotonic = time.monotonic

        def _make_sync_hooks(
            pid_file: Path,
        ) -> tuple[object, object]:
            clock_shift = {"delta": 0.0}

            def shifted_monotonic() -> float:
                return real_monotonic() - clock_shift["delta"]

            def wait_ready_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
                launch_t0 = real_monotonic()
                proc = real_popen(*args, **kwargs)  # type: ignore[call-overload]
                ready_deadline = launch_t0 + 5.0
                while not (pid_file.is_file() and proc.poll() is not None):
                    if real_monotonic() >= ready_deadline:
                        break
                    time.sleep(0.01)
                clock_shift["delta"] += real_monotonic() - launch_t0
                return proc

            return wait_ready_popen, shifted_monotonic

        # 1. run_stdout_to_file: child writes stdout & exits 0 while a grandchild keeps stderr open
        # -> times out cleanly and stops t_err without leaking any thread or pipe/selector FD
        # EVEN WHILE the grandchild is still alive!
        dest = tmp_path / "stderr_holder_out.bin"
        dest.write_bytes(b"keep-me")
        bg_err_pid_file = tmp_path / "bg_stderr_holder.pid"
        bg_err_pid_tmp = tmp_path / "bg_stderr_holder.pid.tmp"
        py_bg_stderr = (
            "import os, subprocess, sys\n"
            "sys.stdout.buffer.write(b'ok-stdout')\n"
            "sys.stdout.buffer.flush()\n"
            "bg = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=sys.stderr, "
            "close_fds=True)\n"
            f"with open({str(bg_err_pid_tmp)!r}, 'w') as f:\n"
            "    f.write(str(bg.pid))\n"
            f"os.replace({str(bg_err_pid_tmp)!r}, {str(bg_err_pid_file)!r})\n"
            "sys.exit(0)\n"
        )
        wait_err_popen, shifted_err_monotonic = _make_sync_hooks(bg_err_pid_file)
        fds_before = len(os.listdir("/proc/self/fd"))
        threads_before = threading.active_count()
        try:
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_bg_stderr]
                ),
                patch("simbox.iphone.subprocess.Popen", side_effect=wait_err_popen),
                patch("simbox.iphone.time.monotonic", side_effect=shifted_err_monotonic),
                pytest.raises(SshError, match="timed out"),
            ):
                client.run_stdout_to_file("ignored", dest, max_bytes=4096, timeout=0.25)

            assert bg_err_pid_file.is_file()
            bg_err_pid = int(bg_err_pid_file.read_text(encoding="utf-8").strip())
            os.kill(bg_err_pid, 0)  # Prove grandchild is still alive holding stderr open.
            assert threading.active_count() == threads_before
            assert len(os.listdir("/proc/self/fd")) == fds_before
            assert dest.read_bytes() == b"keep-me"
        finally:
            if bg_err_pid_file.is_file():
                with contextlib.suppress(OSError, ValueError):
                    bg_pid = int(bg_err_pid_file.read_text(encoding="utf-8").strip())
                    os.kill(bg_pid, 9)

        # 2. run_stream_stdin: child exits 0 while a grandchild keeps BOTH stdout and stderr open
        # -> times out cleanly and stops BOTH t_out & t_err with zero leaked threads or FDs
        # EVEN WHILE the grandchild is still alive!
        bg_both_pid_file = tmp_path / "bg_both_holder.pid"
        bg_both_pid_tmp = tmp_path / "bg_both_holder.pid.tmp"
        py_bg_both = (
            "import os, subprocess, sys\n"
            "sys.stdout.write('partial-out\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stderr.write('partial-err\\n')\n"
            "sys.stderr.flush()\n"
            "bg = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], "
            "stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr, "
            "close_fds=True)\n"
            f"with open({str(bg_both_pid_tmp)!r}, 'w') as f:\n"
            "    f.write(str(bg.pid))\n"
            f"os.replace({str(bg_both_pid_tmp)!r}, {str(bg_both_pid_file)!r})\n"
            "sys.exit(0)\n"
        )
        wait_both_popen, shifted_both_monotonic = _make_sync_hooks(bg_both_pid_file)
        fds_before = len(os.listdir("/proc/self/fd"))
        threads_before = threading.active_count()
        try:
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_bg_both]
                ),
                patch("simbox.iphone.subprocess.Popen", side_effect=wait_both_popen),
                patch("simbox.iphone.time.monotonic", side_effect=shifted_both_monotonic),
                pytest.raises(SshError, match="timed out"),
            ):
                client.run_stream_stdin("ignored", lambda _fh: None, timeout=0.25)

            assert bg_both_pid_file.is_file()
            bg_both_pid = int(bg_both_pid_file.read_text(encoding="utf-8").strip())
            os.kill(bg_both_pid, 0)  # Prove grandchild is still alive holding pipes open.
            assert threading.active_count() == threads_before
            assert len(os.listdir("/proc/self/fd")) == fds_before
        finally:
            if bg_both_pid_file.is_file():
                with contextlib.suppress(OSError, ValueError):
                    bg_pid = int(bg_both_pid_file.read_text(encoding="utf-8").strip())
                    os.kill(bg_pid, 9)

        # 3. Selector/pipe reader setup error must raise SshError rather than returning empty stdout
        #    with rc == 0.
        py_short = "import sys; sys.stdout.write('must-not-lose\\n'); sys.stdout.flush()"
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_short]),
            patch(
                "simbox.iphone.selectors.DefaultSelector",
                side_effect=OSError("EMFILE: too many open files"),
            ),
            pytest.raises(SshError, match="failed while reading process output"),
        ):
            client.run_stream_stdin("ignored", lambda _fh: None, timeout=5.0)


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
            _bash_compat32_argv("-c", _ENV_PROBE_CMD),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=15,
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
            _bash_compat32_argv("-c", _ENV_PROBE_CMD),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=15,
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
            _bash_compat32_argv("-c", _ENV_PROBE_CMD),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=15,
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
                _bash_compat32_argv("-s", "--"),
                input=script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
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
            _bash_compat32_argv("-c", _ENV_PROBE_CMD),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=15,
            check=False,
        )
        assert proc_clt.returncode == 0, proc_clt.stderr
        assert parse_guest_environment(proc_clt.stdout).xcode_version == "Xcode 99.0"
        assert not defaults_called.exists()
        assert xb_called.exists()

        xb_called.unlink()
        with importlib.resources.as_file(resource) as script_path:
            proc_bs_clt = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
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
            'if [ "$1" = "read" ]; then\n'
            '  if [ "$3" = "CFBundleIdentifier" ]; then echo "com.apple.dt.Xcode"; exit 0; fi\n'
            '  if [ "$3" = "CFBundleShortVersionString" ]; then echo "27.2"; exit 0; fi\n'
            '  if [ "$3" = "reduceMotion" ] || [ "$3" = "reduceTransparency" ]; then\n'
            "    echo 0\n"
            "    exit 0\n"
            "  fi\n"
            '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        for tool in ("mdutil", "pmset", "launchctl", "xcrun", "sysctl"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
            (bin_dir / tool).chmod(0o755)
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\ncat >/dev/null\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sudo").chmod(0o755)

        # 1. debloat-macos.sh piped into `bash -O compat32 -s -- --minimal-ui`
        debloat_env = _controlled_bash_env(bin_dir)
        debloat_env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "isolated_pipe_etc_ssh")
        debloat_env["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "isolated_pipe_state")
        debloat_res = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        with importlib.resources.as_file(debloat_res) as script_path:
            proc_debloat = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui"),
                input=script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                env=debloat_env,
                timeout=15,
                check=False,
            )
        assert proc_debloat.returncode == 0, proc_debloat.stderr
        assert "=== simbox macOS debloat summary ===" in proc_debloat.stdout
        assert "  + ui:reduce-motion" in proc_debloat.stdout
        logged = defaults_log.read_text(encoding="utf-8")
        assert "autohide-time-modifier" in logged
        assert "write com.apple.universalaccess reduceMotion -bool true" in logged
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
                _bash_compat32_argv("-s", "--"),
                input=bs_text,
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
                check=False,
            )
            assert proc_bs_fallback.returncode == 0, proc_bs_fallback.stderr
            parsed_fb = json.loads(proc_bs_fallback.stdout)
            assert parsed_fb["macos_version"] == "27.2.1"
            assert parsed_fb["xcode_version"] == "Xcode 27.2"
            assert parsed_fb["simctl_available"] is False

            _write_python3_wrapper(bin_dir)
            proc_bs_py = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=bs_text,
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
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
        guest_state_dir = tmp_path / "isolated_guest_state"

        # Stateful-read / recording defaults stub:
        #   com.apple.universalaccess reduceMotion       -> 1 (user enabled Reduce Motion)
        #   com.apple.universalaccess reduceTransparency -> 0 (explicitly false)
        #   NSGlobalDomain NSAutomaticWindowAnimationsEnabled -> unset (exit 1)
        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            'if [ "$1" = "read" ]; then\n'
            '  if [ "$2" = "com.apple.universalaccess" ] && [ "$3" = "reduceMotion" ]; then\n'
            "    echo 1\n"
            "    exit 0\n"
            "  fi\n"
            '  if [ "$2" = "com.apple.universalaccess" ] && [ "$3" = "reduceTransparency" ]; then\n'
            "    echo 0\n"
            "    exit 0\n"
            "  fi\n"
            '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        for tool in ("mdutil", "pmset", "launchctl", "xcrun", "sysctl"):
            t = bin_dir / tool
            t.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            t.chmod(0o755)
        sudo_stub = bin_dir / "sudo"
        sudo_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        sudo_stub.chmod(0o755)

        isolated_env = _controlled_bash_env(bin_dir)
        isolated_env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "isolated_etc_ssh")
        isolated_env["SIMBOX_GUEST_STATE_DIR"] = str(guest_state_dir)
        state_file = guest_state_dir / "minimal-ui.state"

        with importlib.resources.as_file(resource) as script_path:
            # 1. Bash 3.2 syntax check
            syn = subprocess.run(
                _bash_compat32_argv("-n", str(script_path)),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert syn.returncode == 0, syn.stderr

            # 2. Default lossless run with NO state file leaves user UI accessibility prefs
            #    100% untouched (never clobbers user-enabled Reduce Motion!).
            proc_default = subprocess.run(
                _bash_compat32_argv(
                    "-c",
                    'script="$1" && shift && source "$script"',
                    "_",
                    str(script_path),
                ),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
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
            assert not state_file.exists()

            # 3. Opt-in --minimal-ui run snapshots pre-existing values into 0600 state file
            #    and applies minimal UI overrides.
            defaults_log.unlink()
            proc_min = subprocess.run(
                _bash_compat32_argv(
                    "-c",
                    'script="$1" && shift && source "$script" "$@"',
                    "_",
                    str(script_path),
                    "--minimal-ui",
                ),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert proc_min.returncode == 0, proc_min.stderr
            min_calls = defaults_log.read_text(encoding="utf-8")
            assert "write com.apple.universalaccess reduceMotion -bool true" in min_calls
            assert "write com.apple.universalaccess reduceTransparency -bool true" in min_calls
            assert (
                "write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool false" in min_calls
            )
            assert "ui:reduce-motion" in proc_min.stdout
            assert "ui:reduce-transparency" in proc_min.stdout
            assert "ui:disable-window-anim" in proc_min.stdout
            assert state_file.is_file()
            assert (state_file.stat().st_mode & 0o777) == 0o600
            saved_state_text = state_file.read_text(encoding="utf-8")
            assert "reduceMotion=true\n" in saved_state_text
            assert "reduceTransparency=false\n" in saved_state_text
            assert "NSAutomaticWindowAnimationsEnabled=__UNSET__\n" in saved_state_text

            # Running --minimal-ui a second time after defaults now read post---minimal-ui
            # values (1 / 1 / 0) MUST NOT overwrite the original pre---minimal-ui snapshot!
            (bin_dir / "defaults").write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
                'if [ "$1" = "read" ]; then\n'
                '  if [ "$2" = "com.apple.universalaccess" ]'
                ' && [ "$3" = "reduceMotion" ]; then\n'
                "    echo 1\n"
                "    exit 0\n"
                "  fi\n"
                '  if [ "$2" = "com.apple.universalaccess" ]'
                ' && [ "$3" = "reduceTransparency" ]; then\n'
                "    echo 1\n"
                "    exit 0\n"
                "  fi\n"
                '  if [ "$2" = "NSGlobalDomain" ]'
                ' && [ "$3" = "NSAutomaticWindowAnimationsEnabled" ]; then\n'
                "    echo 0\n"
                "    exit 0\n"
                "  fi\n"
                '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
                "  exit 1\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            (bin_dir / "defaults").chmod(0o755)
            proc_min_2 = subprocess.run(
                _bash_compat32_argv(str(script_path), "--minimal-ui"),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert proc_min_2.returncode == 0, proc_min_2.stderr
            assert state_file.read_text(encoding="utf-8") == saved_state_text

            # 4. Subsequent default run restores exact pre---minimal-ui values (including
            #    preserving user's reduceMotion=true and deleting originally-unset key)
            #    and removes minimal-ui.state on success.
            defaults_log.unlink()
            proc_restore_from_state = subprocess.run(
                _bash_compat32_argv(str(script_path)),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert proc_restore_from_state.returncode == 0, proc_restore_from_state.stderr
            restored_calls = defaults_log.read_text(encoding="utf-8")
            assert "write com.apple.universalaccess reduceMotion -bool true" in restored_calls
            assert (
                "write com.apple.universalaccess reduceTransparency -bool false" in restored_calls
            )
            assert "delete NSGlobalDomain NSAutomaticWindowAnimationsEnabled" in restored_calls
            assert "ui:restore-motion" in proc_restore_from_state.stdout
            assert "ui:restore-transparency" in proc_restore_from_state.stdout
            assert "ui:restore-window-anim" in proc_restore_from_state.stdout
            assert not state_file.exists()

            # 5. Explicit --restore-ui resets legacy VM defaults even without a state file.
            defaults_log.unlink()
            proc_explicit_restore = subprocess.run(
                _bash_compat32_argv(str(script_path), "--restore-ui"),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert proc_explicit_restore.returncode == 0, proc_explicit_restore.stderr
            explicit_calls = defaults_log.read_text(encoding="utf-8")
            assert "write com.apple.universalaccess reduceMotion -bool false" in explicit_calls
            assert (
                "write com.apple.universalaccess reduceTransparency -bool false" in explicit_calls
            )
            assert (
                "write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool true"
                in explicit_calls
            )

            # 6. Combining --minimal-ui and --restore-ui exits 2.
            conflict_proc = subprocess.run(
                _bash_compat32_argv(str(script_path), "--minimal-ui", "--restore-ui"),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert conflict_proc.returncode == 2
            assert "cannot combine --minimal-ui with --restore-ui" in conflict_proc.stderr

            # 7. --help exits 0; unknown flag exits 2.
            help_proc = subprocess.run(
                [_bash_executable(), str(script_path), "--help"],
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert help_proc.returncode == 0
            assert "--minimal-ui" in help_proc.stdout
            assert "--restore-ui" in help_proc.stdout

            bad_proc = subprocess.run(
                [_bash_executable(), str(script_path), "--unknown-flag"],
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert bad_proc.returncode == 2
            assert "unknown option" in bad_proc.stderr

    def test_debloat_script_wave2_sim_daemons_xcode_and_sshd_rollback_under_compat32(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "wave2_bin"
        bin_dir.mkdir()
        call_log = tmp_path / "calls.log"
        chmod_log = tmp_path / "chmod.log"
        sshd_mode = tmp_path / "sshd_mode.txt"
        sshd_mode.write_text("ok", encoding="utf-8")

        etc_ssh = tmp_path / "etc_ssh"
        sshd_conf_d = etc_ssh / "sshd_config.d"
        sshd_conf_d.mkdir(parents=True)
        (etc_ssh / "sshd_config").write_text(
            "# comment\nInclude /etc/ssh/sshd_config.d/*\n", encoding="utf-8"
        )

        # Stub defaults, sysctl, launchctl, xcrun, sudo, sshd, mdutil, pmset, and chmod wrapper
        (bin_dir / "defaults").write_text(
            f'#!/bin/sh\ncat >/dev/null\necho "defaults $*" >> {shlex.quote(str(call_log))}\n',
            encoding="utf-8",
        )
        (bin_dir / "sysctl").write_text(
            "#!/bin/sh\ncat >/dev/null\necho 8\n",
            encoding="utf-8",
        )
        (bin_dir / "launchctl").write_text(
            f'#!/bin/sh\ncat >/dev/null\necho "launchctl $*" >> {shlex.quote(str(call_log))}\n',
            encoding="utf-8",
        )
        (bin_dir / "xcrun").write_text(
            f"#!/bin/sh\ncat >/dev/null\n"
            f'echo "xcrun $*" >> {shlex.quote(str(call_log))}\n'
            f'if [ "$1" = "simctl" ] && [ "$2" = "list" ]; then\n'
            f'  echo "== Devices =="\n'
            f'  echo "-- iOS 26.5 --"\n'
            f'  echo "    iPhone 16 Pro (A1B2C3D4-1111-2222-3333-444455556666) (Booted)"\n'
            f'  echo "-- watchOS 26.5 --"\n'
            f'  echo "    Apple Watch Ultra (99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD) (Booted)"\n'
            f'  echo "-- tvOS 26.5 --"\n'
            f'  echo "    Apple TV 4K (88888888-AAAA-BBBB-CCCC-DDDDDDDDDDDD) (Booted)"\n'
            f"fi\n",
            encoding="utf-8",
        )
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text(
            f"#!/bin/sh\ncat >/dev/null\n"
            f'echo "sshd $*" >> {shlex.quote(str(call_log))}\n'
            f'mode="$(cat {shlex.quote(str(sshd_mode))})"\n'
            f'if [ "$mode" = "fail" ]; then exit 1; fi\n'
            f'if [ "$1" = "-T" ]; then\n'
            f'  printf "port 22\\nmaxsessions 32\\n"\n'
            f"fi\n"
            f"exit 0\n",
            encoding="utf-8",
        )
        real_chmod = next((p for p in ("/usr/bin/chmod", "/bin/chmod") if os.path.exists(p)), None)
        assert real_chmod is not None, "chmod binary not found in /usr/bin or /bin"
        (bin_dir / "chmod").write_text(
            f"#!/bin/sh\n"
            f'echo "$*" >> {shlex.quote(str(chmod_log))}\n'
            f'exec {shlex.quote(real_chmod)} "$@"\n',
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        env["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Full piped execution under compat32
            proc = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            calls = call_log.read_text(encoding="utf-8")
            assert (
                "xcrun simctl spawn A1B2C3D4-1111-2222-3333-444455556666 "
                "launchctl disable user/foreground/com.apple.mediaanalysisd"
            ) in calls
            assert (
                "xcrun simctl spawn A1B2C3D4-1111-2222-3333-444455556666 "
                "launchctl remove com.apple.siriknowledged"
            ) in calls
            # Non-iOS (watchOS / tvOS) booted simulators must NOT be touched automatically
            assert "99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD" not in calls
            assert "88888888-AAAA-BBBB-CCCC-DDDDDDDDDDDD" not in calls
            assert "launchctl disable system/com.apple.SubmitDiagInfo" in calls
            # hw.ncpu=8 must be clamped to 4 for 8 GiB RAM VMs
            assert (
                "defaults write com.apple.dt.Xcode "
                "IDEBuildOperationMaxNumberOfConcurrentCompileTasks -int 4"
            ) in calls
            # BSD chmod syntax: -- BEFORE mode 644
            chmod_calls = chmod_log.read_text(encoding="utf-8")
            assert "-- 644 " in chmod_calls
            # sshd_config.d/99-simbox.conf installed & validated via sshd -t (without UseDNS)
            conf_file = sshd_conf_d / "99-simbox.conf"
            assert conf_file.is_file()
            conf_text = conf_file.read_text(encoding="utf-8")
            assert "UseDNS" not in conf_text
            assert "MaxSessions 32" in conf_text
            assert "MaxStartups 32:30:64" in conf_text
            assert "sshd -t -f " in calls
            # Empty SKIPPED array must print zero stray blank bullets under Bash 3.2
            assert "Skipped/Warnings (0):" in proc.stdout
            assert "\n  - " not in proc.stdout

            # 2. Legacy simbox-managed 99-simbox.conf (with UseDNS no) upgrades cleanly
            #    when sshd -t passes, removing UseDNS no.
            legacy_managed = "# Managed by simbox\nUseDNS no\nMaxSessions 16\n"
            conf_file.write_text(legacy_managed, encoding="utf-8")
            proc_upgrade = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_upgrade.returncode == 0, proc_upgrade.stderr
            upgraded_text = conf_file.read_text(encoding="utf-8")
            assert "UseDNS" not in upgraded_text
            assert "MaxSessions 32" in upgraded_text

            # 3. Administrator-owned 99-simbox.conf (no simbox header OR extra custom
            #    directive alongside simbox header) is NEVER overwritten or deleted.
            for admin_content in (
                "# Custom admin sshd settings\nClientAliveInterval 60\n",
                "# Managed by simbox\nMaxSessions 32\nClientAliveInterval 60\n",
            ):
                conf_file.write_text(admin_content, encoding="utf-8")
                proc_admin = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=15,
                    check=False,
                )
                assert proc_admin.returncode == 0, proc_admin.stderr
                assert conf_file.read_text(encoding="utf-8") == admin_content
                assert "custom administrator settings; left untouched" in proc_admin.stdout

            # 4. Failed sshd -t rolls back a simbox-managed 99-simbox.conf cleanly
            conf_file.write_text(legacy_managed, encoding="utf-8")
            sshd_mode.write_text("fail", encoding="utf-8")
            call_log.unlink()
            proc_rb = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_rb.returncode == 0, proc_rb.stderr
            assert conf_file.read_text(encoding="utf-8") == legacy_managed
            assert "rolled back" in proc_rb.stdout
            assert "xcrun simctl spawn" not in call_log.read_text(encoding="utf-8")

            # 3. Explicit --sim-udid targets only that UDID; invalid --sim-udid exits 2
            call_log.unlink()
            proc_udid = subprocess.run(
                _bash_compat32_argv(
                    "-s", "--", "--sim-udid", "DEADBEEF-0000-1111-2222-333344445555"
                ),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_udid.returncode == 0, proc_udid.stderr
            assert "DEADBEEF-0000-1111-2222-333344445555" in call_log.read_text(encoding="utf-8")

            bad_udid = subprocess.run(
                _bash_compat32_argv("-s", "--", "--sim-udid", "-evil"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert bad_udid.returncode == 2
            assert "invalid --sim-udid" in bad_udid.stderr

    def test_debloat_script_hardening_sshd_modes_symlinks_uuid_ncpu_and_case_insensitive_include(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "harden_bin"
        bin_dir.mkdir()
        call_log = tmp_path / "harden_calls.log"
        sshd_mode = tmp_path / "sshd_mode.txt"
        sshd_mode.write_text("fail", encoding="utf-8")

        etc_ssh = tmp_path / "etc_ssh"
        sshd_conf_d = etc_ssh / "sshd_config.d"
        sshd_conf_d.mkdir(parents=True)
        # Case-insensitive `include` directive with *.conf glob
        (etc_ssh / "sshd_config").write_text(
            'include "/etc/ssh/sshd_config.d/*.conf"\n', encoding="utf-8"
        )

        (bin_dir / "defaults").write_text(
            f'#!/bin/sh\ncat >/dev/null\necho "defaults $*" >> {shlex.quote(str(call_log))}\n',
            encoding="utf-8",
        )
        # Leading-zero ncpu ("08") must NOT trigger bash octal error and must clamp to 4
        (bin_dir / "sysctl").write_text("#!/bin/sh\ncat >/dev/null\necho 08\n", encoding="utf-8")
        (bin_dir / "launchctl").write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
        # Parenthesized simulator device name + non-UUID noise
        (bin_dir / "xcrun").write_text(
            f"#!/bin/sh\ncat >/dev/null\n"
            f'echo "xcrun $*" >> {shlex.quote(str(call_log))}\n'
            f'if [ "$1" = "simctl" ] && [ "$2" = "list" ]; then\n'
            f'  echo "== Devices =="\n'
            f'  echo "-- watchOS 26.5 --"\n'
            f'  echo "    Apple Watch (99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD) (Booted)"\n'
            f'  echo "-- iOS 26.5 --"\n'
            f'  echo "    iPhone 17 Pro (Test) (A1B2C3D4-1111-2222-3333-444455556666) (Booted)"\n'
            f'  echo "    Bogus (NOT-A-UUID) (Booted)"\n'
            f"fi\n",
            encoding="utf-8",
        )
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text(
            f"#!/bin/sh\ncat >/dev/null\n"
            f'mode="$(cat {shlex.quote(str(sshd_mode))})"\n'
            f'if [ "$mode" = "fail" ]; then exit 1; fi\n'
            f"exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        env["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Newly created 99-simbox.conf is deleted on sshd -t failure; no temp files left;
            # leading-zero 08 clamped to 4; parenthesized device name UUID extracted cleanly.
            conf_file = sshd_conf_d / "99-simbox.conf"
            assert not conf_file.exists()
            proc_new_fail = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_new_fail.returncode == 0, proc_new_fail.stderr
            assert not conf_file.exists()
            assert list(sshd_conf_d.iterdir()) == []
            assert "rolled back" in proc_new_fail.stdout
            calls = call_log.read_text(encoding="utf-8")
            assert "A1B2C3D4-1111-2222-3333-444455556666" in calls
            assert "99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD" not in calls
            assert "NOT-A-UUID" not in calls
            assert "IDEBuildOperationMaxNumberOfConcurrentCompileTasks -int 4" in calls

            # 2. Existing simbox-managed 99-simbox.conf with mode 0600 preserves mode on rollback
            managed_prev = "# Managed by simbox\nMaxSessions 16\n"
            conf_file.write_text(managed_prev, encoding="utf-8")
            conf_file.chmod(0o600)
            proc_keep_mode = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_keep_mode.returncode == 0, proc_keep_mode.stderr
            assert conf_file.read_text(encoding="utf-8") == managed_prev
            assert (conf_file.stat().st_mode & 0o777) == 0o600
            assert [p.name for p in sshd_conf_d.iterdir()] == ["99-simbox.conf"]

            # 3. Symlinked or directory 99-simbox.conf is rejected without modification
            sshd_mode.write_text("ok", encoding="utf-8")
            outside_target = tmp_path / "outside_sshd.conf"
            outside_target.write_text("# untouched\n", encoding="utf-8")
            conf_file.unlink()
            conf_file.symlink_to(outside_target)
            proc_sym = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_sym.returncode == 0, proc_sym.stderr
            assert "symlink or non-regular file" in proc_sym.stdout
            assert outside_target.read_text(encoding="utf-8") == "# untouched\n"

            conf_file.unlink()
            conf_file.mkdir()
            proc_dir = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_dir.returncode == 0, proc_dir.stderr
            assert "symlink or non-regular file" in proc_dir.stdout
            assert conf_file.is_dir()
            conf_file.rmdir()

            # 4. Failed rollback preserves backup_tmp intact and reports its exact path
            managed_keep = "# Managed by simbox\nMaxSessions 24\n"
            conf_file.write_text(managed_keep, encoding="utf-8")
            conf_file.chmod(0o600)
            sshd_mode.write_text("fail", encoding="utf-8")
            real_mv = next((p for p in ("/usr/bin/mv", "/bin/mv") if os.path.exists(p)), None)
            assert real_mv is not None
            mv_count = tmp_path / "mv_count.txt"
            mv_count.write_text("0", encoding="utf-8")
            (bin_dir / "mv").write_text(
                f"#!/bin/sh\n"
                f'n="$(cat {shlex.quote(str(mv_count))})"\n'
                f'n="$((n + 1))"\n'
                f'echo "$n" > {shlex.quote(str(mv_count))}\n'
                f'if [ "$n" -eq 2 ]; then exit 1; fi\n'
                f'exec {shlex.quote(real_mv)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "mv").chmod(0o755)
            proc_rb_fail = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_rb_fail.returncode == 0, proc_rb_fail.stderr
            preserved = [p for p in sshd_conf_d.iterdir() if p.name.startswith(".99-simbox.tmp.")]
            assert len(preserved) == 1
            assert preserved[0].read_text(encoding="utf-8") == managed_keep
            assert str(preserved[0]) in proc_rb_fail.stderr
            assert str(preserved[0]) in proc_rb_fail.stdout
            (bin_dir / "mv").unlink()
            preserved[0].unlink()
            conf_file.unlink()

            # 5. Symlinked sshd_config is rejected without touching sshd_config.d
            sshd_mode.write_text("ok", encoding="utf-8")
            real_sshd_conf = tmp_path / "real_sshd_config"
            real_sshd_conf.write_text('include "/etc/ssh/sshd_config.d/*.conf"\n', encoding="utf-8")
            (etc_ssh / "sshd_config").unlink()
            (etc_ssh / "sshd_config").symlink_to(real_sshd_conf)
            proc_sym_conf = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_sym_conf.returncode == 0, proc_sym_conf.stderr
            assert not conf_file.exists()

            # 6. Strict 8-4-4-4-12 UUID validation rejects non-UUID hex strings
            for bad_uuid in ("DEADBEEF", "12345678-1234-1234-1234-1234567890A", "1234-5678"):
                proc_bad = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--sim-udid", bad_uuid),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=15,
                    check=False,
                )
                assert proc_bad.returncode == 2
                assert "invalid --sim-udid" in proc_bad.stderr

    def test_debloat_script_sshd_rm_rollback_failure_signal_backup_and_empty_applied(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "polish_bin"
        bin_dir.mkdir()
        etc_ssh = tmp_path / "etc_ssh"
        sshd_conf_d = etc_ssh / "sshd_config.d"
        sshd_conf_d.mkdir(parents=True)
        (etc_ssh / "sshd_config").write_text(
            'include "/etc/ssh/sshd_config.d/*.conf"\n', encoding="utf-8"
        )
        conf_file = sshd_conf_d / "99-simbox.conf"

        for tool in ("defaults", "launchctl", "xcrun", "mdutil", "pmset"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\ncat >/dev/null\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n", encoding="utf-8")

        real_rm = next((p for p in ("/usr/bin/rm", "/bin/rm") if os.path.exists(p)), None)
        assert real_rm is not None
        (bin_dir / "rm").write_text(
            f"#!/bin/sh\n"
            f'for arg in "$@"; do\n'
            f'  case "$arg" in\n'
            f"    */99-simbox.conf) exit 1 ;;\n"
            f"  esac\n"
            f"done\n"
            f'exec {shlex.quote(real_rm)} "$@"\n',
            encoding="utf-8",
        )
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        env["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Newly-created 99-simbox.conf rm failure reports rollback failure (not rolled back)
            assert not conf_file.exists()
            proc_rm_fail = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_rm_fail.returncode == 0, proc_rm_fail.stderr
            assert "rollback failed" in proc_rm_fail.stdout
            assert "could not remove" in proc_rm_fail.stdout
            assert "rollback failed" in proc_rm_fail.stderr
            assert "rolled back" not in proc_rm_fail.stdout
            (bin_dir / "rm").unlink()
            conf_file.unlink()

            # 2a. SIGTERM during sshd -t actively rolls back pre-existing simbox-managed config
            #     to the live 99-simbox.conf path (leaving zero stray temp files).
            pre_sig_content = "# Managed by simbox\nMaxSessions 16\n"
            conf_file.write_text(pre_sig_content, encoding="utf-8")
            ready_file = tmp_path / "sshd_ready"
            ready_tmp = tmp_path / "sshd_ready.tmp"
            (bin_dir / "sshd").write_text(
                f"#!/bin/sh\ncat >/dev/null\n"
                f"echo ready > {shlex.quote(str(ready_tmp))}\n"
                f"mv -f {shlex.quote(str(ready_tmp))} {shlex.quote(str(ready_file))}\n"
                f"sleep 30\n",
                encoding="utf-8",
            )
            (bin_dir / "sshd").chmod(0o755)

            proc_sig = subprocess.Popen(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
            try:
                assert proc_sig.stdin is not None
                proc_sig.stdin.write(script_text)
                proc_sig.stdin.close()
                deadline = time.monotonic() + 10.0
                while not ready_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert ready_file.exists(), "sshd stub did not reach validation step"
                os.killpg(proc_sig.pid, signal.SIGTERM)
                proc_sig.wait(timeout=10.0)
            finally:
                if proc_sig.poll() is None:
                    with contextlib.suppress(OSError):
                        os.killpg(proc_sig.pid, signal.SIGKILL)
                    proc_sig.wait(timeout=5.0)
                if proc_sig.stdout is not None:
                    proc_sig.stdout.close()
                if proc_sig.stderr is not None:
                    proc_sig.stderr.close()

            assert proc_sig.returncode == 143
            assert conf_file.is_file()
            assert conf_file.read_text(encoding="utf-8") == pre_sig_content
            assert [p.name for p in sshd_conf_d.iterdir()] == ["99-simbox.conf"]

            # 2b. SIGTERM during sshd -t on a first-time install removes the unvalidated
            #     live 99-simbox.conf cleanly (leaving sshd_config.d empty).
            conf_file.unlink()
            ready_file.unlink()
            proc_sig_new = subprocess.Popen(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
            try:
                assert proc_sig_new.stdin is not None
                proc_sig_new.stdin.write(script_text)
                proc_sig_new.stdin.close()
                deadline = time.monotonic() + 10.0
                while not ready_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert ready_file.exists(), "sshd stub did not reach validation step (first-time)"
                os.killpg(proc_sig_new.pid, signal.SIGTERM)
                proc_sig_new.wait(timeout=10.0)
            finally:
                if proc_sig_new.poll() is None:
                    with contextlib.suppress(OSError):
                        os.killpg(proc_sig_new.pid, signal.SIGKILL)
                    proc_sig_new.wait(timeout=5.0)
                if proc_sig_new.stdout is not None:
                    proc_sig_new.stdout.close()
                if proc_sig_new.stderr is not None:
                    proc_sig_new.stderr.close()

            assert proc_sig_new.returncode == 143
            assert not conf_file.exists()
            assert list(sshd_conf_d.iterdir()) == []

            # 3. Empty APPLIED array prints zero stray blank bullets under Bash 3.2
            empty_bin = tmp_path / "empty_applied_bin"
            empty_bin.mkdir()
            for tool in (
                "defaults",
                "launchctl",
                "mdutil",
                "pmset",
                "sudo",
                "sysctl",
                "xcrun",
                "sshd",
            ):
                t = empty_bin / tool
                t.write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n", encoding="utf-8")
                t.chmod(0o755)
            empty_env = _controlled_bash_env(empty_bin)
            empty_env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            proc_empty = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=empty_env,
                timeout=15,
                check=False,
            )
            assert proc_empty.returncode == 0, proc_empty.stderr
            assert "Applied (0):" in proc_empty.stdout
            assert "\n  + " not in proc_empty.stdout

    def test_debloat_script_state_and_privileged_sshd_edge_cases_under_compat32(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "edge_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "defaults.log"
        defaults_fail_key = tmp_path / "defaults_fail_key.txt"
        defaults_fail_key.write_text("", encoding="utf-8")

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            f'fail_key="$(cat {shlex.quote(str(defaults_fail_key))})"\n'
            'if [ -n "$fail_key" ] && [ "$1" = "write" ] && [ "$3" = "$fail_key" ]; then\n'
            "  exit 1\n"
            "fi\n"
            'if [ "$1" = "read" ]; then\n'
            '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset", "launchctl", "xcrun"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\ncat >/dev/null\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Partial restore failure preserves minimal-ui.state intact
            state_dir = tmp_path / "partial_state"
            state_dir.mkdir()
            state_file = state_dir / "minimal-ui.state"
            state_payload = (
                "reduceMotion=true\n"
                "reduceTransparency=false\n"
                "NSAutomaticWindowAnimationsEnabled=__UNSET__\n"
            )
            state_file.write_text(state_payload, encoding="utf-8")
            defaults_fail_key.write_text("reduceTransparency", encoding="utf-8")
            env_partial = _controlled_bash_env(bin_dir)
            env_partial["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_partial["SIMBOX_GUEST_STATE_DIR"] = str(state_dir)

            proc_partial = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_partial,
                timeout=15,
                check=False,
            )
            assert proc_partial.returncode == 0, proc_partial.stderr
            assert state_file.is_file()
            assert state_file.read_text(encoding="utf-8") == state_payload
            assert "ui:restore-transparency (defaults write failed)" in proc_partial.stdout
            defaults_fail_key.write_text("", encoding="utf-8")

            # 2. Symlinked $STATE_DIR is rejected across --minimal-ui (fail-closed),
            #    default restore, and --restore-ui cleanup (never deletes through symlink)
            real_target_dir = tmp_path / "real_state_target"
            real_target_dir.mkdir()
            sentinel_state = real_target_dir / "minimal-ui.state"
            sentinel_state.write_text(state_payload, encoding="utf-8")
            symlink_state_dir = tmp_path / "symlink_state_dir"
            symlink_state_dir.symlink_to(real_target_dir)

            env_sym = _controlled_bash_env(bin_dir)
            env_sym["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_sym["SIMBOX_GUEST_STATE_DIR"] = str(symlink_state_dir)

            defaults_log.unlink(missing_ok=True)
            proc_sym_min = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sym,
                timeout=15,
                check=False,
            )
            assert proc_sym_min.returncode == 0, proc_sym_min.stderr
            assert "is a symlink or non-directory" in proc_sym_min.stdout
            assert "ui:minimal-ui (skipped" in proc_sym_min.stdout
            sym_min_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in sym_min_calls
            assert "reduceTransparency" not in sym_min_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in sym_min_calls
            assert sentinel_state.read_text(encoding="utf-8") == state_payload

            defaults_log.unlink(missing_ok=True)
            proc_sym_def = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sym,
                timeout=15,
                check=False,
            )
            assert proc_sym_def.returncode == 0, proc_sym_def.stderr
            assert "ui:restore-state (" in proc_sym_def.stdout
            assert "symlink or non-directory" in proc_sym_def.stdout
            assert sentinel_state.is_file()
            sym_def_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in sym_def_calls

            defaults_log.unlink(missing_ok=True)
            proc_sym_restore = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sym,
                timeout=15,
                check=False,
            )
            assert proc_sym_restore.returncode == 0, proc_sym_restore.stderr
            assert "ui:restore-ui (" in proc_sym_restore.stdout
            assert "symlink or non-directory" in proc_sym_restore.stdout
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")
            assert sentinel_state.is_file()
            assert sentinel_state.read_text(encoding="utf-8") == state_payload

            # 3. Unreadable minimal-ui.state is non-fatal under set -e and runs steps 4-8
            unreadable_dir = tmp_path / "unreadable_state"
            unreadable_dir.mkdir()
            unreadable_file = unreadable_dir / "minimal-ui.state"
            unreadable_file.write_text(state_payload, encoding="utf-8")
            env_unreadable = _controlled_bash_env(bin_dir)
            env_unreadable["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_unreadable["SIMBOX_GUEST_STATE_DIR"] = str(unreadable_dir)
            if os.geteuid() != 0:
                unreadable_file.chmod(0o000)
                try:
                    proc_unread = subprocess.run(
                        _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                        input=script_text,
                        capture_output=True,
                        text=True,
                        env=env_unreadable,
                        timeout=15,
                        check=False,
                    )
                finally:
                    unreadable_file.chmod(0o600)
                assert proc_unread.returncode == 0, proc_unread.stderr
                assert "ui:restore-state (state file unreadable)" in proc_unread.stdout
                assert "screensaver:off" in proc_unread.stdout
                assert "xcode:max-compile-tasks" in proc_unread.stdout
                assert unreadable_file.is_file()

            # 4. Restricted 0700 root-owned sshd_config.d (simulated via 0000 dir + sudo stub
            #    temporarily opening perms) never fails open to overwrite custom 99-simbox.conf
            etc_ssh = tmp_path / "restricted_etc_ssh"
            sshd_conf_d = etc_ssh / "sshd_config.d"
            sshd_conf_d.mkdir(parents=True)
            sshd_conf = etc_ssh / "sshd_config"
            sshd_conf.write_text("Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8")
            custom_conf = sshd_conf_d / "99-simbox.conf"
            custom_admin = "# Custom admin sshd settings\nClientAliveInterval 60\n"
            custom_conf.write_text(custom_admin, encoding="utf-8")

            priv_bin = tmp_path / "priv_sshd_bin"
            priv_bin.mkdir()
            for tool in ("defaults", "mdutil", "pmset", "launchctl", "xcrun", "sshd"):
                (priv_bin / tool).write_text(
                    "#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8"
                )
            (priv_bin / "sysctl").write_text(
                "#!/bin/sh\ncat >/dev/null\necho 4\n", encoding="utf-8"
            )
            sudo_log = tmp_path / "sudo_priv.log"
            real_chmod = next(
                (p for p in ("/usr/bin/chmod", "/bin/chmod") if os.path.exists(p)), None
            )
            assert real_chmod is not None
            (priv_bin / "sudo").write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-n" ]; then shift; fi\n'
                f'echo "$*" >> {shlex.quote(str(sudo_log))}\n'
                f"{shlex.quote(real_chmod)} 700 {shlex.quote(str(sshd_conf_d))}\n"
                f"{shlex.quote(real_chmod)} 600 {shlex.quote(str(sshd_conf))}\n"
                '"$@"\n'
                "rc=$?\n"
                f"{shlex.quote(real_chmod)} 000 {shlex.quote(str(sshd_conf))}\n"
                f"{shlex.quote(real_chmod)} 000 {shlex.quote(str(sshd_conf_d))}\n"
                'exit "$rc"\n',
                encoding="utf-8",
            )
            for script in priv_bin.iterdir():
                script.chmod(0o755)

            env_priv = _controlled_bash_env(priv_bin)
            env_priv["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)
            env_priv["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "priv_state")
            sshd_conf.chmod(0o000)
            sshd_conf_d.chmod(0o000)
            try:
                proc_priv = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_priv,
                    timeout=15,
                    check=False,
                )
            finally:
                sshd_conf_d.chmod(0o700)
                sshd_conf.chmod(0o600)

            assert proc_priv.returncode == 0, proc_priv.stderr
            assert "custom administrator settings; left untouched" in proc_priv.stdout
            assert custom_conf.read_text(encoding="utf-8") == custom_admin
            if os.geteuid() != 0:
                sudo_calls = sudo_log.read_text(encoding="utf-8")
                assert "test -f " in sudo_calls
                assert "grep -Eiq " in sudo_calls

            # 5. Unset HOME (and unset SIMBOX_GUEST_STATE_DIR) does not crash under set -u
            env_no_home = _controlled_bash_env(bin_dir)
            env_no_home.pop("HOME", None)
            env_no_home.pop("SIMBOX_GUEST_STATE_DIR", None)
            env_no_home["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")

            proc_no_home_def = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_no_home,
                timeout=15,
                check=False,
            )
            assert proc_no_home_def.returncode == 0, proc_no_home_def.stderr
            assert "ui:dock-no-delay" in proc_no_home_def.stdout

            defaults_log.unlink(missing_ok=True)
            proc_no_home_min = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_no_home,
                timeout=15,
                check=False,
            )
            assert proc_no_home_min.returncode == 0, proc_no_home_min.stderr
            assert "HOME and SIMBOX_GUEST_STATE_DIR are unset" in proc_no_home_min.stdout
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")

    def test_debloat_script_round2_hardening_under_compat32(self, tmp_path: Path) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "r2_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "r2_defaults.log"
        defaults_mode = tmp_path / "r2_defaults_mode.txt"
        defaults_mode.write_text("normal", encoding="utf-8")

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            f'mode="$(cat {shlex.quote(str(defaults_mode))})"\n'
            'if [ "$1" = "read" ]; then\n'
            '  if [ "$mode" = "nonbool" ]; then\n'
            '    if [ "$3" = "reduceMotion" ]; then echo "custom-value"; exit 0; fi\n'
            '    echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "backend_err" ]; then\n'
            '    echo "cfprefsd backend connection interrupted" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "empty_err" ]; then\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "del_unconfirmed" ]; then\n'
            '    echo "cfprefsd backend error" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "del_still_present" ]; then\n'
            "    echo 0\n"
            "    exit 0\n"
            "  fi\n"
            '  if [ "$mode" = "del_confirmed_read" ]; then\n'
            '    echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$3" = "reduceMotion" ]; then echo 1; exit 0; fi\n'
            '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "  exit 1\n"
            "fi\n"
            'if [ "$1" = "delete" ]; then\n'
            '  if [ "$mode" = "del_unconfirmed" ] || [ "$mode" = "del_still_present" ]; then\n'
            '    echo "cfprefsd temporary failure" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "del_confirmed_msg" ]; then\n'
            '    echo "Domain ($2) not found." >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "del_confirmed_read" ]; then\n'
            '    echo "There is no ($3) default for the ($2) domain." >&2\n'
            "    exit 1\n"
            "  fi\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset", "launchctl", "xcrun"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\ncat >/dev/null\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Non-boolean defaults read and backend/empty read errors fail closed (Item 3)
            for bad_mode in ("nonbool", "backend_err", "empty_err"):
                defaults_mode.write_text(bad_mode, encoding="utf-8")
                defaults_log.unlink(missing_ok=True)
                st_dir = tmp_path / f"state_{bad_mode}"
                env_bad = _controlled_bash_env(bin_dir)
                env_bad["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_bad["SIMBOX_GUEST_STATE_DIR"] = str(st_dir)
                proc_bad = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_bad,
                    timeout=15,
                    check=False,
                )
                assert proc_bad.returncode == 0, proc_bad.stderr
                assert "ui:save-state (failed to read" in proc_bad.stdout
                assert "ui:minimal-ui (skipped" in proc_bad.stdout
                assert not (st_dir / "minimal-ui.state").exists()
                logged = defaults_log.read_text(encoding="utf-8")
                assert "write com.apple.universalaccess reduceMotion" not in logged
                assert "write com.apple.universalaccess reduceTransparency" not in logged
                assert "write NSGlobalDomain NSAutomaticWindowAnimationsEnabled" not in logged

            # 2. Empty, malformed, duplicate-key, or missing-key minimal-ui.state is rejected
            #    before --minimal-ui overrides preferences (Item 4)
            defaults_mode.write_text("normal", encoding="utf-8")
            for idx, bad_payload in enumerate(
                (
                    "",
                    "not-a-kv-line\n",
                    (
                        "reduceMotion=true\n"
                        "reduceMotion=false\n"
                        "reduceTransparency=false\n"
                        "NSAutomaticWindowAnimationsEnabled=__UNSET__\n"
                    ),
                    "reduceMotion=true\nreduceTransparency=false\n",
                )
            ):
                st_dir = tmp_path / f"bad_existing_{idx}"
                st_dir.mkdir()
                st_file = st_dir / "minimal-ui.state"
                st_file.write_text(bad_payload, encoding="utf-8")
                defaults_log.unlink(missing_ok=True)
                env_exist = _controlled_bash_env(bin_dir)
                env_exist["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_exist["SIMBOX_GUEST_STATE_DIR"] = str(st_dir)
                proc_exist = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_exist,
                    timeout=15,
                    check=False,
                )
                assert proc_exist.returncode == 0, proc_exist.stderr
                assert "existing snapshot is invalid or unusable" in proc_exist.stdout
                assert "ui:minimal-ui (skipped" in proc_exist.stdout
                assert st_file.read_text(encoding="utf-8") == bad_payload
                assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")

            # 3. Atomic no-clobber ln publication: normal succeeds + concurrent winner preserved
            #    while loser cleans up temp file and skips overriding defaults (Item 5)
            real_ln = next((p for p in ("/usr/bin/ln", "/bin/ln") if os.path.exists(p)), None)
            assert real_ln is not None
            ln_log = tmp_path / "r2_ln.log"
            ln_race_flag = tmp_path / "r2_ln_race.txt"
            ln_race_flag.write_text("0", encoding="utf-8")
            winner_payload = (
                "reduceMotion=false\n"
                "reduceTransparency=true\n"
                "NSAutomaticWindowAnimationsEnabled=true\n"
            )
            (bin_dir / "ln").write_text(
                f"#!/bin/sh\n"
                f'echo "$*" >> {shlex.quote(str(ln_log))}\n'
                f'if [ "$(cat {shlex.quote(str(ln_race_flag))})" = "1" ]; then\n'
                f'  for arg in "$@"; do last="$arg"; done\n'
                f'  printf %s {shlex.quote(winner_payload)} > "$last"\n'
                f"fi\n"
                f'exec {shlex.quote(real_ln)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "ln").chmod(0o755)

            ln_ok_dir = tmp_path / "ln_ok_state"
            env_ln_ok = _controlled_bash_env(bin_dir)
            env_ln_ok["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ln_ok["SIMBOX_GUEST_STATE_DIR"] = str(ln_ok_dir)
            proc_ln_ok = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ln_ok,
                timeout=15,
                check=False,
            )
            assert proc_ln_ok.returncode == 0, proc_ln_ok.stderr
            assert "minimal-ui.state" in ln_log.read_text(encoding="utf-8")
            assert [p.name for p in ln_ok_dir.iterdir()] == ["minimal-ui.state"]
            assert ((ln_ok_dir / "minimal-ui.state").stat().st_mode & 0o777) == 0o600

            ln_race_flag.write_text("1", encoding="utf-8")
            ln_race_dir = tmp_path / "ln_race_state"
            defaults_log.unlink(missing_ok=True)
            env_ln_race = _controlled_bash_env(bin_dir)
            env_ln_race["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ln_race["SIMBOX_GUEST_STATE_DIR"] = str(ln_race_dir)
            proc_ln_race = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ln_race,
                timeout=15,
                check=False,
            )
            assert proc_ln_race.returncode == 0, proc_ln_race.stderr
            assert "could not atomically publish" in proc_ln_race.stdout
            assert "ui:minimal-ui (skipped" in proc_ln_race.stdout
            assert [p.name for p in ln_race_dir.iterdir()] == ["minimal-ui.state"]
            assert (ln_race_dir / "minimal-ui.state").read_text(encoding="utf-8") == winner_payload
            assert "write com.apple.universalaccess reduceMotion" not in defaults_log.read_text(
                encoding="utf-8"
            )
            (bin_dir / "ln").unlink()

            # 4. Unconfirmed defaults delete + backend/still-present read preserves snapshot;
            #    confirmed absence succeeds (Item 6)
            valid_state = (
                "reduceMotion=true\n"
                "reduceTransparency=false\n"
                "NSAutomaticWindowAnimationsEnabled=__UNSET__\n"
            )
            for fail_del_mode in ("del_unconfirmed", "del_still_present"):
                defaults_mode.write_text(fail_del_mode, encoding="utf-8")
                st_dir = tmp_path / f"state_{fail_del_mode}"
                st_dir.mkdir()
                st_file = st_dir / "minimal-ui.state"
                st_file.write_text(valid_state, encoding="utf-8")
                env_del = _controlled_bash_env(bin_dir)
                env_del["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_del["SIMBOX_GUEST_STATE_DIR"] = str(st_dir)
                proc_del = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_del,
                    timeout=15,
                    check=False,
                )
                assert proc_del.returncode == 0, proc_del.stderr
                assert "ui:restore-window-anim (defaults delete failed)" in proc_del.stdout
                assert st_file.is_file()
                assert st_file.read_text(encoding="utf-8") == valid_state

            for ok_del_mode in ("del_confirmed_msg", "del_confirmed_read"):
                defaults_mode.write_text(ok_del_mode, encoding="utf-8")
                st_dir = tmp_path / f"state_{ok_del_mode}"
                st_dir.mkdir()
                st_file = st_dir / "minimal-ui.state"
                st_file.write_text(valid_state, encoding="utf-8")
                env_del_ok = _controlled_bash_env(bin_dir)
                env_del_ok["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_del_ok["SIMBOX_GUEST_STATE_DIR"] = str(st_dir)
                proc_del_ok = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_del_ok,
                    timeout=15,
                    check=False,
                )
                assert proc_del_ok.returncode == 0, proc_del_ok.stderr
                assert "ui:restore-window-anim" in proc_del_ok.stdout
                assert "defaults delete failed" not in proc_del_ok.stdout
                assert not st_file.exists()

            # 5. Failed rm -f after restore writes `# simbox: restored` so subsequent plain run
            #    does NOT replay, and later --minimal-ui can replace the marker (Item 7)
            defaults_mode.write_text("normal", encoding="utf-8")
            real_rm = next((p for p in ("/usr/bin/rm", "/bin/rm") if os.path.exists(p)), None)
            assert real_rm is not None
            (bin_dir / "rm").write_text(
                f"#!/bin/sh\n"
                f'for arg in "$@"; do\n'
                f'  case "$arg" in\n'
                f"    */minimal-ui.state) exit 1 ;;\n"
                f"  esac\n"
                f"done\n"
                f'exec {shlex.quote(real_rm)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "rm").chmod(0o755)
            rmfail_dir = tmp_path / "rmfail_state"
            rmfail_dir.mkdir()
            rmfail_file = rmfail_dir / "minimal-ui.state"
            rmfail_file.write_text(valid_state, encoding="utf-8")
            env_rmfail = _controlled_bash_env(bin_dir)
            env_rmfail["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_rmfail["SIMBOX_GUEST_STATE_DIR"] = str(rmfail_dir)

            defaults_log.unlink(missing_ok=True)
            proc_rmfail_1 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_rmfail,
                timeout=15,
                check=False,
            )
            assert proc_rmfail_1.returncode == 0, proc_rmfail_1.stderr
            assert "restored prefs, but failed to remove" in proc_rmfail_1.stdout
            assert rmfail_file.read_text(encoding="utf-8") == "# simbox: restored\n"

            # Second plain run MUST recognize `# simbox: restored` and NOT replay defaults!
            defaults_log.unlink(missing_ok=True)
            proc_rmfail_2 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_rmfail,
                timeout=15,
                check=False,
            )
            assert proc_rmfail_2.returncode == 0, proc_rmfail_2.stderr
            replay_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in replay_calls
            assert "reduceTransparency" not in replay_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in replay_calls
            assert "invalid state file" not in proc_rmfail_2.stdout

            # Also verify --restore-ui marks `# simbox: restored` on rm failure
            rmfail_file.write_text(valid_state, encoding="utf-8")
            proc_restore_ui_rmfail = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_rmfail,
                timeout=15,
                check=False,
            )
            assert proc_restore_ui_rmfail.returncode == 0, proc_restore_ui_rmfail.stderr
            assert "restored prefs, but failed to remove" in proc_restore_ui_rmfail.stdout
            assert rmfail_file.read_text(encoding="utf-8") == "# simbox: restored\n"

            # Once rm works again, --minimal-ui replaces `# simbox: restored` with a new snapshot
            (bin_dir / "rm").unlink()
            proc_resnapshot = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_rmfail,
                timeout=15,
                check=False,
            )
            assert proc_resnapshot.returncode == 0, proc_resnapshot.stderr
            resnap_text = rmfail_file.read_text(encoding="utf-8")
            assert "reduceMotion=true\n" in resnap_text
            assert "reduceTransparency=__UNSET__\n" in resnap_text
            assert "NSAutomaticWindowAnimationsEnabled=__UNSET__\n" in resnap_text

            # 6. First-install rollback without `test -e` gate fails honestly when privilege
            #    helper fails after `sshd -t` fails (Item 2), plus lockdir (Item 8) and
            #    `sshd -T` effective MaxSessions check (Item 9)
            sshd_bin_dir = tmp_path / "r2_sshd_bin"
            sshd_bin_dir.mkdir()
            for tool in ("defaults", "mdutil", "pmset", "launchctl", "xcrun"):
                (sshd_bin_dir / tool).write_text(
                    "#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8"
                )
            (sshd_bin_dir / "sysctl").write_text(
                "#!/bin/sh\ncat >/dev/null\necho 4\n", encoding="utf-8"
            )
            sshd_behavior = tmp_path / "r2_sshd_behavior.txt"
            sshd_behavior.write_text("t_fail", encoding="utf-8")
            (sshd_bin_dir / "sshd").write_text(
                "#!/bin/sh\n"
                "cat >/dev/null\n"
                f'beh="$(cat {shlex.quote(str(sshd_behavior))})"\n'
                'if [ "$1" = "-t" ]; then\n'
                '  if [ "$beh" = "t_fail" ]; then exit 1; fi\n'
                "  exit 0\n"
                "fi\n"
                'if [ "$1" = "-T" ]; then\n'
                '  if [ "$beh" = "override_low" ]; then\n'
                '    printf "port 22\\nmaxsessions 1\\n"\n'
                "    exit 0\n"
                "  fi\n"
                '  if [ "$beh" = "effective_32" ]; then\n'
                '    printf "port 22\\nMaxSessions 32\\n"\n'
                "    exit 0\n"
                "  fi\n"
                "  exit 1\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            sudo_fail_after_mv = tmp_path / "r2_sudo_fail_rm.txt"
            sudo_fail_after_mv.write_text("1", encoding="utf-8")
            sudo_cmd_log = tmp_path / "r2_sudo_cmds.log"
            (sshd_bin_dir / "sudo").write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-n" ]; then shift; fi\n'
                f'echo "$*" >> {shlex.quote(str(sudo_cmd_log))}\n'
                f'if [ "$(cat {shlex.quote(str(sudo_fail_after_mv))})" = "1" ]; then\n'
                '  if [ "$1" = "test" ] || [ "$1" = "rm" ]; then\n'
                '    for a in "$@"; do\n'
                '      case "$a" in\n'
                '        */99-simbox.conf) if [ "$1" = "rm" ]; then exit 1; fi ;;\n'
                "      esac\n"
                "    done\n"
                "  fi\n"
                "fi\n"
                'exec "$@"\n',
                encoding="utf-8",
            )
            for script in sshd_bin_dir.iterdir():
                script.chmod(0o755)

            etc_ssh = tmp_path / "r2_etc_ssh"
            sshd_conf_d = etc_ssh / "sshd_config.d"
            sshd_conf_d.mkdir(parents=True)
            (etc_ssh / "sshd_config").write_text(
                "Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8"
            )
            conf_file = sshd_conf_d / "99-simbox.conf"

            env_sshd = _controlled_bash_env(sshd_bin_dir)
            env_sshd["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)
            env_sshd["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "r2_sshd_state")

            # 6a. First-install rollback calls rm -f directly without test -e gate;
            #     even when sudo fails on rm (or would fail on test -e), it reports failure
            if os.geteuid() != 0:
                proc_no_gate = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_sshd,
                    timeout=15,
                    check=False,
                )
                assert proc_no_gate.returncode == 0, proc_no_gate.stderr
                assert "rollback failed; could not remove" in proc_no_gate.stdout
                assert "rolled back" not in proc_no_gate.stdout
                assert "warning: sshd rollback failed" in proc_no_gate.stderr
                assert not (sshd_conf_d / ".99-simbox.lock.d").exists()
                # Confirm rm -f ran directly and no `test -e .../99-simbox.conf` ran after sshd -t
                sudo_lines = sudo_cmd_log.read_text(encoding="utf-8").splitlines()
                sshd_t_idx = next(i for i, ln in enumerate(sudo_lines) if " -t -f " in ln)
                post_t_lines = sudo_lines[sshd_t_idx + 1 :]
                assert any(ln.startswith("rm -f -- ") for ln in post_t_lines)
                assert not any(
                    ln.startswith("test -e ") and "99-simbox.conf" in ln for ln in post_t_lines
                )
                conf_file.unlink(missing_ok=True)

            # 6b. Concurrent lockdir skips safely without modifying drop-in or lock (Item 8)
            sudo_fail_after_mv.write_text("0", encoding="utf-8")
            sshd_behavior.write_text("effective_32", encoding="utf-8")
            lock_dir = sshd_conf_d / ".99-simbox.lock.d"
            lock_dir.mkdir()
            proc_locked = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sshd,
                timeout=15,
                check=False,
            )
            assert proc_locked.returncode == 0, proc_locked.stderr
            assert "another simbox sshd update is in progress" in proc_locked.stdout
            assert not conf_file.exists()
            assert lock_dir.is_dir()
            lock_dir.rmdir()

            # 6c. sshd -T reporting effective MaxSessions < 32 marks SKIPPED overridden (Item 9)
            sshd_behavior.write_text("override_low", encoding="utf-8")
            proc_overridden = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sshd,
                timeout=15,
                check=False,
            )
            assert proc_overridden.returncode == 0, proc_overridden.stderr
            assert (
                "sshd:multiplexing (overridden by sshd_config: effective MaxSessions=1)"
                in proc_overridden.stdout
            )
            assert "  + sshd:multiplexing" not in proc_overridden.stdout
            assert conf_file.is_file()
            assert not lock_dir.exists()

            # 6d. sshd -T reporting effective MaxSessions >= 32 marks APPLIED cleanly
            sshd_behavior.write_text("effective_32", encoding="utf-8")
            proc_eff_ok = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sshd,
                timeout=15,
                check=False,
            )
            assert proc_eff_ok.returncode == 0, proc_eff_ok.stderr
            assert "  + sshd:multiplexing" in proc_eff_ok.stdout
            assert "overridden by sshd_config" not in proc_eff_ok.stdout
            assert not lock_dir.exists()

    def test_debloat_script_round3_hardening_under_compat32(self, tmp_path: Path) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "r3_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "r3_defaults.log"
        defaults_mode = tmp_path / "r3_defaults_mode.txt"
        defaults_mode.write_text("unrelated_err", encoding="utf-8")
        sshd_log = tmp_path / "r3_sshd.log"
        sshd_mode = tmp_path / "r3_sshd_mode.txt"
        sshd_mode.write_text("max0", encoding="utf-8")

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            f'mode="$(cat {shlex.quote(str(defaults_mode))})"\n'
            'if [ "$1" = "read" ]; then\n'
            '  if [ "$mode" = "unrelated_err" ]; then\n'
            '    echo "No such file or directory; does not exist" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "block_for_sigterm" ]; then\n'
            f"    echo ready > {shlex.quote(str(tmp_path / 'ui_sig.tmp'))}\n"
            f"    mv -f {shlex.quote(str(tmp_path / 'ui_sig.tmp'))} "
            f"{shlex.quote(str(tmp_path / 'ui_sig.ready'))}\n"
            "    sleep 30\n"
            "  fi\n"
            "  echo 0\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset", "launchctl", "xcrun"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\ncat >/dev/null\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'echo "$*" >> {shlex.quote(str(sshd_log))}\n'
            f'mode="$(cat {shlex.quote(str(sshd_mode))})"\n'
            'if [ "$1" = "-t" ]; then exit 0; fi\n'
            'if [ "$1" = "-T" ]; then\n'
            '  if [ "$mode" = "max0" ]; then\n'
            '    printf "port 22\\nmaxsessions 0\\n"\n'
            "    exit 0\n"
            "  fi\n"
            '  printf "port 22\\nmaxsessions 32\\n"\n'
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        # Stub `id` so `id -u` returns non-root uid while `id -un` fails, exercising $USER fallback
        (bin_dir / "id").write_text(
            '#!/bin/sh\nif [ "$1" = "-u" ]; then echo 501; exit 0; fi\nexit 1\n',
            encoding="utf-8",
        )
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        etc_ssh = tmp_path / "r3_etc_ssh"
        sshd_conf_d = etc_ssh / "sshd_config.d"
        sshd_conf_d.mkdir(parents=True)
        (etc_ssh / "sshd_config").write_text(
            "Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8"
        )

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. `maxsessions 0` is reported as overridden (effective MaxSessions=0),
            #    unsanitized $USER is sanitized to "simbox" for `sshd -T -C`, and
            #    unrelated "No such file or directory; does not exist" fails closed!
            unrelated_state_dir = tmp_path / "r3_unrelated_state"
            env_r3 = _controlled_bash_env(bin_dir)
            env_r3["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)
            env_r3["SIMBOX_GUEST_STATE_DIR"] = str(unrelated_state_dir)
            env_r3["USER"] = "alice,host=evil"
            proc_r3 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_r3,
                timeout=15,
                check=False,
            )
            assert proc_r3.returncode == 0, proc_r3.stderr
            assert (
                "sshd:multiplexing (overridden by sshd_config: effective MaxSessions=0)"
                in proc_r3.stdout
            )
            assert "  + sshd:multiplexing" not in proc_r3.stdout
            assert "-C user=simbox,host=localhost,addr=127.0.0.1" in sshd_log.read_text(
                encoding="utf-8"
            )
            assert "alice,host=evil" not in sshd_log.read_text(encoding="utf-8")
            assert "ui:save-state (failed to read reduceMotion preference)" in proc_r3.stdout
            assert "ui:minimal-ui (skipped" in proc_r3.stdout
            assert not (unrelated_state_dir / "minimal-ui.state").exists()
            assert not (unrelated_state_dir / ".minimal-ui.lock.d").exists()
            assert "write com.apple.universalaccess reduceMotion" not in defaults_log.read_text(
                encoding="utf-8"
            )

            # 2. Trailing slash on SIMBOX_GUEST_STATE_DIR pointing to a symlink is rejected
            defaults_mode.write_text("ok", encoding="utf-8")
            real_target = tmp_path / "r3_real_target"
            real_target.mkdir()
            sentinel = real_target / "minimal-ui.state"
            sentinel_body = (
                "reduceMotion=true\n"
                "reduceTransparency=false\n"
                "NSAutomaticWindowAnimationsEnabled=true\n"
            )
            sentinel.write_text(sentinel_body, encoding="utf-8")
            sym_state = tmp_path / "r3_sym_state"
            sym_state.symlink_to(real_target)

            env_slash = _controlled_bash_env(bin_dir)
            env_slash["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_slash["SIMBOX_GUEST_STATE_DIR"] = f"{sym_state}///"

            for extra_args, expected_msg in (
                (["--minimal-ui", "--no-sim-tune"], "is a symlink or non-directory"),
                (["--no-sim-tune"], "is a symlink or non-directory"),
                (["--restore-ui", "--no-sim-tune"], "is a symlink or non-directory"),
            ):
                proc_slash = subprocess.run(
                    _bash_compat32_argv("-s", "--", *extra_args),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_slash,
                    timeout=15,
                    check=False,
                )
                assert proc_slash.returncode == 0, proc_slash.stderr
                assert expected_msg in proc_slash.stdout
                assert "  + ui:restore-motion" not in proc_slash.stdout
                assert sentinel.read_text(encoding="utf-8") == sentinel_body
                assert not (real_target / ".minimal-ui.lock.d").exists()

            # 3. Concurrent `.minimal-ui.lock.d` contention skips safely across --minimal-ui,
            #    default restore, and --restore-ui without modifying state or removing lock
            lock_state_dir = tmp_path / "r3_locked_state"
            lock_state_dir.mkdir()
            ui_lock = lock_state_dir / ".minimal-ui.lock.d"
            ui_lock.mkdir()
            locked_state_file = lock_state_dir / "minimal-ui.state"
            locked_state_file.write_text("# simbox: restored\n", encoding="utf-8")

            env_ui_lock = _controlled_bash_env(bin_dir)
            env_ui_lock["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ui_lock["SIMBOX_GUEST_STATE_DIR"] = str(lock_state_dir)

            defaults_log.unlink(missing_ok=True)
            proc_lock_min = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ui_lock,
                timeout=15,
                check=False,
            )
            assert proc_lock_min.returncode == 0, proc_lock_min.stderr
            assert "ui:save-state (concurrent ui state update in progress)" in proc_lock_min.stdout
            assert "ui:minimal-ui (skipped" in proc_lock_min.stdout
            assert ui_lock.is_dir()
            assert locked_state_file.read_text(encoding="utf-8") == "# simbox: restored\n"
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")

            locked_state_file.write_text(sentinel_body, encoding="utf-8")
            defaults_log.unlink(missing_ok=True)
            proc_lock_def = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ui_lock,
                timeout=15,
                check=False,
            )
            assert proc_lock_def.returncode == 0, proc_lock_def.stderr
            assert (
                "ui:restore-state (concurrent ui state update in progress)" in proc_lock_def.stdout
            )
            assert ui_lock.is_dir()
            assert locked_state_file.read_text(encoding="utf-8") == sentinel_body
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")

            defaults_log.unlink(missing_ok=True)
            proc_lock_restore = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ui_lock,
                timeout=15,
                check=False,
            )
            assert proc_lock_restore.returncode == 0, proc_lock_restore.stderr
            assert (
                "ui:restore-ui (concurrent ui state update in progress)" in proc_lock_restore.stdout
            )
            assert ui_lock.is_dir()
            assert locked_state_file.read_text(encoding="utf-8") == sentinel_body
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")
            ui_lock.rmdir()

            # 4. SIGTERM while holding `.minimal-ui.lock.d` cleans up UI_STATE_LOCK_DIR via trap
            defaults_mode.write_text("block_for_sigterm", encoding="utf-8")
            sig_state_dir = tmp_path / "r3_sig_state"
            sig_ready = tmp_path / "ui_sig.ready"
            env_ui_sig = _controlled_bash_env(bin_dir)
            env_ui_sig["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ui_sig["SIMBOX_GUEST_STATE_DIR"] = str(sig_state_dir)
            proc_ui_sig = subprocess.Popen(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env_ui_sig,
                start_new_session=True,
            )
            try:
                assert proc_ui_sig.stdin is not None
                proc_ui_sig.stdin.write(script_text)
                proc_ui_sig.stdin.close()
                deadline = time.monotonic() + 10.0
                while not sig_ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert sig_ready.exists(), "defaults stub did not reach locked read step"
                assert (sig_state_dir / ".minimal-ui.lock.d").is_dir()
                os.killpg(proc_ui_sig.pid, signal.SIGTERM)
                proc_ui_sig.wait(timeout=10.0)
            finally:
                if proc_ui_sig.poll() is None:
                    with contextlib.suppress(OSError):
                        os.killpg(proc_ui_sig.pid, signal.SIGKILL)
                    proc_ui_sig.wait(timeout=5.0)
                if proc_ui_sig.stdout is not None:
                    proc_ui_sig.stdout.close()
                if proc_ui_sig.stderr is not None:
                    proc_ui_sig.stderr.close()

            assert proc_ui_sig.returncode == 143
            assert not (sig_state_dir / ".minimal-ui.lock.d").exists()

            # 5. Failed `rmdir` on SSHD_LOCK_DIR prints warning to stderr
            defaults_mode.write_text("ok", encoding="utf-8")
            sshd_mode.write_text("ok", encoding="utf-8")
            real_rmdir = next(
                (p for p in ("/usr/bin/rmdir", "/bin/rmdir") if os.path.exists(p)), None
            )
            assert real_rmdir is not None
            (bin_dir / "rmdir").write_text(
                "#!/bin/sh\n"
                'for arg in "$@"; do\n'
                '  case "$arg" in\n'
                "    */.99-simbox.lock.d) exit 1 ;;\n"
                "  esac\n"
                "done\n"
                f'exec {shlex.quote(real_rmdir)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "rmdir").chmod(0o755)
            proc_rmdir_warn = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_r3,
                timeout=15,
                check=False,
            )
            assert proc_rmdir_warn.returncode == 0
            assert "warning: failed to remove sshd lock directory:" in proc_rmdir_warn.stderr
            (sshd_conf_d / ".99-simbox.lock.d").rmdir()
            (bin_dir / "rmdir").unlink()

            # 6. UI_STATE_LOCK_DIR stays held across all three --minimal-ui defaults writes
            lock_check_dir = tmp_path / "r3_lock_held_state"
            lock_observed_log = tmp_path / "r3_lock_observed.log"
            (bin_dir / "defaults").write_text(
                "#!/bin/sh\n"
                "cat >/dev/null\n"
                'if [ "$1" = "read" ]; then echo 0; exit 0; fi\n'
                'if [ "$1" = "write" ]; then\n'
                '  case "$3" in\n'
                "    reduceMotion|reduceTransparency|NSAutomaticWindowAnimationsEnabled)\n"
                f"      if [ -d {shlex.quote(str(lock_check_dir / '.minimal-ui.lock.d'))} ]; then\n"
                f'        echo "${{3}}:LOCK_HELD" >> {shlex.quote(str(lock_observed_log))}\n'
                "      else\n"
                f'        echo "${{3}}:LOCK_MISSING" >> {shlex.quote(str(lock_observed_log))}\n'
                "      fi\n"
                "      ;;\n"
                "  esac\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            (bin_dir / "defaults").chmod(0o755)
            env_lock_held = dict(env_r3)
            env_lock_held["SIMBOX_GUEST_STATE_DIR"] = str(lock_check_dir)
            for _ in range(2):
                proc_lh = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_lock_held,
                    timeout=15,
                    check=False,
                )
                assert proc_lh.returncode == 0, proc_lh.stderr
                assert "  + ui:reduce-motion" in proc_lh.stdout
                assert not (lock_check_dir / ".minimal-ui.lock.d").exists()
            assert lock_observed_log.read_text(encoding="utf-8").splitlines() == [
                "reduceMotion:LOCK_HELD",
                "reduceTransparency:LOCK_HELD",
                "NSAutomaticWindowAnimationsEnabled:LOCK_HELD",
                "reduceMotion:LOCK_HELD",
                "reduceTransparency:LOCK_HELD",
                "NSAutomaticWindowAnimationsEnabled:LOCK_HELD",
            ]

    def test_debloat_script_round4_hardening_under_compat32(self, tmp_path: Path) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "r4_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "r4_defaults.log"
        lock_check_path_file = tmp_path / "r4_lock_check_path.txt"
        lock_check_path_file.write_text("", encoding="utf-8")
        lock_obs_log = tmp_path / "r4_lock_obs.log"
        sshd_mode_file = tmp_path / "r4_sshd_mode.txt"
        sshd_mode_file.write_text("ok_32", encoding="utf-8")

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            'if [ "$1" = "read" ]; then echo 0; exit 0; fi\n'
            'if [ "$1" = "write" ]; then\n'
            f'  lk="$(cat {shlex.quote(str(lock_check_path_file))})"\n'
            '  if [ -n "$lk" ]; then\n'
            '    case "$3" in\n'
            "      reduceMotion|reduceTransparency|NSAutomaticWindowAnimationsEnabled)\n"
            '        if [ -d "$lk" ]; then\n'
            f'          echo "${{3}}:LOCK_HELD" >> {shlex.quote(str(lock_obs_log))}\n'
            "        else\n"
            f'          echo "${{3}}:LOCK_MISSING" >> {shlex.quote(str(lock_obs_log))}\n'
            "        fi\n"
            "        ;;\n"
            "    esac\n"
            "  fi\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset", "launchctl", "xcrun"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\ncat >/dev/null\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'mode="$(cat {shlex.quote(str(sshd_mode_file))})"\n'
            'if [ "$1" = "-t" ]; then exit 0; fi\n'
            'if [ "$1" = "-T" ]; then\n'
            '  if [ "$mode" = "T_fail" ]; then exit 1; fi\n'
            '  if [ "$mode" = "T_omit_max" ]; then\n'
            '    printf "port 22\\npermitrootlogin no\\n"\n'
            "    exit 0\n"
            "  fi\n"
            '  printf "port 22\\nmaxsessions 32\\n"\n'
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Existing 0755 SIMBOX_GUEST_STATE_DIR keeps 0755 permissions after --minimal-ui
            #    (and after a locked/failed run), while newly created STATE_DIR gets 0700.
            existing_state_dir = tmp_path / "r4_existing_0755"
            existing_state_dir.mkdir(mode=0o755)
            existing_state_dir.chmod(0o755)
            env_perm = _controlled_bash_env(bin_dir)
            env_perm["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_perm["SIMBOX_GUEST_STATE_DIR"] = str(existing_state_dir)

            proc_exist_0755 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_perm,
                timeout=15,
                check=False,
            )
            assert proc_exist_0755.returncode == 0, proc_exist_0755.stderr
            assert (existing_state_dir.stat().st_mode & 0o777) == 0o755
            assert (existing_state_dir / "minimal-ui.state").is_file()

            # Existing 0755 dir also stays 0755 when lock acquisition fails
            (existing_state_dir / ".minimal-ui.lock.d").mkdir()
            proc_exist_locked = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_perm,
                timeout=15,
                check=False,
            )
            assert proc_exist_locked.returncode == 0, proc_exist_locked.stderr
            assert (existing_state_dir.stat().st_mode & 0o777) == 0o755
            (existing_state_dir / ".minimal-ui.lock.d").rmdir()

            # Newly created STATE_DIR gets mode 0700
            new_state_dir = tmp_path / "r4_new_0700"
            env_new = _controlled_bash_env(bin_dir)
            env_new["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_new["SIMBOX_GUEST_STATE_DIR"] = str(new_state_dir)
            proc_new_0700 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_new,
                timeout=15,
                check=False,
            )
            assert proc_new_0700.returncode == 0, proc_new_0700.stderr
            assert new_state_dir.is_dir()
            assert (new_state_dir.stat().st_mode & 0o777) == 0o700

            # 2. --restore-ui on absent STATE_DIR creates dir (0700), holds .minimal-ui.lock.d
            #    across all 3 defaults writes, and skips writes when STATE_DIR is non-writable,
            #    unset, or already locked.
            restore_absent_dir = tmp_path / "r4_restore_absent"
            lock_check_path_file.write_text(
                str(restore_absent_dir / ".minimal-ui.lock.d"), encoding="utf-8"
            )
            lock_obs_log.unlink(missing_ok=True)
            env_ra = _controlled_bash_env(bin_dir)
            env_ra["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ra["SIMBOX_GUEST_STATE_DIR"] = str(restore_absent_dir)
            proc_ra = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ra,
                timeout=15,
                check=False,
            )
            assert proc_ra.returncode == 0, proc_ra.stderr
            assert restore_absent_dir.is_dir()
            assert (restore_absent_dir.stat().st_mode & 0o777) == 0o700
            assert not (restore_absent_dir / ".minimal-ui.lock.d").exists()
            assert "  + ui:restore-motion" in proc_ra.stdout
            assert "  + ui:restore-transparency" in proc_ra.stdout
            assert "  + ui:restore-window-anim" in proc_ra.stdout
            assert lock_obs_log.read_text(encoding="utf-8").splitlines() == [
                "reduceMotion:LOCK_HELD",
                "reduceTransparency:LOCK_HELD",
                "NSAutomaticWindowAnimationsEnabled:LOCK_HELD",
            ]
            lock_check_path_file.write_text("", encoding="utf-8")

            # Existing lock blocks --restore-ui writes and leaves lock intact
            existing_lock = restore_absent_dir / ".minimal-ui.lock.d"
            existing_lock.mkdir()
            defaults_log.unlink(missing_ok=True)
            proc_ra_locked = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ra,
                timeout=15,
                check=False,
            )
            assert proc_ra_locked.returncode == 0, proc_ra_locked.stderr
            assert "ui:restore-ui (concurrent ui state update in progress)" in proc_ra_locked.stdout
            assert existing_lock.is_dir()
            locked_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in locked_calls
            assert "reduceTransparency" not in locked_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in locked_calls
            existing_lock.rmdir()

            # Non-writable STATE_DIR (no existing lock) causes --restore-ui to skip writes
            if os.geteuid() != 0:
                ro_state_dir = tmp_path / "r4_restore_ro"
                ro_state_dir.mkdir(mode=0o755)
                ro_state_dir.chmod(0o500)
                env_ro = _controlled_bash_env(bin_dir)
                env_ro["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_ro["SIMBOX_GUEST_STATE_DIR"] = str(ro_state_dir)
                defaults_log.unlink(missing_ok=True)
                try:
                    proc_ro = subprocess.run(
                        _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                        input=script_text,
                        capture_output=True,
                        text=True,
                        env=env_ro,
                        timeout=15,
                        check=False,
                    )
                finally:
                    ro_state_dir.chmod(0o700)
                assert proc_ro.returncode == 0, proc_ro.stderr
                assert f"ui:restore-ui (could not lock {ro_state_dir})" in proc_ro.stdout
                ro_calls = defaults_log.read_text(encoding="utf-8")
                assert "reduceMotion" not in ro_calls
                assert "reduceTransparency" not in ro_calls
                assert "NSAutomaticWindowAnimationsEnabled" not in ro_calls

            # Unset HOME & SIMBOX_GUEST_STATE_DIR skips --restore-ui writes cleanly
            env_unset = _controlled_bash_env(bin_dir)
            env_unset.pop("HOME", None)
            env_unset.pop("SIMBOX_GUEST_STATE_DIR", None)
            env_unset["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            defaults_log.unlink(missing_ok=True)
            proc_unset_restore = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_unset,
                timeout=15,
                check=False,
            )
            assert proc_unset_restore.returncode == 0, proc_unset_restore.stderr
            assert (
                "ui:restore-ui (HOME and SIMBOX_GUEST_STATE_DIR are unset)"
                in proc_unset_restore.stdout
            )
            unset_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in unset_calls
            assert "reduceTransparency" not in unset_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in unset_calls

            # 3. sshd -T failure or omitted maxsessions keeps 99-simbox.conf installed
            #    and reports unverified in SKIPPED (not APPLIED).
            etc_ssh = tmp_path / "r4_etc_ssh"
            sshd_conf_d = etc_ssh / "sshd_config.d"
            sshd_conf_d.mkdir(parents=True)
            (etc_ssh / "sshd_config").write_text(
                "Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8"
            )
            conf_file = sshd_conf_d / "99-simbox.conf"
            env_sshd = _controlled_bash_env(bin_dir)
            env_sshd["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)
            env_sshd["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "r4_sshd_state")

            for bad_t_mode in ("T_fail", "T_omit_max"):
                conf_file.unlink(missing_ok=True)
                sshd_mode_file.write_text(bad_t_mode, encoding="utf-8")
                proc_unverified = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_sshd,
                    timeout=15,
                    check=False,
                )
                assert proc_unverified.returncode == 0, proc_unverified.stderr
                assert conf_file.is_file()
                assert "MaxSessions 32" in conf_file.read_text(encoding="utf-8")
                assert (
                    "sshd:multiplexing (installed and syntax-valid, "
                    "but effective MaxSessions could not be verified)"
                ) in proc_unverified.stdout
                assert "  + sshd:multiplexing" not in proc_unverified.stdout
                assert not (sshd_conf_d / ".99-simbox.lock.d").exists()

            # 4. SIGTERM arriving during mkdir acquisition cleans up a newly created lock
            #    directory and exits 143, and NEVER deletes a pre-existing lock when mkdir fails.
            real_mkdir = next(
                (p for p in ("/usr/bin/mkdir", "/bin/mkdir") if os.path.exists(p)), None
            )
            assert real_mkdir is not None
            mkdir_ready = tmp_path / "r4_mkdir.ready"
            mkdir_ready_tmp = tmp_path / "r4_mkdir.ready.tmp"
            mkdir_go = tmp_path / "r4_mkdir.go"
            mkdir_go_tmp = tmp_path / "r4_mkdir.go.tmp"
            (bin_dir / "mkdir").write_text(
                "#!/bin/sh\n"
                "is_lock=0\n"
                'for arg in "$@"; do\n'
                '  case "$arg" in\n'
                "    */.minimal-ui.lock.d|*/.99-simbox.lock.d) is_lock=1 ;;\n"
                "  esac\n"
                "done\n"
                'if [ "$is_lock" -eq 1 ]; then\n'
                f'  {shlex.quote(real_mkdir)} "$@"\n'
                "  rc=$?\n"
                f"  echo ready > {shlex.quote(str(mkdir_ready_tmp))}\n"
                f"  mv -f {shlex.quote(str(mkdir_ready_tmp))} {shlex.quote(str(mkdir_ready))}\n"
                "  i=0\n"
                f'  while [ ! -f {shlex.quote(str(mkdir_go))} ] && [ "$i" -lt 250 ]; do\n'
                "    sleep 0.02\n"
                "    i=$((i + 1))\n"
                "  done\n"
                '  exit "$rc"\n'
                "fi\n"
                f'exec {shlex.quote(real_mkdir)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "mkdir").chmod(0o755)

            def _run_sigterm_during_mkdir(
                extra_args: list[str], env_map: dict[str, str], lock_path: Path
            ) -> int:
                mkdir_ready.unlink(missing_ok=True)
                mkdir_go.unlink(missing_ok=True)
                proc = subprocess.Popen(
                    _bash_compat32_argv("-s", "--", *extra_args),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env_map,
                    start_new_session=True,
                )
                try:
                    assert proc.stdin is not None
                    proc.stdin.write(script_text)
                    proc.stdin.close()
                    deadline = time.monotonic() + 10.0
                    while not mkdir_ready.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert mkdir_ready.exists(), f"mkdir stub never reached lock {lock_path}"
                    assert lock_path.is_dir()
                    # Deliver SIGTERM to bash while mkdir is still finishing.
                    os.kill(proc.pid, signal.SIGTERM)
                    mkdir_go_tmp.write_text("go", encoding="utf-8")
                    mkdir_go_tmp.replace(mkdir_go)
                    return proc.wait(timeout=10.0)
                finally:
                    if proc.poll() is None:
                        with contextlib.suppress(OSError):
                            os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait(timeout=5.0)
                    if proc.stdout is not None:
                        proc.stdout.close()
                    if proc.stderr is not None:
                        proc.stderr.close()

            # 4a. Newly created UI lock (both --minimal-ui and --restore-ui) cleaned up on SIGTERM
            for ui_flag, dirname in (
                ("--minimal-ui", "r4_sig_mkdir_min"),
                ("--restore-ui", "r4_sig_mkdir_restore"),
            ):
                sig_dir = tmp_path / dirname
                sig_lock = sig_dir / ".minimal-ui.lock.d"
                env_sig_ui = _controlled_bash_env(bin_dir)
                env_sig_ui["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_sig_ui["SIMBOX_GUEST_STATE_DIR"] = str(sig_dir)
                rc = _run_sigterm_during_mkdir([ui_flag, "--no-sim-tune"], env_sig_ui, sig_lock)
                assert rc == 143
                assert not sig_lock.exists()

            # 4b. Pre-existing UI lock is NOT deleted when mkdir fails and SIGTERM arrives
            pre_ui_dir = tmp_path / "r4_sig_mkdir_pre_ui"
            pre_ui_dir.mkdir()
            pre_ui_lock = pre_ui_dir / ".minimal-ui.lock.d"
            pre_ui_lock.mkdir()
            env_pre_ui = _controlled_bash_env(bin_dir)
            env_pre_ui["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_pre_ui["SIMBOX_GUEST_STATE_DIR"] = str(pre_ui_dir)
            rc_pre_ui = _run_sigterm_during_mkdir(
                ["--minimal-ui", "--no-sim-tune"], env_pre_ui, pre_ui_lock
            )
            assert rc_pre_ui == 143
            assert pre_ui_lock.is_dir()
            pre_ui_lock.rmdir()

            # 4c. Newly created sshd lock cleaned up on SIGTERM; pre-existing sshd lock preserved
            sshd_mode_file.write_text("ok_32", encoding="utf-8")
            sshd_lock = sshd_conf_d / ".99-simbox.lock.d"
            rc_sshd_new = _run_sigterm_during_mkdir(["--no-sim-tune"], env_sshd, sshd_lock)
            assert rc_sshd_new == 143
            assert not sshd_lock.exists()

            sshd_lock.mkdir()
            rc_sshd_pre = _run_sigterm_during_mkdir(["--no-sim-tune"], env_sshd, sshd_lock)
            assert rc_sshd_pre == 143
            assert sshd_lock.is_dir()
            sshd_lock.rmdir()
            (bin_dir / "mkdir").unlink()

            # 5. Nested absent STATE_DIR is created with mode 0700 via umask 077 + plain mkdir
            #    (not chmod / mkdir -m) even under restrictive umask 0400 or umask 022.
            chmod_stub = bin_dir / "chmod"
            chmod_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            chmod_stub.chmod(0o755)
            try:
                (tmp_path / "r4_nested_0400").mkdir()
                for test_umask, subdir in (("022", "r4_nested_022"), ("0400", "r4_nested_0400")):
                    nested_state_dir = tmp_path / subdir / "simbox_state"
                    env_nested = _controlled_bash_env(bin_dir)
                    env_nested["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                    env_nested["SIMBOX_GUEST_STATE_DIR"] = str(nested_state_dir)
                    proc_nested = subprocess.run(
                        _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                        input=f"umask {test_umask}\n{script_text}",
                        capture_output=True,
                        text=True,
                        env=env_nested,
                        timeout=15,
                        check=False,
                    )
                    assert proc_nested.returncode == 0, proc_nested.stderr
                    assert nested_state_dir.is_dir()
                    assert (nested_state_dir.stat().st_mode & 0o777) == 0o700
            finally:
                chmod_stub.unlink(missing_ok=True)

            # 5b. Trailing "/." is normalized (so new dirs still get 0700 and symlinks are caught),
            #     parent names ending in a newline are preserved, and nonexistent paths with
            #     interior or trailing ".." are rejected without creating spurious subdirs.
            nl_parent = tmp_path / "r4_nl_parent\n"
            nl_state_dir = nl_parent / "simbox_state"
            env_nl = _controlled_bash_env(bin_dir)
            env_nl["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_nl["SIMBOX_GUEST_STATE_DIR"] = str(nl_state_dir)
            proc_nl = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=f"umask 022\n{script_text}",
                capture_output=True,
                text=True,
                env=env_nl,
                timeout=15,
                check=False,
            )
            assert proc_nl.returncode == 0, proc_nl.stderr
            assert nl_state_dir.is_dir()
            assert (nl_state_dir.stat().st_mode & 0o777) == 0o700

            dot_state_dir = tmp_path / "r4_trailing_dot_0700"
            env_dot = _controlled_bash_env(bin_dir)
            env_dot["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_dot["SIMBOX_GUEST_STATE_DIR"] = f"{dot_state_dir}/./"
            proc_dot = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=f"umask 022\n{script_text}",
                capture_output=True,
                text=True,
                env=env_dot,
                timeout=15,
                check=False,
            )
            assert proc_dot.returncode == 0, proc_dot.stderr
            assert dot_state_dir.is_dir()
            assert (dot_state_dir.stat().st_mode & 0o777) == 0o700

            sym_target = tmp_path / "r4_sym_target"
            sym_target.mkdir()
            sym_state = tmp_path / "r4_sym_state"
            sym_state.symlink_to(sym_target)
            env_sym_dot = _controlled_bash_env(bin_dir)
            env_sym_dot["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_sym_dot["SIMBOX_GUEST_STATE_DIR"] = f"{sym_state}/."
            proc_sym_dot = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sym_dot,
                timeout=15,
                check=False,
            )
            assert proc_sym_dot.returncode == 0, proc_sym_dot.stderr
            assert "is a symlink or non-directory" in proc_sym_dot.stdout

            for bad_dotdot_root, suffix in (
                (tmp_path / "r4_absent_dotdot", "sub/.."),
                (tmp_path / "r4_interior_dotdot", "state/../state"),
            ):
                env_dotdot = _controlled_bash_env(bin_dir)
                env_dotdot["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_dotdot["SIMBOX_GUEST_STATE_DIR"] = f"{bad_dotdot_root}/{suffix}"
                proc_dotdot = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_dotdot,
                    timeout=15,
                    check=False,
                )
                assert proc_dotdot.returncode == 0, proc_dotdot.stderr
                assert "refusing to create" in proc_dotdot.stdout
                assert not bad_dotdot_root.exists()

            # 6. Auto simulator discovery skips watchOS-only booted devices, while explicit
            #    --sim-udid still targets the requested UDID.
            watch_udid = "11111111-2222-3333-4444-555555555555"
            xcrun_log = tmp_path / "r4_xcrun.log"
            (bin_dir / "xcrun").write_text(
                "#!/bin/sh\n"
                f'echo "xcrun $*" >> {shlex.quote(str(xcrun_log))}\n'
                'if [ "$1" = "simctl" ] && [ "$2" = "list" ]; then\n'
                '  echo "== Devices =="\n'
                '  echo "-- watchOS 26.5 --"\n'
                f'  echo "    Apple Watch Ultra ({watch_udid}) (Booted)"\n'
                "fi\n",
                encoding="utf-8",
            )
            (bin_dir / "xcrun").chmod(0o755)
            env_watch = _controlled_bash_env(bin_dir)
            env_watch["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_watch["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "r4_watch_state")
            proc_watch_auto = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_watch,
                timeout=15,
                check=False,
            )
            assert proc_watch_auto.returncode == 0, proc_watch_auto.stderr
            assert "sim:daemons (no booted iOS Simulator" in proc_watch_auto.stdout
            assert watch_udid not in xcrun_log.read_text(encoding="utf-8")

            xcrun_log.unlink()
            proc_watch_explicit = subprocess.run(
                _bash_compat32_argv("-s", "--", "--sim-udid", watch_udid),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_watch,
                timeout=15,
                check=False,
            )
            assert proc_watch_explicit.returncode == 0, proc_watch_explicit.stderr
            assert f"xcrun simctl spawn {watch_udid} launchctl disable" in xcrun_log.read_text(
                encoding="utf-8"
            )

    def test_bash_compat32_argv_omits_flag_on_stock_bash32(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # _bash_supports_compat32 must isolate from host BASH_ENV and return False on Bash 3.2.
        leaked_marker = tmp_path / "bash_env_leaked"
        poison_env_script = tmp_path / "poison_bash_env.sh"
        poison_env_script.write_text(
            f"echo leaked > {shlex.quote(str(leaked_marker))}\nexit 1\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("BASH_ENV", str(poison_env_script))

        real_bash_wrapper = tmp_path / "real_bash_wrapper.sh"
        real_bash_wrapper.write_text(
            f'#!/bin/sh\nexec {shlex.quote(_bash_executable())} "$@"\n',
            encoding="utf-8",
        )
        real_bash_wrapper.chmod(0o755)
        fake_bash32 = tmp_path / "fake_bash32.sh"
        fake_bash32.write_text(
            '#!/bin/sh\nif [ "$1" = "-O" ] && [ "$2" = "compat32" ]; then exit 2; fi\nexit 0\n',
            encoding="utf-8",
        )
        fake_bash32.chmod(0o755)

        try:
            assert _bash_supports_compat32(str(real_bash_wrapper)) == _bash_supports_compat32(
                _bash_executable()
            )
            assert not leaked_marker.exists()
            assert _bash_supports_compat32(str(fake_bash32)) is False
        finally:
            _bash_supports_compat32.cache_clear()

        monkeypatch.setattr(sys.modules[__name__], "_bash_executable", lambda: "/bin/bash")
        monkeypatch.setattr(sys.modules[__name__], "_bash_supports_compat32", lambda _exe: False)
        assert _bash_compat32_argv("-s", "--", "--restore-ui") == [
            "/bin/bash",
            "-s",
            "--",
            "--restore-ui",
        ]

        monkeypatch.setattr(sys.modules[__name__], "_bash_supports_compat32", lambda _exe: True)
        assert _bash_compat32_argv("-s", "--", "--restore-ui") == [
            "/bin/bash",
            "-O",
            "compat32",
            "-s",
            "--",
            "--restore-ui",
        ]


class TestWave4IphoneDuoTimeoutAndDebloatHardening:
    SAMPLE_DUO_ENUMERATE = """\
Connected Screens:
(1) LCD:
    Screen ID: 1
    Name: LCD
    Unique ID: 768F4CAA-6A88-4016-9D58-0E175AAFB4BE
    Device Name: primary
    Seed: 1
    Screen Type: Integrated
    Pixel Size: {1398, 2034}
    Dot Pitch: 460
    Preferred UI Scale: 3
    Pixel Format: 'BGRA'
    Colorspace: DCI-P3
(3) LCD-1:
    Screen ID: 3
    Name: LCD-1
    Unique ID: E7B67C20-0B27-4507-8572-B4D74D879272
    Device Name: primary-1
    Seed: 3
    Screen Type: Integrated
    Pixel Size: {2007, 2853}
    Dot Pitch: 460
    Preferred UI Scale: 3
    Pixel Format: 'BGRA'
    Colorspace: sRGB
(4) TV Out:
    Screen ID: 4
    Name: TV Out
    Unique ID: 11111111-2222-3333-4444-555555555555
    Device Name: tvout
    Screen Type: TVOut
    Pixel Size: {1920, 1080}
    Preferred UI Scale: 1
    Colorspace: sRGB
(5) CarPlay:
    Screen ID: 5
    Name: CarPlay
    Device Name: carplay
    Screen Type: CarPlay
    Pixel Size: {800, 480}
(6) Scene:
    Screen ID: 6
    Name: Scene
    Device Name: scene
    Screen Type: Scene
    Pixel Size: {0, 0}

Connected Ports:
(9) Ignored Port:
    Screen ID: 9
    Screen Type: Integrated
    Pixel Size: {100, 100}
"""

    def test_parse_simctl_io_displays_and_validate_selector(self) -> None:
        from simbox.iphone import parse_simctl_io_displays, validate_display_selector

        displays = parse_simctl_io_displays(self.SAMPLE_DUO_ENUMERATE)
        assert len(displays) == 5
        cover, inner, tv, carplay, scene = displays
        assert cover.screen_id == "1"
        assert cover.name == "LCD"
        assert cover.device_name == "primary"
        assert cover.screen_type == "Integrated"
        assert (cover.width, cover.height) == (1398, 2034)
        assert cover.scale == 3
        assert cover.colorspace == "DCI-P3"
        assert cover.unique_id == "768F4CAA-6A88-4016-9D58-0E175AAFB4BE"
        assert cover.role == "cover"

        assert inner.screen_id == "3"
        assert inner.name == "LCD-1"
        assert inner.device_name == "primary-1"
        assert (inner.width, inner.height) == (2007, 2853)
        assert inner.colorspace == "sRGB"
        assert inner.role == "inner"

        assert tv.screen_type == "TVOut" and tv.role is None
        assert carplay.screen_type == "CarPlay" and carplay.role is None
        assert scene.screen_type == "Scene" and scene.role is None
        assert parse_simctl_io_displays("") == []

        for good in ("1", "3", "cover", "inner", "internal", "external", "primary-1", "all"):
            assert validate_display_selector(good) == good
        for bad in ("", "-1", "--display=1", "a b", "a;rm", "../etc", "id\x00", "a\nb"):
            with pytest.raises(IphoneBridgeError, match="Invalid display selector"):
                validate_display_selector(bad)

    def test_wrap_guest_timeout_compat32_success_and_kill_on_stall(self, tmp_path: Path) -> None:
        from simbox.iphone import _wrap_guest_timeout

        # Validation rejects invalid inputs.
        with pytest.raises(IphoneBridgeError):
            _wrap_guest_timeout("", 5.0)
        with pytest.raises(IphoneBridgeError):
            _wrap_guest_timeout("echo hi\x00", 5.0)
        for bad_to in (0, -1, True, float("nan"), float("inf"), 10**400):
            with pytest.raises(SshError):
                _wrap_guest_timeout("echo hi", bad_to)  # type: ignore[arg-type]

        # Fast command preserves stdout and exit code cleanly under bash -O compat32.
        wrapped_ok = _wrap_guest_timeout("printf 'hello-duo\\n'", 5.0)
        proc_ok = subprocess.run(
            _bash_compat32_argv("-c", wrapped_ok),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert proc_ok.returncode == 0, proc_ok.stderr
        assert proc_ok.stdout == "hello-duo\n"

        # Non-zero exit code preserved.
        wrapped_rc = _wrap_guest_timeout("exit 7", 5.0)
        proc_rc = subprocess.run(
            _bash_compat32_argv("-c", wrapped_rc),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert proc_rc.returncode == 7

        # Stalled multi-level grandchild ignoring SIGTERM is SIGKILLed promptly (<5s)
        # with unconditional leaf PID verification and returns 124 cleanly.
        pid_file = tmp_path / "stalled.pid"
        q_pid = shlex.quote(str(pid_file))
        q_tmp = shlex.quote(f"{pid_file}.tmp")
        inner_stall = (
            f"trap '' TERM; printf '%s\\n' \"$$\" > {q_tmp} && mv {q_tmp} {q_pid}; exec sleep 30"
        )
        stall_cmd = f"sh -c {shlex.quote(f'sh -c {shlex.quote(inner_stall)}; true')}"
        wrapped_stall = _wrap_guest_timeout(stall_cmd, 1.0)
        t0 = time.monotonic()
        proc_stall = subprocess.run(
            _bash_compat32_argv("-c", wrapped_stall),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        elapsed_stall = time.monotonic() - t0
        assert proc_stall.returncode == 124
        assert "timed out after 1s" in proc_stall.stderr
        assert elapsed_stall < 5.0, f"watchdog hung for {elapsed_stall:.2f}s"
        assert pid_file.exists(), "leaf PID file was never written"
        leaf_pid = int(pid_file.read_text(encoding="utf-8").strip())
        with pytest.raises(ProcessLookupError):
            os.kill(leaf_pid, 0)

        # Multi-level grandchild `sh -c "sh -c 'sleep 8; echo leaked'"` is recursively killed
        # in ~1-3s (NOT 8s!) and never leaks output or holds stdout/stderr FDs open.
        nested_cmd = "sh -c \"sh -c 'sleep 8; echo leaked'\""
        wrapped_nested = _wrap_guest_timeout(nested_cmd, 1.0)
        t1 = time.monotonic()
        proc_nested = subprocess.run(
            _bash_compat32_argv("-c", wrapped_nested),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        elapsed_nested = time.monotonic() - t1
        assert proc_nested.returncode == 124
        assert "leaked" not in proc_nested.stdout
        assert elapsed_nested < 5.0, f"nested grandchild hung for {elapsed_nested:.2f}s"

        # Bad TMPDIR falls back to /tmp and still returns exit 124 on timeout.
        env_bad_tmp = dict(os.environ)
        env_bad_tmp["TMPDIR"] = str(tmp_path / "nonexistent_tmpdir_does_not_exist")
        wrapped_bad_tmp = _wrap_guest_timeout("sleep 8", 1.0)
        t2 = time.monotonic()
        proc_bad_tmp = subprocess.run(
            _bash_compat32_argv("-c", wrapped_bad_tmp),
            capture_output=True,
            text=True,
            env=env_bad_tmp,
            timeout=15,
            check=False,
        )
        elapsed_bad_tmp = time.monotonic() - t2
        assert proc_bad_tmp.returncode == 124
        assert elapsed_bad_tmp < 5.0

    def test_iphone_duo_displays_posture_screenshot_fallback_all_and_open_ui(
        self, tmp_path: Path
    ) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        valid_png = _minimal_valid_png()

        # 1. list_displays & set_display_power (resolving 'inner' -> screen_id '3')
        ssh.run.side_effect = [
            _completed(self.SAMPLE_DUO_ENUMERATE),
            _completed(self.SAMPLE_DUO_ENUMERATE),
            _completed(""),
        ]
        displays = bridge.list_displays(SAMPLE_UDID)
        assert len(displays) == 5
        assert ssh.run.call_args_list[0].kwargs["retry_on_stale_mux"] is True

        msg = bridge.set_display_power(SAMPLE_UDID, "inner", True)
        assert "3" in msg and "on" in msg
        power_cmd = ssh.run.call_args_list[2].args[0]
        assert f"xcrun simctl io {SAMPLE_UDID} screenConfig --display=3 power on" in power_cmd

        with pytest.raises(IphoneBridgeError, match="power must be a boolean"):
            bridge.set_display_power(SAMPLE_UDID, "1", "on")  # type: ignore[arg-type]

        # 2. set_posture ('unfolded' waits for bootstatus, then turns inner ON before cover OFF!)
        ssh.reset_mock()
        ssh.run.side_effect = [
            _completed(""),
            _completed(self.SAMPLE_DUO_ENUMERATE),
            _completed(""),
            _completed(""),
        ]
        with patch("simbox.iphone._sleep") as mock_sleep:
            posture_msg = bridge.set_posture(SAMPLE_UDID, "unfolded")
        assert "unfolded" in posture_msg
        assert f"bootstatus {SAMPLE_UDID} -b" in ssh.run.call_args_list[0].args[0]
        assert "screenConfig --display=3 power on" in ssh.run.call_args_list[2].args[0]
        assert "screenConfig --display=1 power off" in ssh.run.call_args_list[3].args[0]
        mock_sleep.assert_called_once_with(1.0)

        # set_posture rejects invalid posture and single-display simulators.
        with pytest.raises(IphoneBridgeError, match="Invalid posture"):
            bridge.set_posture(SAMPLE_UDID, "half")
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            _completed(""),
            _completed(
                "Connected Screens:\n(1) LCD:\n    Screen ID: 1\n    Screen Type: Integrated\n"
            ),
        ]
        with pytest.raises(IphoneBridgeError, match="does not expose both 'cover' and 'inner'"):
            bridge.set_posture(SAMPLE_UDID, "folded")

        # 3. screenshot multi-display ambiguity fallback retries with cover display ('1').
        ssh.reset_mock()
        shot_calls: list[str] = []

        def fake_stream(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            shot_calls.append(cmd)
            if len(shot_calls) == 1:
                raise SshError(
                    "SSH command failed (exit 22): Cannot choose between 2 displays. "
                    "Specify one with --display"
                )
            dest.write_bytes(valid_png)
            return len(valid_png)

        ssh.run_stdout_to_file.side_effect = fake_stream
        ssh.run.side_effect = [
            _completed(""),  # remote rm cleanup after first failure
            _completed(self.SAMPLE_DUO_ENUMERATE),  # list_displays fallback
        ]
        out_fallback = tmp_path / "duo-auto.png"
        saved_fb = bridge.screenshot(SAMPLE_UDID, out_fallback, timeout=25.0)
        assert saved_fb == out_fallback.resolve()
        assert len(shot_calls) == 2
        assert "--display=" not in shot_calls[0]
        assert "--display=1 " in shot_calls[1]
        assert ssh.run_stdout_to_file.call_args.kwargs["timeout"] == 35.0
        assert "bash -c " in shot_calls[0]
        assert "simbox: guest command timed out" in shot_calls[0]

        # Explicit display does NOT fallback on error.
        ssh.reset_mock(side_effect=True)
        ssh.run_stdout_to_file.side_effect = SshError(
            "Cannot choose between 2 displays. Specify one with --display"
        )
        ssh.run.return_value = _completed("")
        with pytest.raises(SshError, match="Cannot choose between"):
            bridge.screenshot(SAMPLE_UDID, tmp_path / "explicit.png", display="3")

        # 4. screenshot_all captures every Integrated display atomically.
        ssh.reset_mock(side_effect=True)
        ssh.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)
        all_cmds: list[str] = []

        def fake_stream_ok(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            all_cmds.append(cmd)
            dest.write_bytes(valid_png)
            return len(valid_png)

        ssh.run_stdout_to_file.side_effect = fake_stream_ok
        captures = bridge.screenshot_all(SAMPLE_UDID, tmp_path / "duo.png", timeout=30.0)
        assert len(captures) == 2
        assert captures[0][0].role == "cover"
        assert captures[0][1] == (tmp_path / "duo-cover.png").resolve()
        assert captures[1][0].role == "inner"
        assert captures[1][1] == (tmp_path / "duo-inner.png").resolve()
        assert "--display=1 " in all_cmds[0]
        assert "--display=3 " in all_cmds[1]

        # screenshot_all rejects directory output path.
        with pytest.raises(IphoneBridgeError, match="not a directory"):
            bridge.screenshot_all(SAMPLE_UDID, tmp_path)

        # screenshot_all is atomic: 2nd display failure leaves 1st display path absent/untouched
        # and cleans up all staged sibling temp files.
        atomic_dir = tmp_path / "atomic_shots"
        atomic_dir.mkdir()
        existing_cover = atomic_dir / "keep-cover.png"
        existing_cover.write_bytes(b"ORIGINAL-COVER-BYTES")
        ssh.reset_mock(side_effect=True)
        ssh.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)
        fail2_calls = 0

        def fake_stream_fail_second(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            nonlocal fail2_calls
            fail2_calls += 1
            if fail2_calls == 1:
                dest.write_bytes(valid_png)
                return len(valid_png)
            raise SshError("2nd display boom")

        ssh.run_stdout_to_file.side_effect = fake_stream_fail_second
        with pytest.raises(SshError, match="2nd display boom"):
            bridge.screenshot_all(SAMPLE_UDID, atomic_dir / "keep.png", timeout=30.0)
        assert existing_cover.read_bytes() == b"ORIGINAL-COVER-BYTES"
        assert not (atomic_dir / "keep-inner.png").exists()
        assert list(atomic_dir.glob(".simbox-shot-*")) == []

        # Also when 1st target did not exist, 2nd display failure leaves 1st target absent.
        fail2_calls = 0
        with pytest.raises(SshError, match="2nd display boom"):
            bridge.screenshot_all(SAMPLE_UDID, atomic_dir / "fresh.png", timeout=30.0)
        assert not (atomic_dir / "fresh-cover.png").exists()
        assert not (atomic_dir / "fresh-inner.png").exists()
        assert list(atomic_dir.glob(".simbox-shot-*")) == []

        # screenshot_all rejects pre-existing symlink at <stem>-cover.png.
        sym_dir = tmp_path / "sym_shots"
        sym_dir.mkdir()
        victim = tmp_path / "victim.png"
        victim.write_bytes(b"DO-NOT-OVERWRITE")
        (sym_dir / "shot-cover.png").symlink_to(victim)
        ssh.reset_mock(side_effect=True)
        ssh.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)
        with pytest.raises(IphoneBridgeError, match="symlink"):
            bridge.screenshot_all(SAMPLE_UDID, sym_dir / "shot.png", timeout=30.0)
        ssh.run_stdout_to_file.assert_not_called()
        assert victim.read_bytes() == b"DO-NOT-OVERWRITE"

        # screenshot_all rejects pre-existing directory at <stem>-cover.png.
        dir_target = tmp_path / "dir_shots"
        dir_target.mkdir()
        (dir_target / "shot-cover.png").mkdir()
        with pytest.raises(IphoneBridgeError, match="not a directory"):
            bridge.screenshot_all(SAMPLE_UDID, dir_target / "shot.png", timeout=30.0)
        ssh.run_stdout_to_file.assert_not_called()

        # screenshot_all rejects >255-byte derived filename upfront.
        long_stem = "a" * 250
        with pytest.raises(IphoneBridgeError, match="exceeds 255 bytes"):
            bridge.screenshot_all(SAMPLE_UDID, tmp_path / f"{long_stem}.png", timeout=30.0)
        ssh.run_stdout_to_file.assert_not_called()

        # 5. open_ui checks xcode-select DeviceHub.app ahead of hardcoded path,
        # falls back to launchctl asuser, and propagates failure when both fail.
        ssh.reset_mock(side_effect=True)
        ssh.run.return_value = _completed(
            "Opened /Applications/Xcode.app/Contents/Applications/DeviceHub.app\n"
        )
        ui_msg = bridge.open_ui(SAMPLE_UDID)
        assert "DeviceHub.app" in ui_msg
        ui_cmd = ssh.run.call_args.args[0]
        assert ui_cmd.index("DeviceHub.app") < ui_cmd.index("Simulator.app")
        assert ui_cmd.index("$XDP/../Applications/DeviceHub.app") < ui_cmd.index(
            "/Applications/Xcode.app/Contents/Applications/DeviceHub.app"
        )
        assert ui_cmd.index("$XDP/Applications/Simulator.app") < ui_cmd.index(
            "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app"
        )
        assert "launchctl asuser" in ui_cmd
        assert f"-CurrentDeviceUDID {SAMPLE_UDID}" in ui_cmd

        # Execute the exact open_ui guest shell command when BOTH open and launchctl fail:
        # must exit non-zero and NOT print "Opened ...".
        ui_bin = tmp_path / "ui_fail_bin"
        ui_bin.mkdir()
        fake_xcode = tmp_path / "FakeXcode.app" / "Contents"
        (fake_xcode / "Applications" / "DeviceHub.app").mkdir(parents=True)
        (fake_xcode / "Developer").mkdir(parents=True)
        (ui_bin / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(fake_xcode / 'Developer'))}\n",
            encoding="utf-8",
        )
        (ui_bin / "xcode-select").chmod(0o755)
        (ui_bin / "open").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (ui_bin / "open").chmod(0o755)
        (ui_bin / "stat").write_text("#!/bin/sh\nprintf 'simbox\\n'\n", encoding="utf-8")
        (ui_bin / "stat").chmod(0o755)
        (ui_bin / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (ui_bin / "sudo").chmod(0o755)
        (ui_bin / "launchctl").write_text("#!/bin/sh\nexit 42\n", encoding="utf-8")
        (ui_bin / "launchctl").chmod(0o755)
        ui_fail_proc = subprocess.run(
            _bash_compat32_argv("-c", ui_cmd),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(ui_bin),
            timeout=10,
            check=False,
        )
        assert ui_fail_proc.returncode == 42
        assert "Opened" not in ui_fail_proc.stdout

        # And when SSH surfaces that non-zero exit as SshError, open_ui() propagates it.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = SshError("SSH command failed (exit 42)")
        with pytest.raises(SshError, match="exit 42"):
            bridge.open_ui(SAMPLE_UDID)

    def test_debloat_script_wave4_timeout_macos27_daemons_and_conditional_audiomxd(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

        def _make_stub_env(
            case_name: str,
            *,
            xcrun_body: str,
            sp_body: str | None,
            timeout_secs: str = "1",
        ) -> tuple[dict[str, str], Path]:
            bin_dir = tmp_path / f"bin_{case_name}"
            bin_dir.mkdir(parents=True)
            call_log = tmp_path / f"calls_{case_name}.log"
            call_log.write_text("", encoding="utf-8")

            for tool in ("mdutil", "defaults", "pmset", "sysctl", "launchctl", "sudo"):
                stub = bin_dir / tool
                if tool == "sudo":
                    stub.write_text(
                        f'#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\n'
                        f'if [ "$1" = "true" ]; then exit 0; fi\n'
                        f'echo "sudo $*" >> {shlex.quote(str(call_log))}\n'
                        f'exec "$@"\n',
                        encoding="utf-8",
                    )
                elif tool == "sysctl":
                    stub.write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
                else:
                    stub.write_text(
                        f'#!/bin/sh\necho "{tool} $*" >> {shlex.quote(str(call_log))}\nexit 0\n',
                        encoding="utf-8",
                    )
                stub.chmod(0o755)

            xcrun_stub = bin_dir / "xcrun"
            xcrun_stub.write_text(xcrun_body, encoding="utf-8")
            xcrun_stub.chmod(0o755)

            if sp_body is not None:
                sp_stub = bin_dir / "system_profiler"
                sp_stub.write_text(sp_body, encoding="utf-8")
                sp_stub.chmod(0o755)

            env = _controlled_bash_env(bin_dir)
            env["SIMBOX_SIMCTL_TIMEOUT_SECS"] = timeout_secs
            env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / f"etc_ssh_{case_name}")
            env["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / f"state_{case_name}")
            return env, call_log

        # Case 1: Hung `xcrun simctl list devices booted` times out cleanly (never hangs)
        # AND headless VM (zero audio devices) disables audiomxd + new macOS 27 daemons.
        env_headless, log_headless = _make_stub_env(
            "headless_timeout",
            xcrun_body="#!/bin/sh\nsleep 30\n",
            sp_body="#!/bin/sh\nprintf 'Audio:\\n\\n    Devices:\\n'\nexit 0\n",
            timeout_secs="1",
        )
        proc1 = subprocess.run(
            _bash_compat32_argv("-s", "--"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_headless,
            timeout=15,
            check=False,
        )
        assert proc1.returncode == 0, proc1.stderr
        assert "sim:daemons (simctl list devices booted timed out)" in proc1.stdout
        calls1 = log_headless.read_text(encoding="utf-8")
        calls1_lines = calls1.splitlines()
        cur_uid = os.getuid()
        for svc in (
            "com.apple.spotlightknowledged",
            "com.apple.visualintelligenced",
            "com.apple.tipsd",
            "com.apple.ap.adprivacyd",
            "com.apple.corespeechd",
            "com.apple.intelligenceplatformd",
            "com.apple.financed",
        ):
            assert f"launchctl disable user/{cur_uid}/{svc}" in calls1_lines
        for sys_svc in (
            "com.apple.SubmitDiagInfo",
            "com.apple.corespeechd_system",
            "com.apple.modelcatalogd",
            "com.apple.triald.system",
            "com.apple.audiomxd",
        ):
            assert f"launchctl disable system/{sys_svc}" in calls1_lines
        assert "  + macos:disable:com.apple.audiomxd" in proc1.stdout

        # Case 2: Audio hardware present -> audiomxd MUST stay 100% untouched!
        env_audio, log_audio = _make_stub_env(
            "audio_present",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body=(
                "#!/bin/sh\n"
                "printf 'Audio:\\n    Devices:\\n        Apple Virtual Sound Device:\\n"
                "            Output Channels: 2\\n            Transport: Virtual\\n'\n"
                "exit 0\n"
            ),
            timeout_secs="1",
        )
        proc2 = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_audio,
            timeout=15,
            check=False,
        )
        assert proc2.returncode == 0, proc2.stderr
        assert "com.apple.audiomxd" not in log_audio.read_text(encoding="utf-8")
        assert "audiomxd" not in proc2.stdout

        # Case 3: system_profiler fails -> fail closed, audiomxd untouched!
        env_sp_fail, log_sp_fail = _make_stub_env(
            "sp_fail",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body="#!/bin/sh\nexit 1\n",
            timeout_secs="1",
        )
        proc3 = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_sp_fail,
            timeout=15,
            check=False,
        )
        assert proc3.returncode == 0, proc3.stderr
        assert "com.apple.audiomxd" not in log_sp_fail.read_text(encoding="utf-8")

        # Case 3b: Non-English localized system_profiler output -> fail closed, audiomxd untouched!
        env_sp_l10n, log_sp_l10n = _make_stub_env(
            "sp_l10n",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body="#!/bin/sh\nprintf 'Audio:\\n\\n    Geräte:\\n'\nexit 0\n",
            timeout_secs="1",
        )
        proc3b = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_sp_l10n,
            timeout=15,
            check=False,
        )
        assert proc3b.returncode == 0, proc3b.stderr
        assert "com.apple.audiomxd" not in log_sp_l10n.read_text(encoding="utf-8")

        # Case 3c: Minimal audio device entry without English fields -> fail closed!
        env_sp_min, log_sp_min = _make_stub_env(
            "sp_minimal_dev",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body=(
                "#!/bin/sh\n"
                "printf 'Audio:\\n\\n    Devices:\\n\\n        VirtIO Sound:\\n'\n"
                "exit 0\n"
            ),
            timeout_secs="1",
        )
        proc3c = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_sp_min,
            timeout=15,
            check=False,
        )
        assert proc3c.returncode == 0, proc3c.stderr
        assert "com.apple.audiomxd" not in log_sp_min.read_text(encoding="utf-8")

        # Case 3d: Warning/extra line alongside Audio:/Devices: -> fail closed!
        env_sp_warn, log_sp_warn = _make_stub_env(
            "sp_warn",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body=(
                "#!/bin/sh\n"
                "printf 'Warning: audio service busy\\nAudio:\\n\\n    Devices:\\n'\n"
                "exit 0\n"
            ),
            timeout_secs="1",
        )
        proc3d = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_sp_warn,
            timeout=15,
            check=False,
        )
        assert proc3d.returncode == 0, proc3d.stderr
        assert "com.apple.audiomxd" not in log_sp_warn.read_text(encoding="utf-8")

        # Case 4: Hung `xcrun simctl spawn` on one daemon reports `(timed out)` cleanly.
        env_spawn_to, _ = _make_stub_env(
            "spawn_timeout",
            xcrun_body=(
                "#!/bin/sh\n"
                'if [ "$2" = "spawn" ] && [ "$6" = "user/foreground/com.apple.mediaanalysisd" ]; '
                "then sleep 30; fi\nexit 0\n"
            ),
            sp_body=None,
            timeout_secs="1",
        )
        proc4 = subprocess.run(
            _bash_compat32_argv("-s", "--", "--sim-udid", SAMPLE_UDID),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_spawn_to,
            timeout=20,
            check=False,
        )
        assert proc4.returncode == 0, proc4.stderr
        assert f"sim:{SAMPLE_UDID}:com.apple.mediaanalysisd (timed out)" in proc4.stdout
        assert f"sim:{SAMPLE_UDID}:com.apple.photoanalysisd" in proc4.stdout

        # Case 5: Multi-level grandchild `sh -c "sh -c 'sleep 8; echo leaked'"` under
        # debloat-macos.sh run_with_timeout + bad TMPDIR returns 124 in ~1-3s (NOT 8s!).
        env_nested, _ = _make_stub_env(
            "nested_grandchild",
            xcrun_body="#!/bin/sh\nsh -c 'sh -c \"sleep 8; echo leaked\"'\n",
            sp_body=None,
            timeout_secs="1",
        )
        env_nested["TMPDIR"] = str(tmp_path / "nonexistent_debloat_tmpdir")
        t_nested = time.monotonic()
        proc5 = subprocess.run(
            _bash_compat32_argv("-s", "--"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_nested,
            timeout=15,
            check=False,
        )
        elapsed_debloat_nested = time.monotonic() - t_nested
        assert proc5.returncode == 0, proc5.stderr
        assert "sim:daemons (simctl list devices booted timed out)" in proc5.stdout
        assert "leaked" not in proc5.stdout
        assert elapsed_debloat_nested < 5.0, (
            f"debloat-macos.sh nested grandchild hung for {elapsed_debloat_nested:.2f}s"
        )

        # Case 6: SIGTERM during debloat-macos.sh `xcrun simctl list` exits promptly and
        # leaks ZERO `.simbox-to.*` temp files!
        sig_tmpdir = tmp_path / "sig_tmpdir"
        sig_tmpdir.mkdir()
        ready_file = tmp_path / "simctl_ready"
        q_ready = shlex.quote(str(ready_file))
        q_ready_tmp = shlex.quote(f"{ready_file}.tmp")
        env_sig, _ = _make_stub_env(
            "sigterm_cleanup",
            xcrun_body=(
                f"#!/bin/sh\n"
                f"printf 'ready\\n' > {q_ready_tmp} && mv {q_ready_tmp} {q_ready}\n"
                f"sleep 30\n"
            ),
            sp_body=None,
            timeout_secs="30",
        )
        env_sig["TMPDIR"] = str(sig_tmpdir)
        proc_sig = subprocess.Popen(
            _bash_compat32_argv("-s", "--"),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env_sig,
        )
        try:
            assert proc_sig.stdin is not None
            proc_sig.stdin.write(script_text)
            proc_sig.stdin.close()
            proc_sig.stdin = None
            deadline_ready = time.monotonic() + 10.0
            while not ready_file.exists() and time.monotonic() < deadline_ready:
                assert proc_sig.poll() is None, "debloat script exited before simctl ready"
                time.sleep(0.05)
            assert ready_file.exists(), "xcrun stub never signaled readiness"
            t_sig = time.monotonic()
            proc_sig.send_signal(signal.SIGTERM)
            _out_sig, _err_sig = proc_sig.communicate(timeout=10)
            elapsed_sig = time.monotonic() - t_sig
            assert proc_sig.returncode in (143, -signal.SIGTERM)
            assert elapsed_sig < 5.0, f"SIGTERM cleanup took {elapsed_sig:.2f}s"
            assert list(sig_tmpdir.glob(".simbox-to.*")) == []
        finally:
            if proc_sig.poll() is None:
                proc_sig.kill()
                proc_sig.wait(timeout=5)

    def test_wave4_round2_indented_enumerate_redos_and_expanduser_error_translation(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import (
            _AMBIGUITY_DISPLAY_LIST_RE,
            _SCREEN_HEADER_RE,
            _SCREEN_KV_RE,
            _wrap_guest_timeout,
            parse_simctl_io_displays,
        )

        # 1. Exact real-world Xcode 27.2 indented `simctl io <duo> enumerate` output
        #    (Connected Screens: and (1) LCD: indented under DisplayAdapter port, followed by Port:)
        live_indented = """Port:
    UUID: 7F77F3E9-3A94-4E09-9DAF-BCCA2F074F84
    Class: DisplayAdapter
    Port Identifier: com.apple.framebuffer.server
    Power state: On
    Creatable Screen Properties:
    Connected Screens:
    (1) LCD:
        Screen ID: 1
        Name: LCD
        Unique ID: 768F4CAA-6A88-4016-9D58-0E175AAFB4BE
        Device Name: primary
        Seed: 1
        Screen Type: Integrated
        Pixel Size: {1398, 2034}
        Preferred UI Scale: 3
        Colorspace: DCI-P3
    (2) TVOut:
        Screen ID: 2
        Name: TVOut
        Device Name: external-0
        Screen Type: TVOut
        Pixel Size: {720, 480}
        Preferred UI Scale: 1
        Colorspace: sRGB
    (3) LCD-1:
        Screen ID: 3
        Name: LCD-1
        Unique ID: E7B67C20-0B27-4507-8572-B4D74D879272
        Device Name: primary-1
        Seed: 3
        Screen Type: Integrated
        Pixel Size: {2007, 2853}
        Preferred UI Scale: 3
        Colorspace: sRGB

Port:
    UUID: EB01D354-A913-4025-A782-4CA730E171CB
    Class: Accelerator
    Port Identifier: com.apple.accelerator.metal
    Power state: On
"""
        parsed_live = parse_simctl_io_displays(live_indented)
        assert len(parsed_live) == 3
        assert parsed_live[0].screen_id == "1"
        assert parsed_live[0].role == "cover"
        assert (parsed_live[0].width, parsed_live[0].height) == (1398, 2034)
        assert parsed_live[1].screen_type == "TVOut"
        assert parsed_live[1].role is None
        assert parsed_live[2].screen_id == "3"
        assert parsed_live[2].role == "inner"
        assert (parsed_live[2].width, parsed_live[2].height) == (2007, 2853)

        # 2. Quadratic ReDoS immunity on 256 KiB space runs without ':'
        spaces_256k = " " * (256 * 1024)
        t0 = time.monotonic()
        assert _SCREEN_HEADER_RE.match("(1)" + spaces_256k) is None
        assert _SCREEN_KV_RE.match(spaces_256k) is None
        assert _AMBIGUITY_DISPLAY_LIST_RE.search("displays:" + spaces_256k) is None
        assert (
            parse_simctl_io_displays(
                "    Connected Screens:\n    (1)" + spaces_256k + "\n    " + spaces_256k + "\n"
            )
            == []
        )
        assert (time.monotonic() - t0) < 0.2

        # 3. RuntimeError from Path.expanduser() on ~nonexistent_user translates
        #    to IphoneBridgeError.
        bridge = IphoneBridge(GuestSshClient(SshConfig(port=2222, user="simbox")))
        bad_user_path = Path("~simbox_nonexistent_user_xyz_999999/shot.png")
        with pytest.raises(IphoneBridgeError, match="Failed to prepare screenshot output"):
            bridge.screenshot("booted", bad_user_path)
        with pytest.raises(IphoneBridgeError, match="Failed to resolve screenshot output"):
            bridge.screenshot_all("booted", bad_user_path)

        # 4. screenshot_all rejects a symlink at the supplied base path without redirecting
        #    derived files into the symlink target's directory.
        archive_dir = tmp_path / "archive_r1"
        archive_dir.mkdir()
        archive_target = archive_dir / "old.png"
        archive_target.write_bytes(b"ARCHIVE")
        shots_dir = tmp_path / "shots_r1"
        shots_dir.mkdir()
        base_link = shots_dir / "duo.png"
        base_link.symlink_to(archive_target)
        with pytest.raises(IphoneBridgeError, match="Refusing symlinked screenshot output path"):
            bridge.screenshot_all("booted", base_link)
        assert not (archive_dir / "old-cover.png").exists()
        assert not (archive_dir / "old-inner.png").exists()

        # 5. screenshot_all rolls back already-replaced destinations when the 2nd os.replace fails
        #    (restoring prior cover file AND unlinking a newly created cover file).
        rb_dir = tmp_path / "rollback_r1"
        rb_dir.mkdir()
        valid_png = _minimal_valid_png()
        prior_cover = rb_dir / "duo-cover.png"
        prior_cover.write_bytes(b"PRIOR-COVER-DATA")
        prior_inner = rb_dir / "duo-inner.png"
        prior_inner.write_bytes(b"PRIOR-INNER-DATA")

        ssh_rb = MagicMock(spec=GuestSshClient)
        ssh_rb.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)

        def fake_stream_rb(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            dest.write_bytes(valid_png)
            return len(valid_png)

        ssh_rb.run_stdout_to_file.side_effect = fake_stream_rb
        bridge_rb = IphoneBridge(ssh_rb)

        real_replace = os.replace

        def fail_on_inner_replace(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            assert kwargs.get("src_dir_fd") is not None
            assert kwargs.get("dst_dir_fd") is not None
            if Path(dst).name == prior_inner.name and Path(src).name.startswith(".simbox-shot-"):
                raise OSError("simulated EISDIR on second replace")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=fail_on_inner_replace),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, rb_dir / "duo.png")
        assert prior_cover.read_bytes() == b"PRIOR-COVER-DATA"
        assert prior_inner.read_bytes() == b"PRIOR-INNER-DATA"
        assert list(rb_dir.glob(".simbox-*")) == []

        # When neither destination existed beforehand, 2nd replace failure unlinks the 1st file.
        prior_cover.unlink()
        prior_inner.unlink()
        with (
            patch("simbox.iphone.os.replace", side_effect=fail_on_inner_replace),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, rb_dir / "duo.png")
        assert not prior_cover.exists()
        assert not prior_inner.exists()
        assert list(rb_dir.glob(".simbox-*")) == []

        # 6. _wrap_guest_timeout refuses to start the guest command when both TMPDIR and /tmp
        #    mktemp calls fail (exits 125 without running inner command).
        no_mktemp_bin = tmp_path / "no_mktemp_bin"
        no_mktemp_bin.mkdir()
        fake_mktemp = no_mktemp_bin / "mktemp"
        fake_mktemp.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fake_mktemp.chmod(0o755)
        marker_should_not_exist = tmp_path / "should_not_run.txt"
        wrapped_fail = _wrap_guest_timeout(
            f"printf ran > {shlex.quote(str(marker_should_not_exist))}",
            5.0,
        )
        res_mktemp_fail = subprocess.run(
            ["/bin/sh", "-c", wrapped_fail],
            capture_output=True,
            text=True,
            env={
                "PATH": f"{no_mktemp_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(tmp_path / "missing_tmpdir"),
            },
            timeout=10.0,
        )
        assert res_mktemp_fail.returncode == 125
        assert "failed to create guest watchdog marker" in res_mktemp_fail.stderr
        assert not marker_should_not_exist.exists()

        # 7. screenshot_all keeps staging, validation, publication, rollback, and cleanup anchored
        #    to the opened directory fd when the output directory path is swapped for a symlink
        #    mid-run, restoring pre-existing screenshots on verification failure while keeping
        #    the symlink target completely untouched.
        anchor_root = tmp_path / "anchor_r2"
        anchor_root.mkdir()
        shots_orig = anchor_root / "shots"
        shots_orig.mkdir()
        (shots_orig / "duo-cover.png").write_bytes(b"PRE-SWAP-COVER")
        (shots_orig / "duo-inner.png").write_bytes(b"PRE-SWAP-INNER")
        shots_moved = anchor_root / "shots_moved"
        evil_dir = anchor_root / "evil_target"
        evil_dir.mkdir()
        real_ssh = GuestSshClient(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_r2",
                multiplex=False,
            )
        )
        py_emit_png = (
            "import base64, sys; "
            f"sys.stdout.buffer.write(base64.b64decode({base64.b64encode(valid_png).decode()!r}))"
        )
        swap_count = 0

        def fake_build_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            nonlocal swap_count
            swap_count += 1
            if swap_count == 1 and shots_orig.exists() and not shots_orig.is_symlink():
                shots_orig.rename(shots_moved)
                shots_orig.symlink_to(evil_dir)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(real_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(real_ssh, "build_ssh_argv", side_effect=fake_build_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            bridge_anchor = IphoneBridge(real_ssh)
            bridge_anchor.screenshot_all(SAMPLE_UDID, shots_orig / "duo.png")
        assert (shots_moved / "duo-cover.png").read_bytes() == b"PRE-SWAP-COVER"
        assert (shots_moved / "duo-inner.png").read_bytes() == b"PRE-SWAP-INNER"
        assert list(shots_moved.glob(".simbox-*")) == []
        assert list(evil_dir.iterdir()) == []

        # 8. If a directory appears at duo-inner.png right before os.replace(), it is NOT moved
        #    into a backup; publication fails with EISDIR and duo-cover.png is rolled back.
        dir_race = tmp_path / "dir_race_r2"
        dir_race.mkdir()
        race_cover = dir_race / "duo-cover.png"
        race_cover.write_bytes(b"ORIG-COVER-RACE")
        race_inner = dir_race / "duo-inner.png"

        def inject_dir_before_inner_replace(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            if Path(dst).name == race_inner.name and Path(src).name.startswith(".simbox-shot-"):
                race_inner.mkdir(exist_ok=True)
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=inject_dir_before_inner_replace),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, dir_race / "duo.png")
        assert race_inner.is_dir()
        assert race_cover.read_bytes() == b"ORIG-COVER-RACE"
        assert list(dir_race.glob(".simbox-*")) == []

        # 9. KeyboardInterrupt immediately after os.replace() (before confirmed=True) rolls back
        #    both pre-existing destinations and fresh destinations using inode reconciliation.
        ki_dir = tmp_path / "ki_rollback_r2"
        ki_dir.mkdir()
        ki_cover = ki_dir / "duo-cover.png"
        ki_cover.write_bytes(b"KI-PRIOR-COVER")
        ki_inner = ki_dir / "duo-inner.png"
        ki_inner.write_bytes(b"KI-PRIOR-INNER")

        def interrupt_after_inner_replace(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == ki_inner.name and Path(src).name.startswith(".simbox-shot-"):
                raise KeyboardInterrupt("simulated Ctrl-C after kernel rename")

        with (
            patch("simbox.iphone.os.replace", side_effect=interrupt_after_inner_replace),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, ki_dir / "duo.png")
        assert ki_cover.read_bytes() == b"KI-PRIOR-COVER"
        assert ki_inner.read_bytes() == b"KI-PRIOR-INNER"
        assert list(ki_dir.glob(".simbox-*")) == []

        # Fresh destinations interrupted right after 2nd kernel rename are both unlinked.
        ki_cover.unlink()
        ki_inner.unlink()
        with (
            patch("simbox.iphone.os.replace", side_effect=interrupt_after_inner_replace),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, ki_dir / "duo.png")
        assert not ki_cover.exists()
        assert not ki_inner.exists()
        assert list(ki_dir.glob(".simbox-*")) == []

        # 10. If backup restoration itself fails during rollback, the backup file is preserved
        #     on disk and surfaced in IphoneBridgeError.
        pres_dir = tmp_path / "preserve_bak_r2"
        pres_dir.mkdir()
        pres_cover = pres_dir / "duo-cover.png"
        pres_cover.write_bytes(b"PRESERVE-COVER")
        pres_inner = pres_dir / "duo-inner.png"
        pres_inner.write_bytes(b"PRESERVE-INNER")

        def fail_inner_and_restore(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            src_name = Path(src).name
            dst_name = Path(dst).name
            if dst_name == pres_inner.name and src_name.startswith(".simbox-shot-"):
                raise OSError("simulated second replace failure")
            if dst_name == pres_cover.name and src_name.startswith(".simbox-bak-"):
                raise OSError("simulated restore failure")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=fail_inner_and_restore),
            pytest.raises(IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, pres_dir / "duo.png")
        preserved_baks = list(pres_dir.glob(".simbox-bak-*"))
        assert len(preserved_baks) == 1
        assert preserved_baks[0].read_bytes() == b"PRESERVE-COVER"
        assert pres_inner.read_bytes() == b"PRESERVE-INNER"

        # 11. _backup_regular_file_in_dir copy fallback (when os.link raises EPERM) restores
        #     original bytes & permissions on rollback, and enforces MAX_PNG_FILE_BYTES cap.
        copy_dir = tmp_path / "copy_fallback_r2"
        copy_dir.mkdir()
        copy_cover = copy_dir / "duo-cover.png"
        copy_cover.write_bytes(b"COPY-FALLBACK-COVER-BYTES")
        copy_cover.chmod(0o640)
        copy_inner = copy_dir / "duo-inner.png"
        copy_inner.write_bytes(b"COPY-FALLBACK-INNER-BYTES")

        def fail_link_eperm(*_args: object, **_kwargs: object) -> None:
            raise PermissionError(errno.EPERM, "hardlinks disallowed")

        with (
            patch("simbox.iphone.os.link", side_effect=fail_link_eperm),
            patch("simbox.iphone.os.replace", side_effect=fail_on_inner_replace),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, copy_dir / "duo.png")
        assert copy_cover.read_bytes() == b"COPY-FALLBACK-COVER-BYTES"
        assert stat.S_IMODE(copy_cover.stat().st_mode) == 0o640
        assert copy_inner.read_bytes() == b"COPY-FALLBACK-INNER-BYTES"
        assert list(copy_dir.glob(".simbox-*")) == []

        with (
            patch("simbox.iphone.os.link", side_effect=fail_link_eperm),
            patch("simbox.iphone.MAX_PNG_FILE_BYTES", 8),
            pytest.raises(IphoneBridgeError, match="exceeds backup size limit"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, copy_dir / "duo.png")
        assert copy_cover.read_bytes() == b"COPY-FALLBACK-COVER-BYTES"
        assert list(copy_dir.glob(".simbox-*")) == []

        # 12. screenshot() (single display) stays anchored to dir_fd across mid-run directory
        #     swap, rolls back pre-existing output on directory move, and rejects bad targets.
        single_root = tmp_path / "single_anchor_r2"
        single_root.mkdir()
        single_orig = single_root / "shots"
        single_orig.mkdir()
        (single_orig / "one.png").write_bytes(b"PRE-SWAP-ONE")
        single_moved = single_root / "shots_moved"
        single_evil = single_root / "evil"
        single_evil.mkdir()
        real_ssh_single = GuestSshClient(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_single_r2",
                multiplex=False,
            )
        )

        def swap_on_single_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if single_orig.exists() and not single_orig.is_symlink():
                single_orig.rename(single_moved)
                single_orig.symlink_to(single_evil)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(real_ssh_single, "build_ssh_argv", side_effect=swap_on_single_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            bridge_single = IphoneBridge(real_ssh_single)
            bridge_single.screenshot(SAMPLE_UDID, single_orig / "one.png")
        assert (single_moved / "one.png").read_bytes() == b"PRE-SWAP-ONE"
        assert list(single_moved.glob(".simbox-*")) == []
        assert list(single_evil.iterdir()) == []

        bad_targets_dir = tmp_path / "single_bad_targets_r2"
        bad_targets_dir.mkdir()
        single_link = bad_targets_dir / "link.png"
        single_link.symlink_to(bad_targets_dir / "missing.png")
        single_dir_target = bad_targets_dir / "dir.png"
        single_dir_target.mkdir()
        single_fifo = bad_targets_dir / "pipe.png"
        os.mkfifo(single_fifo)
        with pytest.raises(IphoneBridgeError, match="Refusing symlinked screenshot output path"):
            bridge_rb.screenshot(SAMPLE_UDID, single_link)
        with pytest.raises(IphoneBridgeError, match="must be a file path, not a directory"):
            bridge_rb.screenshot(SAMPLE_UDID, single_dir_target)
        with pytest.raises(IphoneBridgeError, match="must be a regular file"):
            bridge_rb.screenshot(SAMPLE_UDID, single_fifo)

        # 13. _open_dir_anchored traverses execute-only (0o111) ancestors on Linux and
        #     screenshot_all rejects a symlink swapped onto resolved_parent during list_displays().
        from simbox.iphone import _open_dir_anchored

        if hasattr(os, "O_PATH"):
            exec_only = tmp_path / "exec_only_r2"
            exec_leaf = exec_only / "leaf"
            exec_leaf.mkdir(parents=True)
            exec_only.chmod(0o111)
            try:
                anchored_fd = _open_dir_anchored(exec_leaf, create=False, resolve=False)
                os.close(anchored_fd)
            finally:
                exec_only.chmod(0o755)

        toctou_root = tmp_path / "toctou_r2"
        toctou_root.mkdir()
        toctou_shots = toctou_root / "shots"
        toctou_shots.mkdir()
        toctou_moved = toctou_root / "shots_moved"
        toctou_evil = toctou_root / "evil"
        toctou_evil.mkdir()
        ssh_toctou = MagicMock(spec=GuestSshClient)

        def swap_during_list_displays(*_args: object, **_kwargs: object) -> object:
            if toctou_shots.exists() and not toctou_shots.is_symlink():
                toctou_shots.rename(toctou_moved)
                toctou_shots.symlink_to(toctou_evil)
            return _completed(self.SAMPLE_DUO_ENUMERATE)

        ssh_toctou.run.side_effect = swap_during_list_displays
        bridge_toctou = IphoneBridge(ssh_toctou)
        with pytest.raises(IphoneBridgeError, match="Failed to prepare screenshot output"):
            bridge_toctou.screenshot_all(SAMPLE_UDID, toctou_shots / "duo.png")
        ssh_toctou.run_stdout_to_file.assert_not_called()
        assert list(toctou_evil.iterdir()) == []

        # 14. Fail-closed backup preservation:
        #     (a) A second KeyboardInterrupt mid-rollback leaves earlier backups intact on disk.
        ki2_dir = tmp_path / "ki2_preserve_r2"
        ki2_dir.mkdir()
        ki2_cover = ki2_dir / "duo-cover.png"
        ki2_cover.write_bytes(b"KI2-COVER-DATA")
        ki2_inner = ki2_dir / "duo-inner.png"
        ki2_inner.write_bytes(b"KI2-INNER-DATA")

        def fail_inner_and_interrupt_rollback(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            src_name = Path(src).name
            dst_name = Path(dst).name
            if dst_name == ki2_inner.name and src_name.startswith(".simbox-shot-"):
                raise OSError("simulated 2nd replace fail")
            if dst_name == ki2_cover.name and src_name.startswith(".simbox-bak-"):
                raise KeyboardInterrupt("simulated 2nd Ctrl-C during rollback")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=fail_inner_and_interrupt_rollback),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, ki2_dir / "duo.png")
        ki2_baks = list(ki2_dir.glob(".simbox-bak-*"))
        assert len(ki2_baks) == 1
        assert ki2_baks[0].read_bytes() == b"KI2-COVER-DATA"

        #     (b) Non-ENOENT OSError from os.lstat during unconfirmed rollback preserves backup.
        eio_dir = tmp_path / "eio_lstat_r2"
        eio_dir.mkdir()
        eio_cover = eio_dir / "duo-cover.png"
        eio_cover.write_bytes(b"EIO-COVER")
        eio_inner = eio_dir / "duo-inner.png"
        eio_inner.write_bytes(b"EIO-INNER")
        real_lstat = os.lstat
        inner_replace_failed = False

        def fail_inner_then_mark(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            nonlocal inner_replace_failed
            if Path(dst).name == eio_inner.name and Path(src).name.startswith(".simbox-shot-"):
                inner_replace_failed = True
                raise OSError("simulated 2nd replace error")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        def fail_lstat_on_rollback(
            path: str | os.PathLike[str],
            *,
            dir_fd: int | None = None,
        ) -> os.stat_result:
            if inner_replace_failed and Path(path).name == eio_inner.name:
                raise OSError(errno.EIO, "simulated EIO on rollback lstat")
            if dir_fd is not None:
                return real_lstat(path, dir_fd=dir_fd)
            return real_lstat(path)

        with (
            patch("simbox.iphone.os.replace", side_effect=fail_inner_then_mark),
            patch("simbox.iphone.os.lstat", side_effect=fail_lstat_on_rollback),
            pytest.raises(IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, eio_dir / "duo.png")
        eio_baks = list(eio_dir.glob(".simbox-bak-*"))
        assert len(eio_baks) == 1
        assert eio_baks[0].read_bytes() == b"EIO-INNER"
        assert eio_cover.read_bytes() == b"EIO-COVER"

        # 15. fchmod failure during copy-fallback backup propagates before publication starts,
        #     cleaning up the incomplete backup and leaving destinations untouched.
        fchmod_dir = tmp_path / "fchmod_fail_r3"
        fchmod_dir.mkdir()
        fchmod_cover = fchmod_dir / "duo-cover.png"
        fchmod_cover.write_bytes(b"FCHMOD-COVER")
        fchmod_cover.chmod(0o640)
        with (
            patch("simbox.iphone.os.link", side_effect=fail_link_eperm),
            patch("simbox.iphone.os.fchmod", side_effect=PermissionError(errno.EPERM, "no chmod")),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, fchmod_dir / "duo.png")
        assert fchmod_cover.read_bytes() == b"FCHMOD-COVER"
        assert stat.S_IMODE(fchmod_cover.stat().st_mode) == 0o640
        assert list(fchmod_dir.glob(".simbox-*")) == []

        # 16. A GuestSshClient subclass inheriting native streaming uses run_stdout_to_dir_fd
        #     (never run_stdout_to_file) across multi-display screenshot_all() even after display 1
        #     swaps the output directory to a symlink; non-subclass doubles & input validation also
        #     hold strictly.
        from types import SimpleNamespace

        dir_fd_calls: list[str] = []
        file_calls: list[str] = []

        class _SubclassSsh(GuestSshClient):
            def run_stdout_to_dir_fd(
                self,
                remote_cmd: str,
                dir_fd: int,
                dest_name: str,
                *,
                display_path: Path,
                max_bytes: int,
                timeout: float = 60.0,
            ) -> int:
                dir_fd_calls.append(dest_name)
                return super().run_stdout_to_dir_fd(
                    remote_cmd,
                    dir_fd,
                    dest_name,
                    display_path=display_path,
                    max_bytes=max_bytes,
                    timeout=timeout,
                )

        sub_root = tmp_path / "subclass_anchor_r3"
        sub_root.mkdir()
        sub_orig = sub_root / "shots"
        sub_orig.mkdir()
        sub_moved = sub_root / "shots_moved"
        sub_evil = sub_root / "evil"
        sub_evil.mkdir()
        sub_ssh = _SubclassSsh(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_sub_r3",
                multiplex=False,
            )
        )

        # Also test a plain subclass that overrides NEITHER streaming method.
        class _PureSubclassSsh(GuestSshClient):
            pass

        pure_sub = _PureSubclassSsh(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_pure_r3",
                multiplex=False,
            )
        )
        pure_orig = sub_root / "pure_shots"
        pure_orig.mkdir()
        pure_moved = sub_root / "pure_moved"
        pure_evil = sub_root / "pure_evil"
        pure_evil.mkdir()

        def swap_on_pure_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if pure_orig.exists() and not pure_orig.is_symlink():
                pure_orig.rename(pure_moved)
                pure_orig.symlink_to(pure_evil)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(pure_sub, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(pure_sub, "build_ssh_argv", side_effect=swap_on_pure_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            IphoneBridge(pure_sub).screenshot_all(SAMPLE_UDID, pure_orig / "duo.png")
        assert list(pure_moved.iterdir()) == []
        assert list(pure_evil.iterdir()) == []

        def swap_on_sub_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if sub_orig.exists() and not sub_orig.is_symlink():
                sub_orig.rename(sub_moved)
                sub_orig.symlink_to(sub_evil)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(sub_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(sub_ssh, "build_ssh_argv", side_effect=swap_on_sub_argv),
            patch.object(
                _SubclassSsh,
                "run_stdout_to_file",
                side_effect=lambda *a, **kw: file_calls.append("called"),
            ),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            IphoneBridge(sub_ssh).screenshot_all(SAMPLE_UDID, sub_orig / "duo.png")
        assert len(dir_fd_calls) == 2
        assert file_calls == []
        assert list(sub_moved.iterdir()) == []
        assert list(sub_evil.iterdir()) == []

        # Subclass overriding ONLY run_stdout_to_file() still stays anchored via
        # run_stdout_to_dir_fd() and never calls its pathname run_stdout_to_file override.
        class _OverrideFileOnlySsh(GuestSshClient):
            def run_stdout_to_file(
                self,
                remote_cmd: str,
                dest_path: Path,
                *,
                max_bytes: int,
                timeout: float = 60.0,
            ) -> int:
                raise AssertionError("run_stdout_to_file override must not be called")

        fo_orig = sub_root / "file_only_shots"
        fo_orig.mkdir()
        (fo_orig / "duo-cover.png").write_bytes(b"FO-ORIG-COVER")
        (fo_orig / "duo-inner.png").write_bytes(b"FO-ORIG-INNER")
        fo_moved = sub_root / "file_only_moved"
        fo_evil = sub_root / "file_only_evil"
        fo_evil.mkdir()
        fo_ssh = _OverrideFileOnlySsh(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_fo_r4",
                multiplex=False,
            )
        )

        def swap_on_fo_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if fo_orig.exists() and not fo_orig.is_symlink():
                fo_orig.rename(fo_moved)
                fo_orig.symlink_to(fo_evil)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(fo_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(fo_ssh, "build_ssh_argv", side_effect=swap_on_fo_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            IphoneBridge(fo_ssh).screenshot_all(SAMPLE_UDID, fo_orig / "duo.png")
        assert (fo_moved / "duo-cover.png").read_bytes() == b"FO-ORIG-COVER"
        assert (fo_moved / "duo-inner.png").read_bytes() == b"FO-ORIG-INNER"
        assert list(fo_moved.glob(".simbox-*")) == []
        assert list(fo_evil.iterdir()) == []

        # Instance-assigned non-mock run_stdout_to_file override on a subclass still stays
        # anchored via run_stdout_to_dir_fd; a non-mock client lacking run_stdout_to_dir_fd fails.
        inst_orig = sub_root / "inst_shots"
        inst_orig.mkdir()
        (inst_orig / "duo-cover.png").write_bytes(b"INST-ORIG-COVER")
        (inst_orig / "duo-inner.png").write_bytes(b"INST-ORIG-INNER")
        inst_moved = sub_root / "inst_moved"
        inst_evil = sub_root / "inst_evil"
        inst_evil.mkdir()
        inst_ssh = _PureSubclassSsh(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_inst_r5",
                multiplex=False,
            )
        )
        inst_ssh.run_stdout_to_file = lambda *_a, **_kw: (_ for _ in ()).throw(  # type: ignore[method-assign]
            AssertionError("instance run_stdout_to_file override must not be called")
        )

        def swap_on_inst_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if inst_orig.exists() and not inst_orig.is_symlink():
                inst_orig.rename(inst_moved)
                inst_orig.symlink_to(inst_evil)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(inst_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(inst_ssh, "build_ssh_argv", side_effect=swap_on_inst_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            IphoneBridge(inst_ssh).screenshot_all(SAMPLE_UDID, inst_orig / "duo.png")
        assert (inst_moved / "duo-cover.png").read_bytes() == b"INST-ORIG-COVER"
        assert (inst_moved / "duo-inner.png").read_bytes() == b"INST-ORIG-INNER"
        assert list(inst_moved.glob(".simbox-*")) == []
        assert list(inst_evil.iterdir()) == []

        no_dir_fd_client = SimpleNamespace(
            run=lambda *_a, **_kw: _completed(""),
            run_stdout_to_file=lambda *_a, **_kw: 0,
        )
        with pytest.raises(IphoneBridgeError, match="run_stdout_to_dir_fd"):
            IphoneBridge(no_dir_fd_client).screenshot(SAMPLE_UDID, sub_root / "no_dirfd.png")  # type: ignore[arg-type]

        # Non-subclass SimpleNamespace test double implementing both prefers run_stdout_to_dir_fd.
        ns_dir = tmp_path / "ns_double_r3"
        ns_dir.mkdir()
        ns_dir_fd_used = False

        def ns_dir_fd(
            cmd: str,
            dir_fd: int,
            dest_name: str,
            *,
            display_path: Path,
            max_bytes: int,
            timeout: float,
        ) -> int:
            nonlocal ns_dir_fd_used
            ns_dir_fd_used = True
            fd = os.open(dest_name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600, dir_fd=dir_fd)
            try:
                os.write(fd, valid_png)
            finally:
                os.close(fd)
            return len(valid_png)

        ns_client = SimpleNamespace(
            run=lambda *_a, **_kw: _completed(""),
            run_stdout_to_dir_fd=ns_dir_fd,
            run_stdout_to_file=lambda *_a, **_kw: (_ for _ in ()).throw(
                AssertionError("should use run_stdout_to_dir_fd")
            ),
        )
        ns_saved = IphoneBridge(ns_client).screenshot(SAMPLE_UDID, ns_dir / "ns.png")  # type: ignore[arg-type]
        assert ns_dir_fd_used is True
        assert ns_saved.read_bytes() == valid_png

        # Public run_stdout_to_dir_fd validates dir_fd and dest_name strictly.
        for bad_fd in (None, True, -1):
            with pytest.raises(SshError, match="dir_fd must be a non-negative integer"):
                sub_ssh.run_stdout_to_dir_fd(
                    "echo hi",
                    bad_fd,  # type: ignore[arg-type]
                    "out.png",
                    display_path=ns_dir / "out.png",
                    max_bytes=1024,
                )
        with pytest.raises(SshError, match="Invalid output filename"):
            sub_ssh.run_stdout_to_dir_fd(
                "echo hi",
                0,
                "bad\x00name.png",
                display_path=ns_dir / "out.png",
                max_bytes=1024,
            )

        # 17. Pre-registered staging cleanup removes validated temp PNG if KeyboardInterrupt
        #     arrives right after _capture_screenshot_to_temp() returns.
        pre_reg_dir = tmp_path / "prereg_stage_r3"
        pre_reg_dir.mkdir()
        orig_capture = bridge_rb._capture_screenshot_to_temp

        def capture_then_interrupt(*args: object, **kwargs: object) -> str:
            orig_capture(*args, **kwargs)  # type: ignore[arg-type]
            raise KeyboardInterrupt("interrupt right after capture returns")

        with (
            patch.object(
                bridge_rb, "_capture_screenshot_to_temp", side_effect=capture_then_interrupt
            ),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, pre_reg_dir / "duo.png")
        assert list(pre_reg_dir.glob(".simbox-*")) == []

        # 18. Rollback never overwrites or deletes a newer screenshot published by another writer
        #     after batch A's cover rename succeeded, and preserves batch A's original cover backup.
        newer_dir = tmp_path / "newer_writer_r3"
        newer_dir.mkdir()
        newer_cover = newer_dir / "duo-cover.png"
        newer_cover.write_bytes(b"BATCH-A-ORIG-COVER")
        newer_inner = newer_dir / "duo-inner.png"
        newer_inner.write_bytes(b"BATCH-A-ORIG-INNER")

        def external_replace_then_fail_inner(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            if Path(dst).name == newer_inner.name and Path(src).name.startswith(".simbox-shot-"):
                # Simulate another writer atomically publishing a newer cover screenshot.
                newer_tmp = newer_dir / ".other-writer.tmp"
                newer_tmp.write_bytes(b"NEWER-WRITER-COVER")
                real_replace(newer_tmp, newer_cover)
                raise OSError("simulated batch A inner failure")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=external_replace_then_fail_inner),
            pytest.raises(IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, newer_dir / "duo.png")
        assert newer_cover.read_bytes() == b"NEWER-WRITER-COVER"
        assert newer_inner.read_bytes() == b"BATCH-A-ORIG-INNER"
        newer_baks = list(newer_dir.glob(".simbox-bak-*"))
        assert len(newer_baks) == 1
        assert newer_baks[0].read_bytes() == b"BATCH-A-ORIG-COVER"

        # Same when batch A's cover was fresh: rollback must NOT unlink the newer writer's file.
        fresh_newer_dir = tmp_path / "fresh_newer_writer_r3"
        fresh_newer_dir.mkdir()
        fresh_newer_cover = fresh_newer_dir / "duo-cover.png"
        fresh_newer_inner = fresh_newer_dir / "duo-inner.png"

        def external_replace_fresh_then_fail(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            if Path(dst).name == fresh_newer_inner.name and Path(src).name.startswith(
                ".simbox-shot-"
            ):
                newer_tmp = fresh_newer_dir / ".other-writer.tmp"
                newer_tmp.write_bytes(b"NEWER-FRESH-COVER")
                real_replace(newer_tmp, fresh_newer_cover)
                raise OSError("simulated batch A inner failure")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=external_replace_fresh_then_fail),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, fresh_newer_dir / "duo.png")
        assert fresh_newer_cover.read_bytes() == b"NEWER-FRESH-COVER"
        assert list(fresh_newer_dir.glob(".simbox-*")) == []

        # 19. If output is moved away after an interrupted rename (FileNotFoundError on rollback
        #     lstat), rollback preserves the original backup instead of deleting the only copy.
        moved_dir = tmp_path / "moved_away_r3"
        moved_dir.mkdir()
        moved_cover = moved_dir / "duo-cover.png"
        moved_cover.write_bytes(b"MOVED-ORIG-COVER")
        moved_inner = moved_dir / "duo-inner.png"
        moved_inner.write_bytes(b"MOVED-ORIG-INNER")

        def replace_move_away_and_interrupt(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == moved_inner.name and Path(src).name.startswith(".simbox-shot-"):
                moved_inner.rename(moved_dir / "taken-by-other.png")
                raise KeyboardInterrupt("interrupt after rename + external move")

        with (
            patch("simbox.iphone.os.replace", side_effect=replace_move_away_and_interrupt),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, moved_dir / "duo.png")
        assert moved_cover.read_bytes() == b"MOVED-ORIG-COVER"
        assert (moved_dir / "taken-by-other.png").read_bytes() == valid_png
        moved_baks = list(moved_dir.glob(".simbox-bak-*"))
        assert len(moved_baks) == 1
        assert moved_baks[0].read_bytes() == b"MOVED-ORIG-INNER"

        # 20. _screenshot_dir_lock locks the directory inode itself (zero lock files created
        #     anywhere on disk, environment-independent across threads & processes) and fails
        #     closed when the shared flock cannot be acquired.
        from simbox.iphone import _screenshot_dir_lock

        lock_target = tmp_path / "lock_target_r4"
        lock_target.mkdir()
        lock_target_fd = _open_dir_anchored(lock_target, create=False, resolve=False)
        try:
            active_in_lock = 0
            overlap_seen = False
            lock_events: list[str] = []
            entered = threading.Event()

            def _lock_worker(label: str, hold_s: float) -> None:
                nonlocal active_in_lock, overlap_seen
                with _screenshot_dir_lock(lock_target_fd):
                    active_in_lock += 1
                    if active_in_lock > 1:
                        overlap_seen = True
                    lock_events.append(f"enter:{label}")
                    if label == "w1":
                        entered.set()
                    time.sleep(hold_s)
                    lock_events.append(f"exit:{label}")
                    active_in_lock -= 1

            t1 = threading.Thread(target=_lock_worker, args=("w1", 0.08))
            t2 = threading.Thread(target=_lock_worker, args=("w2", 0.01))
            t1.start()
            assert entered.wait(timeout=5.0)
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            assert overlap_seen is False
            assert lock_events == ["enter:w1", "exit:w1", "enter:w2", "exit:w2"]

            # Cross-process contention holds on the same directory inode even with empty env.
            with _screenshot_dir_lock(lock_target_fd):
                child_probe = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        (
                            f"import fcntl, os; "
                            f"fd = os.open({str(lock_target)!r}, os.O_RDONLY | os.O_DIRECTORY); "
                            "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)"
                        ),
                    ],
                    capture_output=True,
                    text=True,
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                    timeout=5.0,
                )
                assert child_probe.returncode != 0
                assert "BlockingIOError" in child_probe.stderr
            assert list(lock_target.iterdir()) == []

            # Fail closed when shared flock cannot be acquired (never fall back to process lock).
            with (
                patch(
                    "simbox.iphone.fcntl.flock",
                    side_effect=OSError(errno.ENOLCK, "no locks available"),
                ),
                pytest.raises(IphoneBridgeError, match="Failed to acquire shared screenshot"),
                _screenshot_dir_lock(lock_target_fd),
            ):
                pass
        finally:
            os.close(lock_target_fd)

        # _screenshot_dir_lock also works on an O_PATH dir_fd opened via a 0o111 ancestor.
        if hasattr(os, "O_PATH"):
            lock_anc = tmp_path / "lock_exec_anc_r4"
            lock_leaf = lock_anc / "shots"
            lock_leaf.mkdir(parents=True)
            lock_anc.chmod(0o111)
            try:
                leaf_fd = _open_dir_anchored(lock_leaf, create=False, resolve=False)
                try:
                    with _screenshot_dir_lock(leaf_fd):
                        pass
                finally:
                    os.close(leaf_fd)
            finally:
                lock_anc.chmod(0o755)

        # 21. _verify_published_paths() rejects an output replaced after os.replace() by a
        #     different regular file OR a symlink, and leaves the replacement untouched while
        #     preserving any prior backup.
        verify_dir = tmp_path / "verify_inode_r3"
        verify_dir.mkdir()
        verify_target = verify_dir / "one.png"
        verify_other = verify_dir / "other.png"
        verify_other.write_bytes(b"EXTERNAL-FILE")

        def hijack_after_replace_with_file(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == verify_target.name:
                hijack_tmp = verify_dir / ".hijack.tmp"
                hijack_tmp.write_bytes(b"FOREIGN-INODE")
                real_replace(hijack_tmp, verify_target)

        verify_target.write_bytes(b"PRIOR-SINGLE-BACKUP")
        with (
            patch("simbox.iphone.os.replace", side_effect=hijack_after_replace_with_file),
            pytest.raises(IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"),
        ):
            bridge_rb.screenshot(SAMPLE_UDID, verify_target)
        assert verify_target.read_bytes() == b"FOREIGN-INODE"
        verify_baks = list(verify_dir.glob(".simbox-bak-*"))
        assert len(verify_baks) == 1
        assert verify_baks[0].read_bytes() == b"PRIOR-SINGLE-BACKUP"

        def hijack_after_replace_with_symlink(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == verify_target.name:
                verify_target.unlink()
                verify_target.symlink_to(verify_other)

        verify_target.unlink()
        with (
            patch("simbox.iphone.os.replace", side_effect=hijack_after_replace_with_symlink),
            pytest.raises(IphoneBridgeError, match="no longer identifies the saved PNG"),
        ):
            bridge_rb.screenshot(SAMPLE_UDID, verify_target)
        assert verify_target.is_symlink()

        # 22. Publication rejects a staged PNG that was replaced after validation, leaving
        #     destinations untouched; and when a directory move coincides with an external
        #     replacement on one display, rollback restores the untouched display while leaving
        #     the external file intact and preserving its backup.
        tamper_dir = tmp_path / "tamper_stage_r4"
        tamper_dir.mkdir()
        tamper_cover = tamper_dir / "duo-cover.png"
        tamper_cover.write_bytes(b"TAMPER-ORIG-COVER")
        tamper_inner = tamper_dir / "duo-inner.png"
        tamper_inner.write_bytes(b"TAMPER-ORIG-INNER")
        stage_files_seen: list[Path] = []

        def stream_and_tamper_first(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            dest.write_bytes(valid_png)
            stage_files_seen.append(dest)
            if len(stage_files_seen) == 2:
                # Replace the already-validated cover staging file before commit starts.
                first_staged = stage_files_seen[0]
                evil_tmp = first_staged.parent / ".tamper-swap.tmp"
                evil_tmp.write_bytes(b"NOT-THE-VALIDATED-PNG")
                real_replace(evil_tmp, first_staged)
            return len(valid_png)

        ssh_tamper = MagicMock(spec=GuestSshClient)
        ssh_tamper.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)
        ssh_tamper.run_stdout_to_file.side_effect = stream_and_tamper_first
        with pytest.raises(IphoneBridgeError, match="changed after PNG validation"):
            IphoneBridge(ssh_tamper).screenshot_all(SAMPLE_UDID, tamper_dir / "duo.png")
        assert tamper_cover.read_bytes() == b"TAMPER-ORIG-COVER"
        assert tamper_inner.read_bytes() == b"TAMPER-ORIG-INNER"
        assert list(tamper_dir.glob(".simbox-*")) == []

        # Directory move + concurrent external replacement on cover during inner commit:
        # inner is restored to its original, cover keeps the external file + preserved backup.
        combo_root = tmp_path / "move_plus_ext_r4"
        combo_root.mkdir()
        combo_orig = combo_root / "shots"
        combo_orig.mkdir()
        (combo_orig / "duo-cover.png").write_bytes(b"COMBO-ORIG-COVER")
        (combo_orig / "duo-inner.png").write_bytes(b"COMBO-ORIG-INNER")
        combo_moved = combo_root / "shots_moved"
        combo_evil = combo_root / "evil"
        combo_evil.mkdir()
        combo_ssh = GuestSshClient(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_combo_r4",
                multiplex=False,
            )
        )

        def swap_combo_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if combo_orig.exists() and not combo_orig.is_symlink():
                combo_orig.rename(combo_moved)
                combo_orig.symlink_to(combo_evil)
            return [sys.executable, "-c", py_emit_png]

        def replace_then_ext_overwrite_cover(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == "duo-inner.png" and Path(src).name.startswith(".simbox-shot-"):
                ext_tmp = combo_moved / ".ext-writer.tmp"
                ext_tmp.write_bytes(b"COMBO-EXTERNAL-COVER")
                real_replace(ext_tmp, combo_moved / "duo-cover.png")

        real_readlink = os.readlink

        def stub_combo_fd_readlink(path: str | os.PathLike[str]) -> str:
            if os.fspath(path).startswith("/proc/self/fd/"):
                return str(combo_moved)
            return real_readlink(path)

        with (
            patch.object(combo_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(combo_ssh, "build_ssh_argv", side_effect=swap_combo_argv),
            patch("simbox.iphone.os.replace", side_effect=replace_then_ext_overwrite_cover),
            patch("simbox.iphone.os.readlink", side_effect=stub_combo_fd_readlink),
            pytest.raises(
                IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"
            ) as combo_exc_info,
        ):
            IphoneBridge(combo_ssh).screenshot_all(SAMPLE_UDID, combo_orig / "duo.png")
        assert (combo_moved / "duo-inner.png").read_bytes() == b"COMBO-ORIG-INNER"
        assert (combo_moved / "duo-cover.png").read_bytes() == b"COMBO-EXTERNAL-COVER"
        combo_baks = list(combo_moved.glob(".simbox-bak-*"))
        assert len(combo_baks) == 1
        assert combo_baks[0].read_bytes() == b"COMBO-ORIG-COVER"
        # Error reports verified moved path (independent of procfs via stubbed readlink + real
        # inode check), never stale combo_orig path.
        assert str(combo_orig / combo_baks[0].name) not in combo_exc_info.value.message
        assert str(combo_moved / combo_baks[0].name) in combo_exc_info.value.message
        assert list(combo_evil.iterdir()) == []

        # When /proc/self/fd lookup is unavailable for a moved directory, report basename +
        # moved-directory note rather than a stale path.
        from simbox.iphone import (
            _format_preserved_backup_location,
            _resolve_verified_backup_dir,
            _rollback_screenshot_commits,
        )

        moved_fd = _open_dir_anchored(combo_moved, create=False, resolve=False)
        try:
            with patch("simbox.iphone.os.readlink", side_effect=OSError(errno.ENOENT, "no proc")):
                resolved_v = _resolve_verified_backup_dir(moved_fd, combo_orig)
            assert resolved_v is None
            msg_fallback = _format_preserved_backup_location(resolved_v, combo_orig, ".bak-x.tmp")
            assert ".bak-x.tmp" in msg_fallback
            assert "moved directory formerly at" in msg_fallback
            assert str(combo_orig / ".bak-x.tmp") not in msg_fallback
        finally:
            os.close(moved_fd)

        # If the directory moves mid-rollback between two preserved backups, final error
        # resolution re-verifies dir_fd at error-construction time so BOTH backups report the
        # final moved location (not a cached stale path).
        mid_root = tmp_path / "mid_rollback_move"
        mid_root.mkdir()
        mid_orig = mid_root / "shots"
        mid_orig.mkdir()
        mid_moved = mid_root / "shots_relocated"
        (mid_orig / ".bak-1.tmp").write_bytes(b"BAK-1")
        (mid_orig / ".bak-2.tmp").write_bytes(b"BAK-2")
        mid_fd = _open_dir_anchored(mid_orig, create=False, resolve=False)
        try:
            real_lstat = os.lstat
            mid_calls = 0

            def move_between_entries(
                path: str | os.PathLike[str],
                *,
                dir_fd: int | None = None,
            ) -> os.stat_result:
                nonlocal mid_calls
                mid_calls += 1
                if mid_calls == 2 and mid_orig.exists():
                    mid_orig.rename(mid_moved)
                return real_lstat(path, dir_fd=dir_fd)

            def stub_mid_readlink(path: str | os.PathLike[str]) -> str:
                if os.fspath(path).startswith("/proc/self/fd/"):
                    return str(mid_moved)
                return real_readlink(path)

            mid_preserved: set[str] = {".bak-1.tmp", ".bak-2.tmp"}
            mid_commit_log = [
                ("cover.png", mid_orig / "cover.png", ".bak-1.tmp", (1, 1), (1, 2), True),
                ("inner.png", mid_orig / "inner.png", ".bak-2.tmp", (1, 3), (1, 4), True),
            ]
            with (
                patch("simbox.iphone.os.lstat", side_effect=move_between_entries),
                patch("simbox.iphone.os.readlink", side_effect=stub_mid_readlink),
                pytest.raises(IphoneBridgeError) as mid_exc_info,
            ):
                _rollback_screenshot_commits(
                    mid_fd,
                    mid_orig,
                    mid_commit_log,
                    mid_preserved,
                    IphoneBridgeError("publish failed"),
                )
            mid_msg = mid_exc_info.value.message
            assert str(mid_moved / ".bak-1.tmp") in mid_msg
            assert str(mid_moved / ".bak-2.tmp") in mid_msg
            assert str(mid_orig / ".bak-1.tmp") not in mid_msg
            assert str(mid_orig / ".bak-2.tmp") not in mid_msg
            assert mid_preserved == {".bak-1.tmp", ".bak-2.tmp"}
        finally:
            os.close(mid_fd)

        # 23. read_regular_png_bytes_with_identity detects size/mtime/ctime drift during read,
        #     and _verify_staged_identity detects same-size in-place tamper even when os.utime
        #     restores mtime_ns (via st_ctime_ns).
        from simbox._png import (
            read_regular_png_bytes_with_identity,
            validate_png_file_with_identity,
        )
        from simbox.iphone import _private_staging_dir, _verify_staged_identity

        id_dir = tmp_path / "identity_r4"
        id_dir.mkdir()
        id_png = id_dir / "valid.png"
        id_png.write_bytes(valid_png)
        id_fd = _open_dir_anchored(id_dir, create=False, resolve=False)
        try:
            ok_id, _meta_id, sig_id = validate_png_file_with_identity("valid.png", dir_fd=id_fd)
            assert ok_id is True
            assert sig_id is not None and len(sig_id) == 5
            assert _verify_staged_identity(id_fd, "valid.png", sig_id) == (sig_id[0], sig_id[1])

            # Inject a stat result differing ONLY in st_ctime_ns (independent of FS tick timing).
            orig_st = os.lstat("valid.png", dir_fd=id_fd)
            ctime_only_st = SimpleNamespace(
                st_mode=orig_st.st_mode,
                st_dev=sig_id[0],
                st_ino=sig_id[1],
                st_size=sig_id[2],
                st_mtime_ns=sig_id[3],
                st_ctime_ns=sig_id[4] + 1,
            )
            with (
                patch("simbox.iphone.os.lstat", return_value=ctime_only_st),
                pytest.raises(IphoneBridgeError, match="changed after PNG validation"),
            ):
                _verify_staged_identity(id_fd, "valid.png", sig_id)

            # Simulate file size / ctime drift between fstat_before and fstat_after during read.
            id_png.write_bytes(valid_png)
            real_fstat = os.fstat
            fstat_calls = 0

            def drifting_fstat(fd: int) -> object:
                nonlocal fstat_calls
                st = real_fstat(fd)
                fstat_calls += 1
                if fstat_calls == 2:
                    return SimpleNamespace(
                        st_mode=st.st_mode,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=st.st_size + 1,
                        st_mtime_ns=st.st_mtime_ns,
                        st_ctime_ns=st.st_ctime_ns,
                    )
                return st

            with patch("simbox._png.os.fstat", side_effect=drifting_fstat):
                raw_b, err_b, ident_b = read_regular_png_bytes_with_identity(
                    "valid.png", dir_fd=id_fd
                )
            assert raw_b is None and ident_b is None
            assert err_b.get("reason") == "file_changed_during_read"

            fstat_calls = 0

            def drifting_ctime_fstat(fd: int) -> object:
                nonlocal fstat_calls
                st = real_fstat(fd)
                fstat_calls += 1
                if fstat_calls == 2:
                    return SimpleNamespace(
                        st_mode=st.st_mode,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=st.st_size,
                        st_mtime_ns=st.st_mtime_ns,
                        st_ctime_ns=st.st_ctime_ns + 5_000_000,
                    )
                return st

            with patch("simbox._png.os.fstat", side_effect=drifting_ctime_fstat):
                raw_c, err_c, ident_c = read_regular_png_bytes_with_identity(
                    "valid.png", dir_fd=id_fd
                )
            assert raw_c is None and ident_c is None
            assert err_c.get("reason") == "file_changed_during_read"
        finally:
            os.close(id_fd)

        # 24. _private_staging_dir rejects wrong mode (restrictive umask / group bits) and foreign
        #     uid without rmdir-ing foreign-owned dirs, and emits no spurious rmdir warning on
        #     failed mkdir (EACCES).
        ro_parent = tmp_path / "ro_stage_parent_r4"
        ro_parent.mkdir()
        ro_fd = _open_dir_anchored(ro_parent, create=False, resolve=False)
        try:
            with (
                patch(
                    "simbox.iphone.os.mkdir",
                    side_effect=PermissionError(errno.EACCES, "simulated mkdir EACCES"),
                ),
                patch("simbox.iphone.logger.warning") as mock_warn,
                pytest.raises(
                    IphoneBridgeError, match="Failed to create private screenshot staging"
                ),
                _private_staging_dir(ro_fd, ro_parent),
            ):
                pass
            mock_warn.assert_not_called()
        finally:
            os.close(ro_fd)

        umask_parent = tmp_path / "umask_stage_r4"
        umask_parent.mkdir()
        umask_fd = _open_dir_anchored(umask_parent, create=False, resolve=False)
        old_umask = os.umask(0o177)
        try:
            with (
                pytest.raises(IphoneBridgeError, match="Unsafe private staging directory mode"),
                _private_staging_dir(umask_fd, umask_parent),
            ):
                pass
        finally:
            os.umask(old_umask)
            os.close(umask_fd)
        # Owned wrong-mode dir was still cleaned up cleanly.
        assert list(umask_parent.iterdir()) == []

        # Foreign-owned staging dir must be rejected WITHOUT calling os.rmdir() on it.
        foreign_parent = tmp_path / "foreign_stage_r4"
        foreign_parent.mkdir()
        foreign_fd = _open_dir_anchored(foreign_parent, create=False, resolve=False)
        real_fstat_ip = os.fstat

        def fake_foreign_fstat(fd: int) -> os.stat_result:
            st = real_fstat_ip(fd)
            seq = list(st)
            seq[stat.ST_UID] = os.geteuid() + 1
            return os.stat_result(seq)

        try:
            with (
                patch("simbox.iphone.os.fstat", side_effect=fake_foreign_fstat),
                patch("simbox.iphone.os.rmdir") as mock_rmdir,
                pytest.raises(IphoneBridgeError, match="Unsafe private staging directory"),
                _private_staging_dir(foreign_fd, foreign_parent),
            ):
                pass
            mock_rmdir.assert_not_called()
        finally:
            os.close(foreign_fd)

    def test_wave5_open_ui_custom_xcode_console_guard_and_timeout_propagation(
        self, tmp_path: Path
    ) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        valid_png = _minimal_valid_png()

        # 1. open_ui finds Simulator.app under custom Xcode $XDP/Applications/Simulator.app
        #    (e.g. /Applications/Xcode-26.6.0.app/Contents/Developer/Applications/Simulator.app),
        #    probing all $XDP-relative candidates before hardcoded /Applications/Xcode.app paths.
        ssh.run.return_value = _completed("Opened Simulator.app\n")
        bridge.open_ui(SAMPLE_UDID, timeout=45.0)
        ui_cmd = ssh.run.call_args.args[0]
        assert ssh.run.call_args.kwargs["timeout"] == pytest.approx(55.0)
        assert ui_cmd.index("$XDP/Applications/Simulator.app") < ui_cmd.index(
            "/Applications/Xcode.app/Contents/Applications/DeviceHub.app"
        )

        # Default open_ui / screenshot preserve _SIMCTL_LIST_TIMEOUT (90s) floor for name lookup.
        devices_json_90 = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "iPhone Duo",
                            "state": "Booted",
                            "isAvailable": True,
                        }
                    ]
                }
            }
        )
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [_completed(devices_json_90), _completed("Opened Simulator.app\n")]
        bridge.open_ui("iPhone Duo")
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(100.0)
        assert ssh.run.call_args_list[1].kwargs["timeout"] == pytest.approx(40.0)

        custom_bin = tmp_path / "custom_xcode_bin"
        custom_bin.mkdir()
        custom_dev = tmp_path / "Xcode-26.6.0.app" / "Contents" / "Developer"
        sim_app = custom_dev / "Applications" / "Simulator.app"
        sim_app.mkdir(parents=True)
        (custom_bin / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(custom_dev))}\n",
            encoding="utf-8",
        )
        (custom_bin / "xcode-select").chmod(0o755)
        (custom_bin / "open").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (custom_bin / "open").chmod(0o755)
        (custom_bin / "stat").write_text("#!/bin/sh\nprintf 'simbox\\n'\n", encoding="utf-8")
        (custom_bin / "stat").chmod(0o755)
        (custom_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        (custom_bin / "sudo").chmod(0o755)
        (custom_bin / "launchctl").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        (custom_bin / "launchctl").chmod(0o755)
        ok_proc = subprocess.run(
            _bash_compat32_argv("-c", ui_cmd),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(custom_bin),
            timeout=10,
            check=False,
        )
        assert ok_proc.returncode == 0
        assert f"Opened {sim_app}" in ok_proc.stdout

        # 2. When open fails and /dev/console is owned by root, loginwindow, or _mbsetupuser,
        #    open_ui fails clearly without invoking sudo or launchctl.
        for non_gui_owner in ("root", "loginwindow", "_mbsetupuser"):
            login_bin = tmp_path / f"login_window_bin_{non_gui_owner}"
            login_bin.mkdir()
            (login_bin / "xcode-select").write_text(
                f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(custom_dev))}\n",
                encoding="utf-8",
            )
            (login_bin / "xcode-select").chmod(0o755)
            (login_bin / "open").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            (login_bin / "open").chmod(0o755)
            (login_bin / "stat").write_text(
                f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(non_gui_owner)}\n",
                encoding="utf-8",
            )
            (login_bin / "stat").chmod(0o755)
            called_marker = tmp_path / f"should_not_run_{non_gui_owner}"
            (login_bin / "sudo").write_text(
                f"#!/bin/sh\ntouch {shlex.quote(str(called_marker))}\nexit 0\n",
                encoding="utf-8",
            )
            (login_bin / "sudo").chmod(0o755)
            (login_bin / "launchctl").write_text(
                f"#!/bin/sh\ntouch {shlex.quote(str(called_marker))}\nexit 0\n",
                encoding="utf-8",
            )
            (login_bin / "launchctl").chmod(0o755)
            login_proc = subprocess.run(
                _bash_compat32_argv("-c", ui_cmd),
                capture_output=True,
                text=True,
                env=_controlled_bash_env(login_bin),
                timeout=10,
                check=False,
            )
            assert login_proc.returncode == 1
            assert (
                f"No logged-in macOS GUI session on /dev/console (owner: {non_gui_owner})"
                in login_proc.stderr
            )
            assert not called_marker.exists()

        # 3. When open fails over SSH but a real GUI user owns /dev/console, sudo -n launchctl
        #    asuser fallback succeeds cleanly.
        sudo_bin = tmp_path / "sudo_asuser_bin"
        sudo_bin.mkdir()
        (sudo_bin / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(custom_dev))}\n",
            encoding="utf-8",
        )
        (sudo_bin / "xcode-select").chmod(0o755)
        (sudo_bin / "open").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (sudo_bin / "open").chmod(0o755)
        (sudo_bin / "stat").write_text("#!/bin/sh\nprintf 'simbox\\n'\n", encoding="utf-8")
        (sudo_bin / "stat").chmod(0o755)
        sudo_log = tmp_path / "sudo_args.txt"
        (sudo_bin / "sudo").write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$*\" > {shlex.quote(str(sudo_log))}\nexit 0\n",
            encoding="utf-8",
        )
        (sudo_bin / "sudo").chmod(0o755)
        (sudo_bin / "launchctl").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        (sudo_bin / "launchctl").chmod(0o755)
        sudo_proc = subprocess.run(
            _bash_compat32_argv("-c", ui_cmd),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(sudo_bin),
            timeout=10,
            check=False,
        )
        assert sudo_proc.returncode == 0
        assert f"Opened {sim_app}" in sudo_proc.stdout
        assert "launchctl asuser" in sudo_log.read_text(encoding="utf-8")

        # 4. screenshot(display="cover", timeout=180.0) and screenshot_all(timeout=180.0) forward
        #    timeout=180.0 to _resolve_target / list_displays (never stuck at hardcoded 30s).
        devices_json = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "iPhone Duo",
                            "state": "Booted",
                            "isAvailable": True,
                        }
                    ]
                }
            }
        )
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            _completed(devices_json),
            _completed(self.SAMPLE_DUO_ENUMERATE),
        ]

        def write_png(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            assert timeout == pytest.approx(190.0)
            dest.write_bytes(valid_png)
            return len(valid_png)

        ssh.run_stdout_to_file.side_effect = write_png
        bridge.screenshot("iPhone Duo", tmp_path / "cover_t180.png", display="cover", timeout=180.0)
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(190.0)
        assert ssh.run.call_args_list[1].kwargs["timeout"] == pytest.approx(190.0)

        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            _completed(devices_json),
            _completed(self.SAMPLE_DUO_ENUMERATE),
        ]
        ssh.run_stdout_to_file.side_effect = write_png
        bridge.screenshot_all("iPhone Duo", tmp_path / "all_t180.png", timeout=180.0)
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(190.0)
        assert ssh.run.call_args_list[1].kwargs["timeout"] == pytest.approx(190.0)

        # 5. set_posture / set_display_power / list_displays / boot forward custom timeout.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            _completed(""),
            _completed(self.SAMPLE_DUO_ENUMERATE),
            _completed(""),
            _completed(""),
        ]
        with patch("simbox.iphone._sleep"):
            bridge.set_posture(SAMPLE_UDID, "folded", timeout=150.0)
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(160.0)
        assert ssh.run.call_args_list[1].kwargs["timeout"] == pytest.approx(160.0)
        assert ssh.run.call_args_list[2].kwargs["timeout"] == pytest.approx(160.0)
        assert ssh.run.call_args_list[3].kwargs["timeout"] == pytest.approx(160.0)

        # 6. install_app accounts for tar elapsed time via SECONDS=0 / _sbx_rem, wraps
        #    xcrun simctl install in _wrap_guest_timeout, and cleans up remote_tmp under compat32.
        app_dir = tmp_path / "Demo.app"
        app_dir.mkdir()
        (app_dir / "Info.plist").write_text("<plist/>", encoding="utf-8")
        ssh.reset_mock(side_effect=True)
        ssh.run_stream_stdin.return_value = _completed("")
        bridge.install_app(SAMPLE_UDID, app_dir, timeout=420.0)
        install_cmd = ssh.run_stream_stdin.call_args.args[0]
        assert "SECONDS=0" in install_cmd
        assert "_sbx_rem" in install_cmd
        assert "xcrun simctl install" in install_cmd
        assert "exit 124" in install_cmd
        assert "420" in install_cmd
        assert ssh.run_stream_stdin.call_args.kwargs["timeout"] == pytest.approx(430.0)

        # Execute the real install_app shell script under bash -O compat32 (with a 2s timeout):
        # (a) fast xcrun succeeds and outer EXIT trap cleans up remote_tmp;
        # (b) stalled xcrun triggers exit 124 and outer EXIT trap still cleans up remote_tmp.
        import io
        import re as _re
        import tempfile

        from simbox.iphone import _write_app_bundle_tar_stream

        tar_buf = io.BytesIO()
        _write_app_bundle_tar_stream(app_dir, tar_buf)
        tar_bytes = tar_buf.getvalue()

        ssh.reset_mock(side_effect=True)
        ssh.run_stream_stdin.return_value = _completed("")
        bridge.install_app(SAMPLE_UDID, app_dir, timeout=2.0)
        short_install_cmd = ssh.run_stream_stdin.call_args.args[0]
        tmp_match = _re.search(r"/tmp/simbox-app-[0-9a-f]+", short_install_cmd)
        assert tmp_match is not None
        guest_tmp_dir = Path(tmp_match.group(0))
        with tempfile.TemporaryDirectory(prefix="simbox-inst-", dir="/tmp") as iso_root:
            isolated_guest_tmp = Path(iso_root) / guest_tmp_dir.name
            iso_install_cmd = short_install_cmd.replace(
                str(guest_tmp_dir),
                str(isolated_guest_tmp),
            )
            ok_inst_bin = tmp_path / "inst_ok_bin"
            ok_inst_bin.mkdir()
            (ok_inst_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            (ok_inst_bin / "sudo").chmod(0o755)
            seen_plist = tmp_path / "seen_plist.txt"
            (ok_inst_bin / "xcrun").write_text(
                "#!/bin/sh\n"
                f'test -f "$4/Info.plist" && cp "$4/Info.plist" {shlex.quote(str(seen_plist))}\n'
                "exit 0\n",
                encoding="utf-8",
            )
            (ok_inst_bin / "xcrun").chmod(0o755)
            ok_inst_proc = subprocess.run(
                _bash_compat32_argv("-c", iso_install_cmd),
                input=tar_bytes,
                capture_output=True,
                env=_controlled_bash_env(ok_inst_bin),
                timeout=10,
                check=False,
            )
            assert ok_inst_proc.returncode == 0
            assert seen_plist.read_text(encoding="utf-8") == "<plist/>"
            assert not isolated_guest_tmp.exists()

            hang_inst_bin = tmp_path / "inst_hang_bin"
            hang_inst_bin.mkdir()
            (hang_inst_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            (hang_inst_bin / "sudo").chmod(0o755)
            (hang_inst_bin / "xcrun").write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
            (hang_inst_bin / "xcrun").chmod(0o755)
            hang_inst_proc = subprocess.run(
                _bash_compat32_argv("-c", iso_install_cmd),
                input=tar_bytes,
                capture_output=True,
                env=_controlled_bash_env(hang_inst_bin),
                timeout=15,
                check=False,
            )
            assert hang_inst_proc.returncode == 124
            assert not isolated_guest_tmp.exists()

            # (c) Corrupt tar input fails fast with tar's exit code (not 124/0),
            #     never invokes xcrun, and still removes isolated_guest_tmp.
            bad_tar_bin = tmp_path / "inst_bad_tar_bin"
            bad_tar_bin.mkdir()
            (bad_tar_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            (bad_tar_bin / "sudo").chmod(0o755)
            xcrun_called = tmp_path / "xcrun_should_not_run.txt"
            (bad_tar_bin / "xcrun").write_text(
                f"#!/bin/sh\necho called > {shlex.quote(str(xcrun_called))}\nexit 0\n",
                encoding="utf-8",
            )
            (bad_tar_bin / "xcrun").chmod(0o755)
            bad_tar_proc = subprocess.run(
                _bash_compat32_argv("-c", iso_install_cmd),
                input=b"THIS IS NOT A VALID TAR ARCHIVE",
                capture_output=True,
                env=_controlled_bash_env(bad_tar_bin),
                timeout=10,
                check=False,
            )
            assert bad_tar_proc.returncode not in (0, 124)
            assert not xcrun_called.exists()
            assert not isolated_guest_tmp.exists()

        # Watchdog loop uses wall-clock SECONDS (not sleep-iteration count), so heavy CPU
        # load stretching `sleep 1` to 3s still triggers a 3s timeout after 1 loop tick
        # (+ at most 1 post-TERM grace `sleep 1`, i.e. 1..2 calls vs 3..4 under counting).
        from simbox.iphone import _wrap_guest_timeout

        drift_bin = tmp_path / "drift_bin"
        drift_bin.mkdir()
        (drift_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        (drift_bin / "sudo").chmod(0o755)
        sleep_count_file = tmp_path / "sleep_ticks.log"
        real_sleep = "/bin/sleep" if Path("/bin/sleep").exists() else "/usr/bin/sleep"
        (drift_bin / "sleep").write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "1" ]; then\n'
            f"  printf 'x\\n' >> {shlex.quote(str(sleep_count_file))}\n"
            f"  exec {shlex.quote(real_sleep)} 3\n"
            "fi\n"
            f'exec {shlex.quote(real_sleep)} "$@"\n',
            encoding="utf-8",
        )
        (drift_bin / "sleep").chmod(0o755)
        drift_cmd = _wrap_guest_timeout(f"{shlex.quote(real_sleep)} 30", 3.0)
        drift_proc = subprocess.run(
            _bash_compat32_argv("-c", drift_cmd),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(drift_bin),
            timeout=20,
            check=False,
        )
        assert drift_proc.returncode == 124
        assert "timed out after 3s" in drift_proc.stderr
        sleep_calls = len(sleep_count_file.read_text(encoding="utf-8").splitlines())
        assert 1 <= sleep_calls <= 2

        # Max host SSH timeout must stay below Linux epoll/poll INT32_MAX ms cap
        # across _exec, run_bytes, run_stdout_to_file, and run_stream_stdin.
        from simbox.iphone import _MAX_GUEST_TIMEOUT_SECS, _MAX_HOST_SSH_TIMEOUT_SECS

        assert _MAX_HOST_SSH_TIMEOUT_SECS < 2_147_483.0
        real_ssh = GuestSshClient(SshConfig(port=2222, multiplex=False))
        noop_argv = [sys.executable, "-c", "pass"]
        with patch.object(real_ssh, "build_ssh_argv", return_value=noop_argv):
            assert (
                real_ssh._exec(
                    noop_argv, timeout=_MAX_HOST_SSH_TIMEOUT_SECS, action="max"
                ).returncode
                == 0
            )
            assert real_ssh.run_bytes("true", timeout=_MAX_HOST_SSH_TIMEOUT_SECS).returncode == 0
            out_file = tmp_path / "max_to_out.bin"
            assert (
                real_ssh.run_stdout_to_file(
                    "true", out_file, max_bytes=1024, timeout=_MAX_HOST_SSH_TIMEOUT_SECS
                )
                == 0
            )
            assert (
                real_ssh.run_stream_stdin(
                    "true",
                    lambda fh: fh.write(b""),
                    timeout=_MAX_HOST_SSH_TIMEOUT_SECS,
                ).returncode
                == 0
            )

        # Invalid & overflowing timeouts rejected consistently across all timeout parameters.
        for bad_to in (
            0,
            -5,
            True,
            float("nan"),
            float("inf"),
            _MAX_GUEST_TIMEOUT_SECS + 1,
            2_592_000,
            1e10,
            1e308,
            10**5000,
        ):
            with pytest.raises(SshError):
                bridge.list_devices(timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.list_displays(SAMPLE_UDID, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.set_display_power(SAMPLE_UDID, "1", True, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.set_posture(SAMPLE_UDID, "folded", timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.boot(SAMPLE_UDID, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.shutdown(SAMPLE_UDID, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.install_app(SAMPLE_UDID, app_dir, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.open_ui(SAMPLE_UDID, timeout=bad_to)  # type: ignore[arg-type]


class TestWave6SixDeviceMatrixOptimizationsAndUnwedge:
    def test_resolve_simulator_device_six_device_matrix_aliases(self) -> None:
        from simbox.iphone import SimulatorDevice, resolve_simulator_device

        devices = [
            SimulatorDevice(
                udid="11111111-1111-1111-1111-111111111111",
                name="iPhone 17",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-26-5",
                is_available=True,
            ),
            SimulatorDevice(
                udid="22222222-2222-2222-2222-222222222222",
                name="iPhone 18 Pro",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="33333333-3333-3333-3333-333333333333",
                name="iPhone 18 Pro Max",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="44444444-4444-4444-4444-444444444444",
                name="iPad Pro 13-inch (M5)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="55555555-5555-5555-5555-555555555555",
                name="iPad Air 13-inch (M4)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="66666666-6666-6666-6666-666666666666",
                name="iPad Pro 11-inch (M5)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="77777777-7777-7777-7777-777777777777",
                name="iPad Air 11-inch (M4)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="88888888-8888-8888-8888-888888888888",
                name="iPhone Duo",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2-iPhone19-4",
                is_available=True,
            ),
            SimulatorDevice(
                udid="99999999-9999-9999-9999-999999999999",
                name="iPad Pro 13-inch (M5) (16GB)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
        ]

        assert resolve_simulator_device(devices, "iphone-17").name == "iPhone 17"
        assert resolve_simulator_device(devices, "iphone 18 pro").name == "iPhone 18 Pro"
        assert resolve_simulator_device(devices, "iphone-18-pro-max").name == "iPhone 18 Pro Max"
        assert resolve_simulator_device(devices, "duo").name == "iPhone Duo"
        assert resolve_simulator_device(devices, "iphone-duo").name == "iPhone Duo"
        assert resolve_simulator_device(devices, "ipad 13").name == "iPad Pro 13-inch (M5)"
        assert resolve_simulator_device(devices, "13-inch ipad").name == "iPad Pro 13-inch (M5)"
        assert resolve_simulator_device(devices, "ipad-13").name == "iPad Pro 13-inch (M5)"
        assert resolve_simulator_device(devices, "ipad 11").name == "iPad Pro 11-inch (M5)"
        assert resolve_simulator_device(devices, "11-inch ipad").name == "iPad Pro 11-inch (M5)"
        assert resolve_simulator_device(devices, "ipad-11").name == "iPad Pro 11-inch (M5)"

        # Falls back to iPad Air when Pro is absent.
        air_only = [d for d in devices if "iPad Pro" not in d.name]
        assert resolve_simulator_device(air_only, "ipad-13").name == "iPad Air 13-inch (M4)"
        assert resolve_simulator_device(air_only, "ipad-11").name == "iPad Air 11-inch (M4)"

        # Unknown name gives helpful error.
        with pytest.raises(IphoneBridgeError, match="No available iOS Simulator named"):
            resolve_simulator_device(devices, "iPhone 99 Ultra")

    def test_unwedge_shell_script_reaps_only_wedged_in_scope_launchers_under_compat32(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import _build_unwedge_shell_script, parse_unwedge_output

        target_udid = "321C7A4F-A29B-4152-A194-3EE04F3AA3B6"
        other_udid = "D72D96CC-C1D4-4E2B-8F4D-35C1B51525D4"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        kill_log = tmp_path / "kill.log"
        kill_log.write_text("", encoding="utf-8")

        (bin_dir / "id").write_text("#!/bin/sh\necho 501\n", encoding="utf-8")
        (bin_dir / "id").chmod(0o755)
        (bin_dir / "kill").write_text(
            f'#!/bin/sh\necho "kill $*" >> {shlex.quote(str(kill_log))}\nexit 0\n',
            encoding="utf-8",
        )
        (bin_dir / "kill").chmod(0o755)
        ps_comm_lines = "\n".join(
            [
                "805 1 501 24000 05:00 /Library/Developer/launchd_sim",
                "905 1 501 24000 05:00 /Library/Developer/launchd_sim",
                "1035 805 501 352 05:06 xpcproxy_sim",
                "824 805 501 1184 01:09:24 xpcproxy_sim",
                "1099 805 501 400 00:05 xpcproxy_sim",
                "1100 805 501 8192 05:00 xpcproxy_sim",
                "1101 805 0 352 05:00 xpcproxy_sim",
                "1102 905 501 352 05:00 xpcproxy_sim",
                "1103 1 501 352 05:00 xpcproxy_sim",
            ]
        )
        ps_args_lines = "\n".join(
            [
                (
                    f"805 1 501 /Library/Developer/launchd_sim "
                    f"/Users/simbox/Devices/{target_udid}/data/var/run/launchd_bootstrap.plist"
                ),
                (
                    f"905 1 501 /Library/Developer/launchd_sim "
                    f"/Users/simbox/Devices/{other_udid}/data/var/run/launchd_bootstrap.plist"
                ),
                # Wedged UIKitApplication on target simulator (should be killed in BOTH modes!)
                ("1035 805 501 xpcproxy_sim UIKitApplication:com.apple.Spotlight[f589][rb-legacy]"),
                # Wedged daemon on target simulator (killed ONLY when include_daemons=True)
                "824 805 501 xpcproxy_sim com.apple.parsecd",
                # Fresh UIKitApplication (< 15s old) -> MUST NOT be killed!
                "1099 805 501 xpcproxy_sim UIKitApplication:com.x10x.app",
                # High-RSS process (> 4096 KB) -> MUST NOT be killed!
                "1100 805 501 xpcproxy_sim UIKitApplication:com.apple.Big",
                # Different UID (0) -> MUST NOT be killed!
                "1101 805 0 xpcproxy_sim UIKitApplication:com.apple.Root",
                # Different simulator (ppid 905) -> MUST NOT be killed when scoped to target_udid!
                "1102 905 501 xpcproxy_sim UIKitApplication:com.apple.OtherSim",
                # Non-launchd_sim parent (ppid 1) -> MUST NOT be killed!
                "1103 1 501 xpcproxy_sim UIKitApplication:com.apple.Orphan",
            ]
        )
        (bin_dir / "ps").write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            f"  *comm=*) cat <<'EOF'\n{ps_comm_lines}\nEOF\n  ;;\n"
            f"  *args=*) cat <<'EOF'\n{ps_args_lines}\nEOF\n  ;;\n"
            "  *) exit 2 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        (bin_dir / "ps").chmod(0o755)
        env = _controlled_bash_env(bin_dir)

        # Note: bash built-in `kill` takes precedence unless overridden or invoked as env;
        # wrap script with a shell function logging kill invocations for deterministic verification.
        log_fn = f'kill() {{ echo "kill $*" >> {shlex.quote(str(kill_log))}; return 0; }}; '

        # Mode 1: UIKitApplication only, scoped to target_udid
        script_uikit = log_fn + _build_unwedge_shell_script(
            min_age_seconds=15,
            max_rss_kb=4096,
            include_daemons=False,
            udid=target_udid,
        )
        proc1 = subprocess.run(
            _bash_compat32_argv("-c", script_uikit),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc1.returncode == 0, proc1.stderr
        res1 = parse_unwedge_output(proc1.stdout, target_udid)
        assert res1.killed_pids == (1035,)
        assert res1.killed_labels == ("UIKitApplication:com.apple.Spotlight[f589][rb-legacy]",)
        assert res1.scanned == 4
        kills1 = kill_log.read_text(encoding="utf-8").splitlines()
        assert kills1 == ["kill -KILL 1035", "kill -CONT 1035"]

        # Mode 2: include_daemons=True, scoped to target_udid -> kills 1035 AND 824 (not 1102)
        kill_log.write_text("", encoding="utf-8")
        script_all = log_fn + _build_unwedge_shell_script(
            min_age_seconds=15,
            max_rss_kb=4096,
            include_daemons=True,
            udid=target_udid,
        )
        proc2 = subprocess.run(
            _bash_compat32_argv("-c", script_all),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc2.returncode == 0, proc2.stderr
        res2 = parse_unwedge_output(proc2.stdout, target_udid)
        assert res2.killed_pids == (1035, 824)
        kills2 = kill_log.read_text(encoding="utf-8").splitlines()
        assert kills2 == [
            "kill -KILL 1035",
            "kill -CONT 1035",
            "kill -KILL 824",
            "kill -CONT 824",
        ]

        # Mode 3: Unknown UDID when launchd_sim exposes UDIDs -> fails closed (kills 0!)
        kill_log.write_text("", encoding="utf-8")
        missing_udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
        script_missing = log_fn + _build_unwedge_shell_script(
            min_age_seconds=15,
            max_rss_kb=4096,
            include_daemons=True,
            udid=missing_udid,
        )
        proc3 = subprocess.run(
            _bash_compat32_argv("-c", script_missing),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc3.returncode == 0, proc3.stderr
        res3 = parse_unwedge_output(proc3.stdout, missing_udid)
        assert res3.killed_pids == ()
        assert res3.scanned == 0
        assert kill_log.read_text(encoding="utf-8") == ""

    def test_launch_app_and_open_url_auto_unwedge_retry_on_timeout(self) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)

        # 1. Timeout on launch_app -> unwedge finds wedged PID -> retries once and succeeds!
        ssh.run.side_effect = [
            SshError("SSH command failed (exit 124): simbox: guest command timed out after 60s"),
            _completed("KILLED\t1035\tUIKitApplication:com.apple.Spotlight\nSCANNED\t3\n"),
            _completed("com.x10x.app: 5555\n"),
        ]
        out = bridge.launch_app(SAMPLE_UDID, "com.x10x.app")
        assert out == "com.x10x.app: 5555"
        assert ssh.run.call_count == 3
        assert "xpcproxy_sim" in ssh.run.call_args_list[0].args[0]
        assert "xpcproxy_sim" in ssh.run.call_args_list[1].args[0]

        # 2. Timeout when nothing was wedged -> does NOT waste a retry; raises original error.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            SshError("SSH command failed (exit 124): simbox: guest command timed out after 60s"),
            _completed("SCANNED\t0\n"),
        ]
        with pytest.raises(SshError, match="exit 124"):
            bridge.open_url(SAMPLE_UDID, "https://example.com")
        assert ssh.run.call_count == 2

        # 3. auto_unwedge=False skips pre-launch unwedge AND skips retry.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            SshError("SSH command failed (exit 124): timed out"),
        ]
        with pytest.raises(SshError, match="exit 124"):
            bridge.launch_app(SAMPLE_UDID, "com.x10x.app", auto_unwedge=False)
        assert ssh.run.call_count == 1
        assert "xpcproxy_sim" not in ssh.run.call_args_list[0].args[0]

        # Validation rejects bool for auto_unwedge / min_age / max_rss / include_daemons.
        with pytest.raises(IphoneBridgeError, match="auto_unwedge"):
            bridge.launch_app(SAMPLE_UDID, "com.x10x.app", auto_unwedge="yes")  # type: ignore[arg-type]
        with pytest.raises(IphoneBridgeError, match="min_age_seconds"):
            bridge.unwedge_launchers(SAMPLE_UDID, min_age_seconds=True)  # type: ignore[arg-type]
        with pytest.raises(IphoneBridgeError, match="max_rss_kb"):
            bridge.unwedge_launchers(SAMPLE_UDID, max_rss_kb=0)

    def test_set_posture_wait_booted_flag_settle_validation_and_timeout_no_clamp(self) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        duo_enum = TestWave4IphoneDuoTimeoutAndDebloatHardening.SAMPLE_DUO_ENUMERATE

        # wait_booted=True respects caller timeout=25.0 (no upward clamping to 120s).
        ssh.run.side_effect = [_completed(""), _completed(duo_enum), _completed(""), _completed("")]
        with patch("simbox.iphone._sleep") as mock_sleep:
            bridge.set_posture(SAMPLE_UDID, "folded", timeout=25.0, settle_seconds=0.5)
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(35.0)
        assert f"bootstatus {SAMPLE_UDID} -b" in ssh.run.call_args_list[0].args[0]
        mock_sleep.assert_called_once_with(0.5)

        # wait_booted=False skips bootstatus entirely.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [_completed(duo_enum), _completed(""), _completed("")]
        with patch("simbox.iphone._sleep") as mock_sleep:
            bridge.set_posture(SAMPLE_UDID, "folded", wait_booted=False, settle_seconds=0.0)
        assert ssh.run.call_count == 3
        mock_sleep.assert_not_called()

        for bad_settle in (True, -1.0, 31.0, float("nan"), float("inf"), 10**400):
            with pytest.raises(IphoneBridgeError, match="settle_seconds"):
                bridge.set_posture(SAMPLE_UDID, "folded", settle_seconds=bad_settle)  # type: ignore[arg-type]
        with pytest.raises(IphoneBridgeError, match="wait_booted"):
            bridge.set_posture(SAMPLE_UDID, "folded", wait_booted="yes")  # type: ignore[arg-type]

    def test_wait_ready_fails_fast_on_repeated_permission_denied(self, tmp_path: Path) -> None:
        client = GuestSshClient(SshConfig(port=2222, known_hosts_file=tmp_path / "known_hosts"))
        with (
            patch.object(
                client,
                "run",
                side_effect=SshError(
                    "SSH command failed (exit 255): "
                    "simbox@127.0.0.1: Permission denied (publickey)."
                ),
            ) as mock_run,
            pytest.raises(SshError, match="rejected authentication"),
        ):
            client.wait_ready(timeout_seconds=120.0, poll_interval=0.0)
        assert mock_run.call_count == 3

        # Non-auth errors keep retrying and reset auth counter.
        with patch.object(
            client,
            "run",
            side_effect=[
                SshError("Permission denied (publickey)"),
                SshError("Connection refused"),
                SshError("Permission denied (publickey)"),
                _completed(""),
            ],
        ) as mock_run2:
            assert client.wait_ready(timeout_seconds=10.0, poll_interval=0.0) is True
        assert mock_run2.call_count == 4

    def test_reverse_tunnel_argv_dual_stack_and_validation(self, tmp_path: Path) -> None:
        from simbox.iphone import parse_tunnel_port_spec

        assert parse_tunnel_port_spec("8081") == (8081, 8081)
        assert parse_tunnel_port_spec("8000:8001") == (8000, 8001)
        for bad in ("", "-R", "0", "70000", "8081:bad", "8081:8082:8083", "8081\n"):
            with pytest.raises(SshError):
                parse_tunnel_port_spec(bad)

        client = GuestSshClient(
            SshConfig(
                port=2222,
                identity_file=tmp_path / "id_ed25519",
                known_hosts_file=tmp_path / "known_hosts",
            )
        )
        argv = client.build_reverse_tunnel_argv(["8081", "8000"])
        assert "-N" in argv
        assert "ExitOnForwardFailure=yes" in argv
        assert "127.0.0.1:8081:127.0.0.1:8081" in argv
        assert "[::1]:8081:127.0.0.1:8081" in argv
        assert "127.0.0.1:8000:127.0.0.1:8000" in argv
        assert "[::1]:8000:127.0.0.1:8000" in argv
        # Must not enable ControlMaster on a dedicated -N tunnel process.
        assert not any(tok.startswith("ControlMaster=") for tok in argv)

        argv_v4 = client.build_reverse_tunnel_argv(["8081"], dual_stack=False)
        assert "127.0.0.1:8081:127.0.0.1:8081" in argv_v4
        assert "[::1]:8081:127.0.0.1:8081" not in argv_v4

        with pytest.raises(SshError, match="Duplicate guest"):
            client.build_reverse_tunnel_argv(["8081:8081", "9000:8081"])

    def test_debloat_script_user_domain_gui_fallback_direct_simctl_and_reboot_note(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        call_log = tmp_path / "calls.log"
        call_log.write_text("", encoding="utf-8")

        # launchctl fails on user/ domain to verify automatic gui/ fallback.
        (bin_dir / "launchctl").write_text(
            f'#!/bin/sh\necho "launchctl $*" >> {shlex.quote(str(call_log))}\n'
            'case "$2" in user/*) exit 125 ;; esac\nexit 0\n',
            encoding="utf-8",
        )
        (bin_dir / "launchctl").chmod(0o755)
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\n'
            'if [ "$1" = "true" ]; then exit 0; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sudo").chmod(0o755)
        (bin_dir / "system_profiler").write_text(
            "#!/bin/sh\nprintf 'Audio:\\n\\n    Devices:\\n'\nexit 0\n",
            encoding="utf-8",
        )
        (bin_dir / "system_profiler").chmod(0o755)
        # Stub pgrep -x to report audiomxd still running (SIP) -> triggers reboot note!
        (bin_dir / "pgrep").write_text(
            '#!/bin/sh\nif [ "$1" = "-x" ] && [ "$2" = "audiomxd" ]; then\n'
            "  echo 378\n  exit 0\nfi\nexit 1\n",
            encoding="utf-8",
        )
        (bin_dir / "pgrep").chmod(0o755)
        for tool in ("mdutil", "defaults", "pmset"):
            p = bin_dir / tool
            p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            p.chmod(0o755)
        (bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
        (bin_dir / "sysctl").chmod(0o755)

        direct_simctl = tmp_path / "direct-simctl"
        direct_simctl.write_text(
            f'#!/bin/sh\necho "direct-simctl $*" >> {shlex.quote(str(call_log))}\n'
            'if [ "$1" = "list" ]; then\n'
            '  printf "== Devices ==\\n-- iOS 27.2 --\\n'
            '    iPhone 18 Pro (321C7A4F-A29B-4152-A194-3EE04F3AA3B6) (Booted)\\n"\n'
            "fi\nexit 0\n",
            encoding="utf-8",
        )
        direct_simctl.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        env.pop("SIMBOX_DISABLE_DIRECT_SIMCTL", None)
        env["SIMBOX_SIMCTL_BIN"] = str(direct_simctl)
        env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "etc_ssh")
        env["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "state")

        proc = subprocess.run(
            _bash_compat32_argv("-s", "--"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        calls = call_log.read_text(encoding="utf-8")
        sim_u = "321C7A4F-A29B-4152-A194-3EE04F3AA3B6"
        assert "direct-simctl list devices booted" in calls
        assert (
            f"direct-simctl spawn {sim_u} launchctl disable user/foreground/com.apple.corespeechd"
        ) in calls
        assert (
            f"direct-simctl spawn {sim_u} launchctl disable "
            "user/foreground/com.apple.intelligenceplatformd"
        ) in calls
        assert "launchctl disable gui/" in calls
        assert "Reboot note: still-running disabled system daemon(s) under SIP" in proc.stdout
        assert "  ! com.apple.audiomxd" in proc.stdout

    def test_unwedge_script_handles_spaced_runtime_path_spoofs_malformed_ps_and_failed_kill(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import _build_unwedge_shell_script, parse_unwedge_output

        target_udid = "321C7A4F-A29B-4152-A194-3EE04F3AA3B6"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        kill_log = tmp_path / "kill.log"
        kill_log.write_text("", encoding="utf-8")

        (bin_dir / "id").write_text("#!/bin/sh\necho 501\n", encoding="utf-8")
        (bin_dir / "id").chmod(0o755)
        ps_comm_lines = "\n".join(
            [
                # Real macOS launchd_sim path WITH spaces AND a hyphen token in Xcode path
                (
                    "805 1 501 24000 05:00 "
                    "/Applications/Xcode - Beta.app/Contents/Developer/Platforms/"
                    "iPhoneOS.platform/Library/Developer/CoreSimulator/Profiles/Runtimes/"
                    "iOS 27.2.simruntime/Contents/Resources/RuntimeRoot/sbin/launchd_sim"
                ),
                # Spoofed non-launchd_sim process mentioning launchd_sim in an argument
                "850 1 501 24000 05:00 /usr/bin/python3",
                # Spoofed process with flag before launchd_sim
                "851 1 501 12000 05:00 /usr/bin/grep",
                # Real wedged child of 805 -> MUST be killed
                (
                    "1035 805 501 352 05:06 "
                    "/Applications/Xcode - Beta.app/Contents/Developer/Platforms/"
                    "iPhoneOS.platform/Library/Developer/CoreSimulator/Profiles/Runtimes/"
                    "iOS 27.2.simruntime/Contents/Resources/RuntimeRoot/usr/libexec/xpcproxy_sim"
                ),
                # Real wedged child of 805 where kill fails (simulates already-exited PID)
                "1036 805 501 352 05:06 xpcproxy_sim",
                # Spoofed child of real launchd_sim whose comm is /bin/sh (NOT xpcproxy_sim)
                "1039 805 501 352 05:06 /bin/sh",
                # Child of spoofed parent 850 -> MUST NOT be killed
                "1040 850 501 352 05:06 xpcproxy_sim",
                # Malformed ps rows (pid=0, rss=-, malformed etime) -> MUST NOT be killed
                "0 805 501 352 05:06 xpcproxy_sim",
                "1041 805 501 - 05:06 xpcproxy_sim",
                "1042 805 501 352 bad-time xpcproxy_sim",
                "1043 805 501 352 1-2-3 xpcproxy_sim",
            ]
        )
        ps_args_lines = "\n".join(
            [
                (
                    "805 1 501 "
                    "/Applications/Xcode - Beta.app/Contents/Developer/Platforms/"
                    "iPhoneOS.platform/Library/Developer/CoreSimulator/Profiles/Runtimes/"
                    "iOS 27.2.simruntime/Contents/Resources/RuntimeRoot/sbin/launchd_sim "
                    f"/Users/simbox/Devices/{target_udid}/data/var/run/launchd_bootstrap.plist"
                ),
                (
                    "850 1 501 /usr/bin/python3 helper.py "
                    "iOS 27.2.simruntime/Contents/Resources/RuntimeRoot/sbin/launchd_sim "
                    f"{target_udid}"
                ),
                "851 1 501 /usr/bin/grep -F /sbin/launchd_sim /tmp/log",
                "1035 805 501 xpcproxy_sim UIKitApplication:com.apple.Spotlight",
                "1036 805 501 xpcproxy_sim UIKitApplication:com.apple.Gone",
                "1039 805 501 /bin/sh foo.app/xpcproxy_sim UIKitApplication:com.apple.Spoofed",
                "1040 850 501 xpcproxy_sim UIKitApplication:com.apple.SpoofedParent",
                "0 805 501 xpcproxy_sim UIKitApplication:com.apple.ZeroPid",
                "1041 805 501 xpcproxy_sim UIKitApplication:com.apple.DashRss",
                "1042 805 501 xpcproxy_sim UIKitApplication:com.apple.BadTime",
                "1043 805 501 xpcproxy_sim UIKitApplication:com.apple.BadDash",
            ]
        )
        (bin_dir / "ps").write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            f"  *comm=*) cat <<'EOF'\n{ps_comm_lines}\nEOF\n  ;;\n"
            f"  *args=*) cat <<'EOF'\n{ps_args_lines}\nEOF\n  ;;\n"
            "  *) exit 2 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        (bin_dir / "ps").chmod(0o755)
        env = _controlled_bash_env(bin_dir)

        # Simulate kill failing on PID 1036 (e.g. ESRCH) while succeeding on 1035.
        log_fn = (
            'kill() { echo "kill $*" >> '
            f"{shlex.quote(str(kill_log))}; "
            'if [ "$2" = "1036" ]; then return 1; fi; return 0; }; '
        )
        script = log_fn + _build_unwedge_shell_script(
            min_age_seconds=15,
            max_rss_kb=4096,
            include_daemons=False,
            udid=target_udid,
        )
        proc = subprocess.run(
            _bash_compat32_argv("-c", script),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        res = parse_unwedge_output(proc.stdout, target_udid)
        # Only 1035 succeeded; 1036 failed kill so must NOT be reported in killed_pids.
        assert res.killed_pids == (1035,)
        assert res.killed_labels == ("UIKitApplication:com.apple.Spotlight",)
        kills = kill_log.read_text(encoding="utf-8").splitlines()
        assert "kill -KILL 1035" in kills
        assert "kill -CONT 1035" in kills
        assert not any("1039" in line for line in kills)
        assert not any("1040" in line for line in kills)
        assert not any(" 0" in line for line in kills)
        assert not any("1041" in line for line in kills)
        assert not any("1042" in line for line in kills)
        assert not any("1043" in line for line in kills)

        # Failing ps (either comm= or args=) must fail closed with non-zero exit code.
        (bin_dir / "ps").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "ps").chmod(0o755)
        proc_fail = subprocess.run(
            _bash_compat32_argv("-c", _build_unwedge_shell_script(udid=target_udid)),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc_fail.returncode != 0

        (bin_dir / "ps").write_text(
            '#!/bin/sh\ncase "$*" in *args=*) exit 1 ;; *) echo "" ;; esac\n',
            encoding="utf-8",
        )
        (bin_dir / "ps").chmod(0o755)
        proc_fail_args = subprocess.run(
            _bash_compat32_argv("-c", _build_unwedge_shell_script(udid=target_udid)),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc_fail_args.returncode != 0

    def test_debloat_user_and_gui_sigterm_and_direct_simctl_dir_isolation(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        call_log = tmp_path / "calls.log"
        call_log.write_text("", encoding="utf-8")

        (bin_dir / "launchctl").write_text(
            f'#!/bin/sh\necho "launchctl $*" >> {shlex.quote(str(call_log))}\nexit 0\n',
            encoding="utf-8",
        )
        (bin_dir / "launchctl").chmod(0o755)
        (bin_dir / "xcrun").write_text(
            f'#!/bin/sh\necho "xcrun $*" >> {shlex.quote(str(call_log))}\nexit 0\n',
            encoding="utf-8",
        )
        (bin_dir / "xcrun").chmod(0o755)
        (bin_dir / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "sudo").chmod(0o755)
        (bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
        (bin_dir / "sysctl").chmod(0o755)
        for tool in ("mdutil", "defaults", "pmset"):
            p = bin_dir / tool
            p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            p.chmod(0o755)

        # Point SIMBOX_SIMCTL_BIN to a directory (executable bit set) -> must be rejected
        # and fall back to xcrun simctl!
        fake_dir = tmp_path / "not-a-file-simctl"
        fake_dir.mkdir()
        env = _controlled_bash_env(bin_dir)
        env["SIMBOX_SIMCTL_BIN"] = str(fake_dir)
        env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "etc_ssh")
        env["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "state")

        proc = subprocess.run(
            _bash_compat32_argv("-s", "--"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        calls = call_log.read_text(encoding="utf-8")
        assert "xcrun simctl list devices booted" in calls
        # When user/ disable succeeds, SIGTERM is sent to BOTH user/ and gui/ domains.
        assert "launchctl kill SIGTERM user/" in calls
        assert "launchctl kill SIGTERM gui/" in calls

    def test_wave6_round1_validation_and_timeout_classifier_edge_cases(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import (
            SimulatorDevice,
            _is_guest_timeout_error,
            resolve_simulator_device,
        )

        # 1. resolve_simulator_device honors prefer_booted=False on iPad alias & rejects non-str
        devices = [
            SimulatorDevice(
                udid="11111111-1111-1111-1111-111111111111",
                name="iPad Pro 13-inch (M5)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="22222222-2222-2222-2222-222222222222",
                name="iPad Pro 13-inch (M5) (16GB)",
                state="Booted",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
        ]
        assert (
            resolve_simulator_device(devices, "ipad-13", prefer_booted=True).name
            == "iPad Pro 13-inch (M5) (16GB)"
        )
        assert (
            resolve_simulator_device(devices, "ipad-13", prefer_booted=False).name
            == "iPad Pro 13-inch (M5)"
        )
        with pytest.raises(IphoneBridgeError, match="non-empty UDID"):
            resolve_simulator_device(devices, 123)  # type: ignore[arg-type]

        # 2. _is_guest_timeout_error matches ONLY anchored exit-124 / guest timeout errors
        assert _is_guest_timeout_error("SSH command failed (exit 124): timed out")
        assert _is_guest_timeout_error("SSH command failed (exit 124)")
        assert _is_guest_timeout_error("simbox: guest command timed out after 60s")
        assert not _is_guest_timeout_error("SSH command timed out after 70s")
        assert not _is_guest_timeout_error("SSH streaming command timed out after 70s")
        assert not _is_guest_timeout_error("SSH command failed (exit 255): connection timed out")
        assert not _is_guest_timeout_error("SSH command failed (exit 1): stderr mentioned exit 124")
        assert not _is_guest_timeout_error(
            "SSH command failed (exit 1): helper reported (exit 124): something"
        )
        assert not _is_guest_timeout_error(
            "SSH command failed (exit 1): An error was encountered processing the command "
            "(domain=NSPOSIXErrorDomain, code=60): Operation timed out"
        )
        assert not _is_guest_timeout_error(
            "SSH command failed (exit 60): launch timed out waiting for app"
        )
        assert not _is_guest_timeout_error(
            "SSH command failed (exit 1): simbox: guest command timed out"
        )

        # 2b. _simctl_cmd honors SIMBOX_DISABLE_DIRECT_SIMCTL=1 and SIMBOX_SIMCTL_BIN=xcrun
        from simbox.iphone import _simctl_cmd

        simctl_snippet = _simctl_cmd("help")
        assert "SIMBOX_DISABLE_DIRECT_SIMCTL:-0" in simctl_snippet
        assert "SIMBOX_SIMCTL_BIN:-" in simctl_snippet
        bin_dir = tmp_path / "simctl_bin"
        bin_dir.mkdir()
        (bin_dir / "xcrun").write_text("#!/bin/sh\necho STUB_XCRUN_$*\n", encoding="utf-8")
        (bin_dir / "xcrun").chmod(0o755)
        proc_simctl = subprocess.run(
            _bash_compat32_argv("-c", simctl_snippet),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=10,
            check=False,
        )
        assert proc_simctl.returncode == 0
        assert proc_simctl.stdout.strip() == "STUB_XCRUN_simctl help"

        # 3. launch_app does NOT unwedge or retry on SSH transport timeout (exit 255 / host timeout)
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        ssh.run.side_effect = [SshError("SSH command timed out after 70s")]
        with pytest.raises(SshError, match="timed out after 70s"):
            bridge.launch_app(SAMPLE_UDID, "com.x10x.app")
        assert ssh.run.call_count == 1

        # 4. unwedge_launchers validates oversized ints & bools upfront before ssh.run
        ssh.reset_mock(side_effect=True)
        for bad_min in (True, -1, 10**5000):
            with pytest.raises(IphoneBridgeError, match="min_age_seconds"):
                bridge.unwedge_launchers(SAMPLE_UDID, min_age_seconds=bad_min)  # type: ignore[arg-type]
        for bad_rss in (True, 0, -5, 10**5000):
            with pytest.raises(IphoneBridgeError, match="max_rss_kb"):
                bridge.unwedge_launchers(SAMPLE_UDID, max_rss_kb=bad_rss)  # type: ignore[arg-type]
        with pytest.raises(IphoneBridgeError, match="include_daemons"):
            bridge.unwedge_launchers(SAMPLE_UDID, include_daemons="yes")  # type: ignore[arg-type]
        ssh.run.assert_not_called()

        # 5. build_reverse_tunnel_argv rejects str/non-iterable port_specs cleanly
        client = GuestSshClient(SshConfig(port=2222, known_hosts_file=tmp_path / "known_hosts"))
        for bad_specs in ("8081", 123, b"8081"):
            with pytest.raises(SshError, match="port specification"):
                client.build_reverse_tunnel_argv(bad_specs)  # type: ignore[arg-type]

        # 6. wait_ready fails fast on "Too many authentication failures"
        with (
            patch.object(
                client,
                "run",
                side_effect=SshError(
                    "SSH command failed (exit 255): Received disconnect: "
                    "Too many authentication failures"
                ),
            ) as mock_run,
            pytest.raises(SshError, match="rejected authentication"),
        ):
            client.wait_ready(timeout_seconds=120.0, poll_interval=0.0)
        assert mock_run.call_count == 3

    def test_coderabbit_fixes_booted_ambiguity_lone_udid_preflight_budget_and_bootstrap_timeout(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import _build_unwedge_shell_script, parse_unwedge_output

        # 1. _build_unwedge_shell_script refuses unresolved "booted"
        with pytest.raises(IphoneBridgeError, match="Resolve 'booted'"):
            _build_unwedge_shell_script(udid="booted")

        # 2. Two booted simulators -> launch_app("booted"), open_url("booted"),
        # and unwedge_launchers("booted") fail BEFORE sending any kill signals.
        two_booted_json = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "iPhone 18 Pro",
                            "state": "Booted",
                            "isAvailable": True,
                        },
                        {
                            "udid": SAMPLE_UDID_2,
                            "name": "iPhone Duo",
                            "state": "Booted",
                            "isAvailable": True,
                        },
                    ]
                }
            }
        )
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        for fn in (
            lambda: bridge.launch_app("booted", "com.x10x.app"),
            lambda: bridge.open_url("booted", "https://example.com"),
            lambda: bridge.unwedge_launchers("booted"),
        ):
            ssh.reset_mock(side_effect=True)
            ssh.run.side_effect = [_completed(two_booted_json)]
            with pytest.raises(IphoneBridgeError, match="Multiple booted"):
                fn()
            # Only list_devices ran; zero unwedge/simctl commands were sent!
            assert ssh.run.call_count == 1
            assert "list devices --json" in ssh.run.call_args.args[0]

        # 3. Explicit UDID unwedge skips cleanup when lone launchd_sim has NO UUID in argv
        bin_dir = tmp_path / "lone_bin"
        bin_dir.mkdir()
        kill_log = tmp_path / "lone_kill.log"
        kill_log.write_text("", encoding="utf-8")
        (bin_dir / "id").write_text("#!/bin/sh\necho 501\n", encoding="utf-8")
        (bin_dir / "id").chmod(0o755)
        (bin_dir / "ps").write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            "  *comm=*) printf '805 1 501 24000 05:00 /Library/Developer/launchd_sim\\n"
            "1035 805 501 352 05:06 xpcproxy_sim\\n' ;;\n"
            "  *args=*) printf '805 1 501 /Library/Developer/launchd_sim\\n"
            "1035 805 501 xpcproxy_sim UIKitApplication:com.apple.OtherSim\\n' ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        (bin_dir / "ps").chmod(0o755)
        log_fn = f'kill() {{ echo "kill $*" >> {shlex.quote(str(kill_log))}; return 0; }}; '
        proc_lone = subprocess.run(
            _bash_compat32_argv(
                "-c",
                log_fn + _build_unwedge_shell_script(udid=SAMPLE_UDID, include_daemons=True),
            ),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=10,
            check=False,
        )
        assert proc_lone.returncode == 0, proc_lone.stderr
        res_lone = parse_unwedge_output(proc_lone.stdout, SAMPLE_UDID)
        assert res_lone.killed_pids == ()
        assert res_lone.scanned == 0
        assert res_lone.skipped_reason == "no_matching_launchd_sim"
        assert res_lone.to_dict()["skipped_reason"] == "no_matching_launchd_sim"
        assert kill_log.read_text(encoding="utf-8") == ""

        # 4. Slow preflight ps scan times out under its own bounded budget and STILL runs launch!
        slow_bin = tmp_path / "slow_bin"
        slow_bin.mkdir()
        (slow_bin / "id").write_text("#!/bin/sh\necho 501\n", encoding="utf-8")
        (slow_bin / "id").chmod(0o755)
        (slow_bin / "ps").write_text("#!/bin/sh\nsleep 20\n", encoding="utf-8")
        (slow_bin / "ps").chmod(0o755)
        (slow_bin / "xcrun").write_text(
            "#!/bin/sh\necho LAUNCHED_OK\nexit 0\n",
            encoding="utf-8",
        )
        (slow_bin / "xcrun").chmod(0o755)
        ssh.reset_mock(side_effect=True)
        captured_cmds: list[str] = []

        def _capture(cmd: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            captured_cmds.append(cmd)
            return _completed("com.x10x.app: 42\n")

        ssh.run.side_effect = _capture
        bridge.launch_app(SAMPLE_UDID, "com.x10x.app", timeout=1.0)
        assert len(captured_cmds) == 1
        # Run the generated remote command directly with a hung `ps` -> preflight times out in 1s,
        # `|| true` swallows it, and `xcrun simctl launch` STILL executes and succeeds!
        proc_slow = subprocess.run(
            _bash_compat32_argv("-c", captured_cmds[0]),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(slow_bin),
            timeout=10,
            check=False,
        )
        assert proc_slow.returncode == 0, proc_slow.stderr
        assert "LAUNCHED_OK" in proc_slow.stdout

        # 5. bootstrap-simulator.sh MUST NOT create a simulator when `list devices --json` fails!
        bs_res = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        with importlib.resources.as_file(bs_res) as bs_path:
            bs_text = bs_path.read_text(encoding="utf-8")
        bs_bin = tmp_path / "bs_bin"
        bs_bin.mkdir()
        bs_log = tmp_path / "bs_calls.log"
        bs_log.write_text("", encoding="utf-8")
        (bs_bin / "xcrun").write_text(
            f'#!/bin/sh\necho "xcrun $*" >> {shlex.quote(str(bs_log))}\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  echo \'{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true,'
            '"supportedDeviceTypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro",'
            '"name":"iPhone 18 Pro"}]}]}\'\n'
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        (bs_bin / "xcrun").chmod(0o755)
        (bs_bin / "sw_vers").write_text("#!/bin/sh\necho 27.2.1\n", encoding="utf-8")
        (bs_bin / "sw_vers").chmod(0o755)
        (bs_bin / "uname").write_text("#!/bin/sh\necho arm64\n", encoding="utf-8")
        (bs_bin / "uname").chmod(0o755)
        (bs_bin / "xcode-select").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bs_bin / "xcode-select").chmod(0o755)
        (bs_bin / "xcodebuild").write_text("#!/bin/sh\necho Xcode 27.2\n", encoding="utf-8")
        (bs_bin / "xcodebuild").chmod(0o755)
        (bs_bin / "sudo").write_text(
            f'#!/bin/sh\necho "sudo $*" >> {shlex.quote(str(bs_log))}\nexit 1\n',
            encoding="utf-8",
        )
        (bs_bin / "sudo").chmod(0o755)
        _write_python3_wrapper(bs_bin)
        bs_env = _controlled_bash_env(bs_bin)
        bs_proc = subprocess.run(
            _bash_compat32_argv("-s", "--", "--name", "iPhone 18 Pro"),
            input=bs_text,
            capture_output=True,
            text=True,
            env=bs_env,
            timeout=15,
            check=False,
        )
        assert bs_proc.returncode == 0, bs_proc.stderr
        bs_payload = json.loads(bs_proc.stdout)
        assert bs_payload["simulator"]["boot_status"] == "device_discovery_failed"
        assert bs_payload["simulator"]["created"] is False
        bs_calls = bs_log.read_text(encoding="utf-8")
        assert "create" not in bs_calls
        assert "sudo" not in bs_calls

        # 6. When device discovery fails for "booted", launch_app / open_url skip signaling
        # and still execute the action with "booted", bounded by caller timeout (not 90s).
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            SshError("SSH command failed (exit 124): simbox: guest command timed out after 1s"),
            _completed("com.x10x.app: 77\n"),
        ]
        assert bridge.launch_app("booted", "com.x10x.app", timeout=1.0) == "com.x10x.app: 77"
        assert ssh.run.call_count == 2
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(11.0)
        assert "xpcproxy_sim" not in ssh.run.call_args_list[1].args[0]
        assert "simctl launch booted com.x10x.app" in ssh.run.call_args_list[1].args[0]

        # 7. Two-stage host timeout covers preflight + action + grace + both watchdogs' allowance.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [_completed("com.x10x.app: 88\n")]
        bridge.launch_app(SAMPLE_UDID, "com.x10x.app", timeout=60.0)
        assert ssh.run.call_args.kwargs["timeout"] >= 81.0
