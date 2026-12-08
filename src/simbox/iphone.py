from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import os
import re
import secrets
import shlex
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simbox.errors import IphoneBridgeError, SshError
from simbox.paths import SimboxPaths
from simbox.vm import validate_vm_name

_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,63}\Z")
_SSH_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
_REMOTE_PATH_RE = re.compile(r"^[A-Za-z0-9_./~+-][A-Za-z0-9_./@~+-]{0,511}\Z")

_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")
_URL_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s\x00-\x1f\x7f]+\Z")

_ENV_PROBE_CMD = (
    "printf 'MACOS_VERSION=%s\\n' \"$(sw_vers -productVersion 2>/dev/null || true)\"; "
    "printf 'MACOS_BUILD=%s\\n' \"$(sw_vers -buildVersion 2>/dev/null || true)\"; "
    "printf 'ARCH=%s\\n' \"$(uname -m 2>/dev/null || true)\"; "
    "XCODE_VER=$(xcodebuild -version 2>/dev/null | head -n 1 || true); "
    "printf 'XCODE_VERSION=%s\\n' \"$XCODE_VER\"; "
    "if RUNTIMES_OUT=$(xcrun simctl list runtimes --json 2>/dev/null); then "
    "printf 'SIMCTL_AVAILABLE=1\\n'; "
    "printf 'RUNTIMES_JSON_BEGIN\\n'; "
    "printf '%s\\n' \"$RUNTIMES_OUT\"; "
    "printf 'RUNTIMES_JSON_END\\n'; "
    "else "
    "printf 'SIMCTL_AVAILABLE=0\\n'; "
    "fi"
)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_local_path_raw(
    path: Path | str, field_name: str, *, err_cls: type[Exception]
) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw or _has_control_chars(raw):
        raise err_cls(f"Invalid {field_name}: {raw!r}")
    return Path(raw)


def _validate_ssh_config_path(path: Path, field_name: str) -> Path:
    raw = str(path)
    if not raw or raw.startswith("-") or _has_control_chars(raw):
        raise SshError(f"Invalid {field_name}: {raw!r}")
    expanded = Path(raw).expanduser()
    expanded_str = str(expanded)
    if (
        not expanded_str
        or expanded_str.startswith("-")
        or _has_control_chars(expanded_str)
        or '"' in expanded_str
        or "%" in expanded_str
    ):
        raise SshError(
            f"Invalid {field_name}: {expanded_str!r}",
            hint=(
                "SSH config paths must not start with '-' or contain control characters, "
                "double quotes, or '%' tokens."
            ),
        )
    return expanded


def _quote_ssh_option_path(path: Path) -> str:
    text = str(path)
    if any(ch.isspace() for ch in text):
        return f'"{text}"'
    return text


def _validate_ssh_host(host: str) -> str:
    if (
        not isinstance(host, str)
        or not host
        or host.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host)
        or "@" in host
        or "/" in host
    ):
        raise SshError(
            f"Invalid SSH host {host!r}",
            hint="Use a valid hostname or IP address without leading '-' or whitespace.",
        )
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not _SSH_HOST_RE.match(host):
        raise SshError(
            f"Invalid SSH host {host!r}",
            hint="Host must be a valid IP address or DNS hostname.",
        )
    return host


def _validate_ssh_user(user: str) -> str:
    if not isinstance(user, str) or not _SSH_USER_RE.match(user):
        raise SshError(
            f"Invalid SSH username {user!r}",
            hint="Username must match ^[a-z_][a-z0-9_.-]{0,63}$.",
        )
    return user


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise SshError(f"SSH port must be an integer between 1 and 65535, got {port!r}")
    return port


def _validate_timeout_int(timeout: int) -> int:
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not (1 <= timeout <= 600):
        raise SshError(f"connect_timeout must be an integer between 1 and 600, got {timeout!r}")
    return timeout


def _validate_optional_ssh_path(value: Path | None, field_name: str) -> Path | None:
    if value is None:
        return None
    return _validate_ssh_config_path(value, field_name)


def _validate_remote_path(remote_path: str) -> str:
    if (
        not isinstance(remote_path, str)
        or not remote_path
        or remote_path.startswith("-")
        or "\x00" in remote_path
        or ".." in remote_path.split("/")
        or not _REMOTE_PATH_RE.match(remote_path)
    ):
        raise SshError(f"Invalid remote path {remote_path!r}")
    return remote_path


def validate_udid(udid: str) -> str:
    """Validate an iOS Simulator target (`booted` or canonical UUID)."""
    if not isinstance(udid, str) or not udid:
        raise IphoneBridgeError(f"Invalid simulator UDID {udid!r}")
    if udid == "booted" or _UUID_RE.match(udid):
        return udid
    raise IphoneBridgeError(
        f"Invalid simulator UDID {udid!r}",
        hint="Expected 'booted' or a standard UUID (e.g. 12345678-1234-1234-1234-1234567890AB).",
    )


def validate_bundle_id(bundle_id: str) -> str:
    """Validate an iOS application bundle identifier."""
    if not isinstance(bundle_id, str) or not _BUNDLE_ID_RE.match(bundle_id):
        raise IphoneBridgeError(
            f"Invalid bundle ID {bundle_id!r}",
            hint="Bundle IDs must match ^[A-Za-z0-9][A-Za-z0-9._-]{1,254}$.",
        )
    return bundle_id


def validate_open_url(url: str) -> str:
    """Validate a URL or custom scheme deep link for `simctl openurl`."""
    if not isinstance(url, str) or not _URL_SCHEME_RE.match(url):
        raise IphoneBridgeError(
            f"Invalid URL {url!r}",
            hint="Expected a valid URL with scheme (e.g. https://..., exp://..., myapp://...).",
        )
    return url


@dataclass(frozen=True)
class SshConfig:
    """Validated SSH connection settings for a macOS guest VM."""

    host: str = "127.0.0.1"
    port: int = 2222
    user: str = "simbox"
    identity_file: Path | None = None
    known_hosts_file: Path | None = None
    connect_timeout: int = 10

    def __post_init__(self) -> None:
        _validate_ssh_host(self.host)
        _validate_port(self.port)
        _validate_ssh_user(self.user)
        _validate_timeout_int(self.connect_timeout)
        norm_identity = _validate_optional_ssh_path(self.identity_file, "identity_file")
        norm_known_hosts = _validate_optional_ssh_path(self.known_hosts_file, "known_hosts_file")
        object.__setattr__(self, "identity_file", norm_identity)
        object.__setattr__(self, "known_hosts_file", norm_known_hosts)


class GuestSshClient:
    """Safe, non-interactive OpenSSH / SCP control plane client for macOS guests."""

    def __init__(self, config: SshConfig) -> None:
        self.config = config

    @property
    def known_hosts_path(self) -> Path:
        if self.config.known_hosts_file is not None:
            return _validate_ssh_config_path(self.config.known_hosts_file, "known_hosts_file")
        return _validate_ssh_config_path(SimboxPaths().home / "known_hosts", "known_hosts_file")

    def _common_options(self) -> list[str]:
        opts = [
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self.config.connect_timeout}",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={_quote_ssh_option_path(self.known_hosts_path)}",
            "-o",
            "LogLevel=ERROR",
        ]
        if self.config.identity_file is not None:
            identity = _validate_ssh_config_path(self.config.identity_file, "identity_file")
            opts.extend(["-o", "IdentitiesOnly=yes", "-i", str(identity)])
        return opts

    def _target(self) -> str:
        return f"{self.config.user}@{self.config.host}"

    def _scp_target(self) -> str:
        try:
            addr = ipaddress.ip_address(self.config.host)
            if isinstance(addr, ipaddress.IPv6Address):
                return f"{self.config.user}@[{self.config.host}]"
        except ValueError:
            pass
        return f"{self.config.user}@{self.config.host}"

    def build_ssh_argv(self, remote_cmd: str) -> list[str]:
        """Build a safe ssh argv list with option-injection protection."""
        if not isinstance(remote_cmd, str) or not remote_cmd or "\x00" in remote_cmd:
            raise SshError("remote_cmd must be a non-empty string without NUL bytes")
        return [
            "ssh",
            *self._common_options(),
            "-p",
            str(self.config.port),
            "--",
            self._target(),
            remote_cmd,
        ]

    def build_scp_to_guest_argv(
        self,
        local_path: Path,
        remote_path: str,
        *,
        recursive: bool = False,
    ) -> list[str]:
        """Build a safe scp upload argv list."""
        clean_remote = _validate_remote_path(remote_path)
        raw_local = _validate_local_path_raw(local_path, "local path", err_cls=SshError)
        resolved_local = raw_local.expanduser().resolve()
        if _has_control_chars(str(resolved_local)):
            raise SshError(f"Invalid local path {local_path!r}")
        argv = ["scp", *self._common_options(), "-P", str(self.config.port)]
        if recursive:
            argv.append("-r")
        argv.extend(["--", str(resolved_local), f"{self._scp_target()}:{clean_remote}"])
        return argv

    def build_scp_from_guest_argv(self, remote_path: str, local_path: Path) -> list[str]:
        """Build a safe scp download argv list."""
        clean_remote = _validate_remote_path(remote_path)
        raw_local = _validate_local_path_raw(local_path, "local path", err_cls=SshError)
        resolved_local = raw_local.expanduser().resolve()
        if _has_control_chars(str(resolved_local)):
            raise SshError(f"Invalid local path {local_path!r}")
        return [
            "scp",
            *self._common_options(),
            "-P",
            str(self.config.port),
            "--",
            f"{self._scp_target()}:{clean_remote}",
            str(resolved_local),
        ]

    def _exec(
        self,
        argv: list[str],
        *,
        timeout: float,
        action: str,
    ) -> subprocess.CompletedProcess[str]:
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise SshError(f"timeout must be a finite number > 0, got {timeout!r}")

        self.known_hosts_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                env={**os.environ, "LC_ALL": "C"},
                timeout=float(timeout),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SshError(
                f"{action} timed out after {timeout:.0f}s",
                hint=(
                    f"Verify SSH is enabled in the macOS guest and port {self.config.port} "
                    "is forwarded."
                ),
            ) from exc
        except OSError as exc:
            raise SshError(f"Failed to run {argv[0]} for {action}: {exc}") from exc

        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
            raise SshError(
                f"{action} failed (exit {proc.returncode}): {detail}",
                hint=(
                    f"Verify Remote Login (SSH) is enabled on {self._target()}:{self.config.port} "
                    "and key-based auth is configured."
                ),
            )
        return proc

    def run(self, remote_cmd: str, *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
        """Run a command inside the guest over SSH."""
        argv = self.build_ssh_argv(remote_cmd)
        return self._exec(argv, timeout=timeout, action="SSH command")

    def copy_to_guest(
        self,
        local_path: Path,
        remote_path: str,
        *,
        recursive: bool = False,
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[str]:
        """Copy a local file or directory into the macOS guest over SCP."""
        src = _validate_local_path_raw(local_path, "local path", err_cls=SshError).expanduser()
        if not src.exists():
            raise SshError(f"Local path does not exist: {src}")
        if src.is_dir() and not recursive:
            raise SshError(f"Local path {src} is a directory; pass recursive=True to copy it")
        argv = self.build_scp_to_guest_argv(src, remote_path, recursive=recursive)
        return self._exec(argv, timeout=timeout, action=f"SCP upload to {remote_path}")

    def copy_from_guest(
        self,
        remote_path: str,
        local_path: Path,
        *,
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[str]:
        """Copy a remote file from the macOS guest to local_path over SCP."""
        dest = _validate_local_path_raw(local_path, "local path", err_cls=SshError).expanduser()
        dest.parent.mkdir(parents=True, exist_ok=True)
        argv = self.build_scp_from_guest_argv(remote_path, dest)
        return self._exec(argv, timeout=timeout, action=f"SCP download from {remote_path}")

    def wait_ready(self, timeout_seconds: float = 120.0, poll_interval: float = 2.0) -> bool:
        """Poll SSH until the guest accepts a command or timeout_seconds elapses."""
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise SshError(f"timeout_seconds must be > 0, got {timeout_seconds!r}")
        if (
            isinstance(poll_interval, bool)
            or not isinstance(poll_interval, (int, float))
            or not math.isfinite(poll_interval)
            or poll_interval < 0
        ):
            raise SshError(f"poll_interval must be >= 0, got {poll_interval!r}")

        deadline = time.monotonic() + float(timeout_seconds)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            probe_timeout = min(float(self.config.connect_timeout) + 5.0, remaining)
            try:
                self.run("true", timeout=max(1.0, probe_timeout))
                return True
            except SshError:
                remaining_after = deadline - time.monotonic()
                if remaining_after <= 0:
                    return False
                if poll_interval > 0:
                    time.sleep(min(float(poll_interval), remaining_after))


@dataclass(frozen=True)
class SimulatorDevice:
    """Single iOS Simulator device discovered via `xcrun simctl list devices --json`."""

    udid: str
    name: str
    state: str
    runtime: str
    is_available: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "udid": self.udid,
            "name": self.name,
            "state": self.state,
            "runtime": self.runtime,
            "is_available": self.is_available,
        }


@dataclass(frozen=True)
class GuestEnvironmentInfo:
    """Summary of the macOS guest OS, Xcode toolchain, and iOS Simulator runtimes."""

    macos_version: str
    macos_build: str
    arch: str
    xcode_version: str | None
    simctl_available: bool
    runtimes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "macos_version": self.macos_version,
            "macos_build": self.macos_build,
            "arch": self.arch,
            "xcode_version": self.xcode_version,
            "simctl_available": self.simctl_available,
            "runtimes": list(self.runtimes),
        }


def parse_simctl_devices(json_text: str) -> list[SimulatorDevice]:
    """Parse `xcrun simctl list devices --json` output into SimulatorDevice objects."""
    try:
        payload = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise IphoneBridgeError(f"Malformed JSON from 'xcrun simctl list devices': {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("devices"), dict):
        raise IphoneBridgeError(
            "Unexpected 'xcrun simctl list devices --json' structure: missing 'devices' object"
        )

    devices: list[SimulatorDevice] = []
    for runtime, raw_list in payload["devices"].items():
        if not isinstance(raw_list, list):
            continue
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            udid = str(item.get("udid", "")).strip()
            name = str(item.get("name", "")).strip()
            state = str(item.get("state", "Unknown")).strip()
            if not udid or not name:
                continue
            if "isAvailable" in item:
                is_available = bool(item["isAvailable"])
            else:
                avail_str = str(item.get("availability", "")).lower()
                is_available = "unavailable" not in avail_str and bool(avail_str)
            devices.append(
                SimulatorDevice(
                    udid=udid,
                    name=name,
                    state=state,
                    runtime=str(runtime),
                    is_available=is_available,
                )
            )
    return devices


def _extract_runtime_names(runtimes_json: str) -> list[str]:
    if not runtimes_json.strip():
        return []
    try:
        parsed = json.loads(runtimes_json)
    except json.JSONDecodeError:
        return []
    raw_runtimes = parsed.get("runtimes", []) if isinstance(parsed, dict) else []
    names: list[str] = []
    for item in raw_runtimes:
        if not isinstance(item, dict):
            continue
        if item.get("isAvailable") is False:
            continue
        label = str(item.get("name") or item.get("identifier") or "").strip()
        if label:
            names.append(label)
    return names


def parse_guest_environment(output: str) -> GuestEnvironmentInfo:
    """Parse either structured JSON or key-value probe output into GuestEnvironmentInfo."""
    stripped = output.strip()
    if not stripped:
        raise IphoneBridgeError("Guest environment probe returned empty output")

    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise IphoneBridgeError(f"Malformed guest environment JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise IphoneBridgeError("Expected JSON object for guest environment info")
        raw_runtimes = data.get("runtimes", [])
        runtimes = [str(r) for r in raw_runtimes] if isinstance(raw_runtimes, list) else []
        xcode_raw = data.get("xcode_version")
        return GuestEnvironmentInfo(
            macos_version=str(data.get("macos_version", "")),
            macos_build=str(data.get("macos_build", "")),
            arch=str(data.get("arch", "")),
            xcode_version=str(xcode_raw) if xcode_raw else None,
            simctl_available=bool(data.get("simctl_available", False)),
            runtimes=runtimes,
        )

    kv: dict[str, str] = {}
    in_runtimes = False
    runtime_lines: list[str] = []
    for line in output.splitlines():
        if line == "RUNTIMES_JSON_BEGIN":
            in_runtimes = True
            continue
        if line == "RUNTIMES_JSON_END":
            in_runtimes = False
            continue
        if in_runtimes:
            runtime_lines.append(line)
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            kv[key.strip()] = value.strip()

    if "MACOS_VERSION" not in kv and "ARCH" not in kv:
        raise IphoneBridgeError("Unrecognized guest environment probe output")

    xcode_ver = kv.get("XCODE_VERSION") or None
    simctl_available = kv.get("SIMCTL_AVAILABLE") == "1"
    runtimes = _extract_runtime_names("\n".join(runtime_lines)) if simctl_available else []

    return GuestEnvironmentInfo(
        macos_version=kv.get("MACOS_VERSION", ""),
        macos_build=kv.get("MACOS_BUILD", ""),
        arch=kv.get("ARCH", ""),
        xcode_version=xcode_ver,
        simctl_available=simctl_available,
        runtimes=runtimes,
    )


class IphoneBridge:
    """Control iOS Simulator devices inside a macOS VM over SSH (`xcrun simctl`)."""

    def __init__(self, ssh: GuestSshClient) -> None:
        self.ssh = ssh

    def check_environment(self) -> GuestEnvironmentInfo:
        """Inspect macOS version, architecture, Xcode, and iOS Simulator runtimes."""
        proc = self.ssh.run(_ENV_PROBE_CMD, timeout=30.0)
        return parse_guest_environment(proc.stdout)

    def list_devices(self) -> list[SimulatorDevice]:
        """List iOS Simulator devices on the macOS guest."""
        proc = self.ssh.run("xcrun simctl list devices --json", timeout=30.0)
        return parse_simctl_devices(proc.stdout)

    def _resolve_target(self, target: str) -> str:
        if not isinstance(target, str) or not target.strip():
            raise IphoneBridgeError("Simulator target must be a non-empty UDID, 'booted', or name")
        if target == "booted" or _UUID_RE.match(target):
            return validate_udid(target)

        devices = self.list_devices()
        matches = [dev for dev in devices if dev.name == target and dev.is_available]
        if not matches:
            unavailable = [dev for dev in devices if dev.name == target]
            if unavailable:
                raise IphoneBridgeError(
                    f"Simulator {target!r} exists but is marked unavailable",
                    hint="Install the matching iOS Simulator runtime in Xcode.",
                )
            available_names = sorted({dev.name for dev in devices if dev.is_available})
            preview = ", ".join(available_names[:6]) if available_names else "none"
            raise IphoneBridgeError(
                f"No available iOS Simulator named {target!r}",
                hint=f"Available simulators: {preview}. Run 'simbox iphone list <VM>'.",
            )
        if len(matches) > 1:
            booted = [dev for dev in matches if dev.state.lower() == "booted"]
            if len(booted) == 1:
                return validate_udid(booted[0].udid)
            udids = ", ".join(dev.udid for dev in matches)
            raise IphoneBridgeError(
                f"Multiple available simulators match {target!r}: {udids}",
                hint="Specify the simulator's exact UDID instead of its name.",
            )
        return validate_udid(matches[0].udid)

    def boot(self, target: str) -> str:
        """Boot an iOS Simulator by UDID or exact device name."""
        udid = self._resolve_target(target)
        try:
            proc = self.ssh.run(f"xcrun simctl boot {shlex.quote(udid)}", timeout=120.0)
            return proc.stdout.strip() or f"Booted simulator {udid}"
        except SshError as exc:
            if "current state: booted" in exc.message.lower():
                return f"Simulator {udid} is already booted"
            raise

    def shutdown(self, target: str) -> str:
        """Shut down an iOS Simulator by UDID, 'booted', or exact device name."""
        udid = self._resolve_target(target)
        try:
            proc = self.ssh.run(f"xcrun simctl shutdown {shlex.quote(udid)}", timeout=60.0)
            return proc.stdout.strip() or f"Shut down simulator {udid}"
        except SshError as exc:
            if "current state: shutdown" in exc.message.lower():
                return f"Simulator {udid} is already shut down"
            raise

    def install_app(self, target: str, local_app_bundle: Path) -> str:
        """Upload a local simulator-built .app bundle directory, install via simctl, clean up."""
        raw_path = _validate_local_path_raw(
            local_app_bundle, "app bundle path", err_cls=IphoneBridgeError
        )
        app_path = raw_path.expanduser().resolve()
        if not app_path.exists():
            raise IphoneBridgeError(f"App bundle not found: {app_path}")
        suffix = app_path.suffix.lower()
        if suffix == ".ipa":
            raise IphoneBridgeError(
                f"Unsupported .ipa archive {app_path.name!r}: 'xcrun simctl install' requires "
                "a simulator-built .app bundle directory",
                hint=(
                    "Build your app for the iOS Simulator (iphonesimulator SDK) and pass the "
                    "resulting .app directory instead of a device .ipa."
                ),
            )
        if suffix != ".app" or not app_path.is_dir():
            raise IphoneBridgeError(
                f"Unsupported app bundle {app_path.name!r}; expected a simulator-built "
                ".app bundle directory"
            )

        udid = self._resolve_target(target)
        remote_tmp = f"/tmp/simbox-app-{secrets.token_hex(8)}"
        remote_bundle = f"{remote_tmp}/app.app"
        quoted_tmp = shlex.quote(remote_tmp)

        try:
            self.ssh.run(f"mkdir -p -- {quoted_tmp} && chmod 700 -- {quoted_tmp}", timeout=30.0)
            self.ssh.copy_to_guest(
                app_path,
                remote_bundle,
                recursive=True,
                timeout=300.0,
            )
            proc = self.ssh.run(
                f"xcrun simctl install {shlex.quote(udid)} {shlex.quote(remote_bundle)}",
                timeout=180.0,
            )
            return proc.stdout.strip() or f"Installed {app_path.name} on {udid}"
        finally:
            with contextlib.suppress(SshError):
                self.ssh.run(f"rm -rf -- {quoted_tmp}", timeout=30.0)

    def launch_app(self, target: str, bundle_id: str, args: Sequence[str] = ()) -> str:
        """Launch an installed app by bundle ID inside the target simulator."""
        udid = self._resolve_target(target)
        clean_bundle = validate_bundle_id(bundle_id)
        for arg in args:
            if not isinstance(arg, str) or "\x00" in arg:
                raise IphoneBridgeError(f"Invalid launch argument: {arg!r}")
        cmd_parts = [
            "xcrun",
            "simctl",
            "launch",
            shlex.quote(udid),
            shlex.quote(clean_bundle),
            *(shlex.quote(arg) for arg in args),
        ]
        proc = self.ssh.run(" ".join(cmd_parts), timeout=60.0)
        return proc.stdout.strip()

    def open_url(self, target: str, url: str) -> str:
        """Open an HTTP/HTTPS/Expo/custom-scheme URL in the target simulator."""
        udid = self._resolve_target(target)
        clean_url = validate_open_url(url)
        proc = self.ssh.run(
            f"xcrun simctl openurl {shlex.quote(udid)} {shlex.quote(clean_url)}",
            timeout=60.0,
        )
        return proc.stdout.strip() or f"Opened {clean_url} on {udid}"

    def screenshot(self, target: str, local_out_path: Path) -> Path:
        """Capture a simulator screenshot, download atomically, and remove the remote temp file."""
        raw_out = _validate_local_path_raw(
            local_out_path, "screenshot output path", err_cls=IphoneBridgeError
        )
        udid = self._resolve_target(target)
        dest = raw_out.expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        local_tmp = dest.parent / f".{dest.name}.{secrets.token_hex(6)}.tmp"
        remote_tmp = f"/tmp/simbox-shot-{secrets.token_hex(8)}.png"

        try:
            self.ssh.run(
                f"xcrun simctl io {shlex.quote(udid)} screenshot {shlex.quote(remote_tmp)}",
                timeout=60.0,
            )
            self.ssh.copy_from_guest(remote_tmp, local_tmp, timeout=60.0)
            os.replace(local_tmp, dest)
            return dest
        finally:
            local_tmp.unlink(missing_ok=True)
            with contextlib.suppress(SshError):
                self.ssh.run(f"rm -f -- {shlex.quote(remote_tmp)}", timeout=30.0)

    def run_guest_script(
        self,
        local_script: Path,
        args: Sequence[str] = (),
        timeout: float = 300.0,
    ) -> str:
        """Upload a local bash script into a private guest temp dir, run it, and remove it."""
        raw_script = _validate_local_path_raw(
            local_script, "guest script path", err_cls=IphoneBridgeError
        )
        script_path = raw_script.expanduser()
        if not script_path.is_file():
            raise IphoneBridgeError(f"Guest script not found: {script_path}")
        for arg in args:
            if not isinstance(arg, str) or "\x00" in arg:
                raise IphoneBridgeError(f"Invalid guest script argument: {arg!r}")

        remote_dir = f"/tmp/simbox-script-{secrets.token_hex(8)}"
        remote_script = f"{remote_dir}/run.sh"
        quoted_dir = shlex.quote(remote_dir)
        try:
            self.ssh.run(f"mkdir -p -- {quoted_dir} && chmod 700 -- {quoted_dir}", timeout=30.0)
            self.ssh.copy_to_guest(script_path, remote_script, timeout=60.0)
            cmd = " ".join(
                ["bash", shlex.quote(remote_script), *(shlex.quote(arg) for arg in args)]
            )
            proc = self.ssh.run(cmd, timeout=timeout)
            return proc.stdout
        finally:
            with contextlib.suppress(SshError):
                self.ssh.run(f"rm -rf -- {quoted_dir}", timeout=30.0)


def render_ssh_config_entry(vm_name: str, ssh: SshConfig) -> str:
    """Render a clean ~/.ssh/config stanza for a simbox VM (T3 Code SSH host compatible)."""
    clean_name = validate_vm_name(vm_name)
    raw_known_hosts = (
        ssh.known_hosts_file
        if ssh.known_hosts_file is not None
        else SimboxPaths().home / "known_hosts"
    )
    known_hosts = _validate_ssh_config_path(raw_known_hosts, "known_hosts_file")
    lines = [
        f"# simbox managed macOS VM '{clean_name}' (compatible with T3 Code SSH device host)",
        f"Host simbox-{clean_name}",
        f"    HostName {ssh.host}",
        f"    Port {ssh.port}",
        f"    User {ssh.user}",
        "    StrictHostKeyChecking accept-new",
        f"    UserKnownHostsFile {_quote_ssh_option_path(known_hosts)}",
        "    ServerAliveInterval 30",
        "    ServerAliveCountMax 3",
    ]
    if ssh.identity_file is not None:
        identity = _validate_ssh_config_path(ssh.identity_file, "identity_file")
        lines.append("    IdentitiesOnly yes")
        lines.append(f"    IdentityFile {_quote_ssh_option_path(identity)}")
    lines.extend(
        [
            "    # Expose host Metro bundler (8081) inside the macOS guest Simulator:",
            "    # RemoteForward 8081 127.0.0.1:8081",
            "    # Or forward a guest service back to localhost on Linux:",
            "    # LocalForward 8081 127.0.0.1:8081",
        ]
    )
    return "\n".join(lines) + "\n"
