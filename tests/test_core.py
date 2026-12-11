"""Unit tests for simbox.core shared infrastructure modules."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import sys
import tarfile
from pathlib import Path

import pytest

from simbox.core.archive import (
    parse_sha256sums,
    safe_extract_tar_gz,
    verify_sha256,
)
from simbox.core.fs import (
    atomic_write_json,
    atomic_write_text,
    ensure_free_disk_space,
    read_bounded_regular_bytes,
)
from simbox.core.host import is_software_vulkan_gpu, parse_mount_fstype
from simbox.core.net import (
    ALLOWED_API_HOSTS,
    ALLOWED_DOWNLOAD_HOSTS,
    validate_https_url,
)
from simbox.core.subproc import c_locale_env, run_argv
from simbox.core.validate import (
    has_control_chars,
    validate_int_range,
    validate_port,
    validate_positive_timeout,
    validate_safe_segment,
    validate_ssh_user,
    validate_vm_name,
)
from simbox.errors import (
    ChecksumMismatchError,
    DiskSpaceError,
    EngineInstallError,
    IphoneBridgeError,
    SubprocessError,
    UnsafeArchiveError,
    VmError,
)


class TestCoreValidate:
    def test_control_chars_and_ports(self) -> None:
        assert has_control_chars("ok") is False
        assert has_control_chars("bad\x00name") is True
        assert has_control_chars("bad\nname") is True
        assert has_control_chars("bad\x7fname") is True

        assert validate_port(2222) == 2222
        assert validate_port(1) == 1
        assert validate_port(65535) == 65535
        for bad_port in (0, 65536, True, "2222"):
            with pytest.raises((ValueError, VmError)):
                validate_port(bad_port)  # type: ignore[arg-type]

    def test_vm_name_and_safe_segment(self) -> None:
        assert validate_vm_name("macos27-arm64") == "macos27-arm64"
        with pytest.raises(VmError, match="Invalid VM name"):
            validate_vm_name("../escape")
        with pytest.raises(VmError, match="Invalid VM name"):
            validate_vm_name("-leading-dash")

        assert validate_safe_segment("v0.12.6", label="tag") == "v0.12.6"
        with pytest.raises(EngineInstallError, match="tag"):
            validate_safe_segment("a/b", label="tag")
        with pytest.raises(EngineInstallError, match="tag"):
            validate_safe_segment("..", label="tag")

    def test_int_range_timeout_and_ssh_user(self) -> None:
        assert validate_int_range(4, label="cpus", minimum=1, maximum=64) == 4
        with pytest.raises(IphoneBridgeError, match="cpus"):
            validate_int_range(True, label="cpus", minimum=1, maximum=64)
        with pytest.raises(IphoneBridgeError, match="cpus"):
            validate_int_range(0, label="cpus", minimum=1, maximum=64)

        assert validate_positive_timeout(12.5, label="timeout") == 12.5
        for bad in (0, -1, float("nan"), float("inf"), True):
            with pytest.raises(VmError, match="timeout"):
                validate_positive_timeout(bad, label="timeout")  # type: ignore[arg-type]

        assert validate_ssh_user("simbox") == "simbox"
        with pytest.raises(VmError, match="SSH"):
            validate_ssh_user("bad user")


class TestCoreFs:
    def test_atomic_write_text_and_json_and_bounded_read(self, tmp_path: Path) -> None:
        txt = tmp_path / "sub" / "hello.txt"
        atomic_write_text(txt, "world\n")
        assert read_bounded_regular_bytes(txt, 1024) == b"world\n"

        with pytest.raises(OSError, match="exceeds"):
            read_bounded_regular_bytes(txt, 3)

        js = tmp_path / "data.json"
        atomic_write_json(js, {"ok": True, "count": 2})
        assert b'"ok": true' in read_bounded_regular_bytes(js, 1024)

        with pytest.raises(ValueError, match=r"NaN|JSON"):
            atomic_write_json(js, {"bad": float("nan")})

    def test_bounded_read_rejects_symlink_by_default(self, tmp_path: Path) -> None:
        target = tmp_path / "real.txt"
        target.write_text("secret", encoding="utf-8")
        link = tmp_path / "link.txt"
        link.symlink_to(target)

        with pytest.raises(OSError, match=r"(?i)too many levels|symlink|loop"):
            read_bounded_regular_bytes(link, 1024)
        assert read_bounded_regular_bytes(link, 1024, follow_symlinks=True) == b"secret"

    def test_ensure_disk_space_guard(self, tmp_path: Path) -> None:
        ensure_free_disk_space(tmp_path, 1)
        with pytest.raises(DiskSpaceError, match="Insufficient free disk space"):
            ensure_free_disk_space(tmp_path, 10**18)


class TestCoreNetAndArchive:
    def test_validate_https_url_allowlist(self) -> None:
        url = "https://api.github.com/repos/x86sim/x86sim/releases"
        assert validate_https_url(url, allowed_hosts=ALLOWED_API_HOSTS) == url

        with pytest.raises(EngineInstallError, match="HTTPS"):
            validate_https_url(
                "http://api.github.com/repos/x86sim/x86sim/releases",
                allowed_hosts=ALLOWED_API_HOSTS,
            )
        with pytest.raises(EngineInstallError, match="untrusted host"):
            validate_https_url(
                "https://evil.example.com/payload.tar.gz",
                allowed_hosts=ALLOWED_DOWNLOAD_HOSTS,
            )

    def test_validate_https_url_rejects_non_default_and_malformed_ports(self) -> None:
        default_port_url = "https://api.github.com:443/repos/x86sim/x86sim/releases"
        assert validate_https_url(default_port_url, allowed_hosts=ALLOWED_API_HOSTS) == (
            default_port_url
        )

        for bad_url in (
            "https://api.github.com:8443/repos/x86sim/x86sim/releases",
            "https://api.github.com:80/repos/x86sim/x86sim/releases",
            "https://api.github.com:bad/repos/x86sim/x86sim/releases",
            "https://api.github.com:99999/repos/x86sim/x86sim/releases",
        ):
            with pytest.raises(EngineInstallError, match=r"[Pp]ort"):
                validate_https_url(bad_url, allowed_hosts=ALLOWED_API_HOSTS)

    def test_sha256_and_safe_extract(self, tmp_path: Path) -> None:
        payload = tmp_path / "artifact.bin"
        payload.write_bytes(b"simbox-core-payload")
        digest = hashlib.sha256(b"simbox-core-payload").hexdigest()

        parsed = parse_sha256sums(f"{digest}  artifact.bin\n")
        assert parsed == {"artifact.bin": digest}
        assert verify_sha256(payload, digest) == digest

        with pytest.raises(ChecksumMismatchError, match="SHA-256 mismatch"):
            verify_sha256(payload, "0" * 64)

        tar_path = tmp_path / "good.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            info = tarfile.TarInfo("bin/tool")
            data = b"#!/bin/sh\necho ok\n"
            info.size = len(data)
            info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))

        out_dir = tmp_path / "out"
        safe_extract_tar_gz(tar_path, out_dir)
        extracted = out_dir / "bin" / "tool"
        assert extracted.is_file()
        assert stat.S_IMODE(os.lstat(extracted).st_mode) == 0o755

        bad_tar = tmp_path / "traversal.tar.gz"
        with tarfile.open(bad_tar, "w:gz") as tf:
            info = tarfile.TarInfo("../escape.txt")
            data = b"nope"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(bad_tar, tmp_path / "bad_out")


class TestCoreSubprocAndHost:
    def test_c_locale_env_and_run_argv(self) -> None:
        env = c_locale_env()
        assert env["LC_ALL"] == "C"

        proc = run_argv([sys.executable, "-c", "print('hello')"], timeout=10)
        assert proc.returncode == 0
        assert proc.stdout.strip() == "hello"

        with pytest.raises(SubprocessError, match="timed out"):
            run_argv([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)

    def test_vulkan_gpu_and_mount_fstype_helpers(self) -> None:
        assert (
            is_software_vulkan_gpu({"device_name": "llvmpipe (LLVM 19.1.0)", "device_type": "CPU"})
            is True
        )
        assert (
            is_software_vulkan_gpu(
                {"device_name": "NVIDIA GeForce RTX 4080", "device_type": "DISCRETE_GPU"}
            )
            is False
        )

        mounts = (
            "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n"
            "/dev/nvme0n1p3 /home btrfs rw,compress=zstd:3 0 0\n"
        )
        assert parse_mount_fstype(mounts, Path("/home/user/vms")) == "btrfs"
        assert parse_mount_fstype(mounts, Path("/var/lib")) == "ext4"

    def test_review_fixes_long_names_empty_argv_timeout_and_download_cleanup(
        self, tmp_path: Path
    ) -> None:
        from simbox.core.fs import atomic_update_symlink
        from simbox.core.net import download_https_file

        # 240-char filename must not hit ENAMETOOLONG when staging temp file/symlink.
        long_file = tmp_path / ("a" * 240)
        atomic_write_text(long_file, "ok")
        assert long_file.read_text(encoding="utf-8") == "ok"

        long_link = tmp_path / ("b" * 240)
        atomic_update_symlink(long_link, long_file)
        assert long_link.is_symlink() and long_link.readlink() == long_file

        # Empty argv raises cleanly instead of IndexError.
        with pytest.raises(SubprocessError, match="must not be empty"):
            run_argv([])

        # Timeout preserves stdout emitted before timeout.
        with pytest.raises(SubprocessError) as excinfo:
            run_argv(
                [
                    sys.executable,
                    "-c",
                    "import sys, time; print('partial', flush=True); time.sleep(5)",
                ],
                timeout=0.3,
            )
        assert "partial" in excinfo.value.stdout

        # Failed opener.open() must NOT delete an existing dest_path.
        existing = tmp_path / "existing.bin"
        existing.write_bytes(b"keep-me")

        class _BoomOpener:
            def open(self, *_args: object, **_kwargs: object) -> object:
                raise OSError("network unreachable")

        with pytest.raises(EngineInstallError, match="Failed to download"):
            download_https_file(
                "https://github.com/x86sim/x86sim/releases/download/v0.12.6/a.AppImage",
                existing,
                opener_factory=lambda _hosts: _BoomOpener(),
            )
        assert existing.read_bytes() == b"keep-me"
