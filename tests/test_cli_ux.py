"""Unit tests for CLI UX: logging flags, NO_COLOR, completions, version, and exit codes."""

from __future__ import annotations

import io
import logging
import shutil
import subprocess
from unittest.mock import patch

import pytest

import simbox
from simbox.cli import build_parser, main
from simbox.cli.completion import SUPPORTED_SHELLS, generate_completion
from simbox.errors import (
    EngineInstallError,
    ExitCode,
    HostCheckError,
    IphoneBridgeError,
    SimboxError,
    SshError,
    classify_error_exit_code,
)
from simbox.logging_setup import configure_logging, resolve_log_level, should_use_color


class TestLoggingAndColor:
    def test_resolve_log_level_mapping(self) -> None:
        assert resolve_log_level() == logging.WARNING
        assert resolve_log_level(verbose=1) == logging.INFO
        assert resolve_log_level(verbose=2) == logging.DEBUG
        assert resolve_log_level(debug=True) == logging.DEBUG
        assert resolve_log_level(quiet=True) == logging.ERROR

    def test_no_color_and_non_tty_disable_ansi(self, monkeypatch: pytest.MonkeyPatch) -> None:
        buf = io.StringIO()
        assert should_use_color(buf) is False

        class _FakeTty(io.StringIO):
            def isatty(self) -> bool:
                return True

        tty = _FakeTty()
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("TERM", "xterm-256color")
        assert should_use_color(tty) is True

        monkeypatch.setenv("NO_COLOR", "1")
        assert should_use_color(tty) is False

        monkeypatch.delenv("NO_COLOR")
        monkeypatch.setenv("TERM", "dumb")
        assert should_use_color(tty) is False

    def test_configure_logging_is_idempotent_and_respects_verbosity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        buf = io.StringIO()
        assert configure_logging(verbose=1, stream=buf) == logging.INFO
        assert configure_logging(debug=True, stream=buf) == logging.DEBUG

        pkg_logger = logging.getLogger("simbox")
        cli_handlers = [h for h in pkg_logger.handlers if getattr(h, "_simbox_cli_handler", False)]
        assert len(cli_handlers) == 1

        pkg_logger.debug("diagnostic message")
        assert "DEBUG [simbox] diagnostic message" in buf.getvalue()
        assert "\033[" not in buf.getvalue()


class TestShellCompletions:
    @pytest.mark.parametrize("shell", SUPPORTED_SHELLS)
    def test_generate_completion_contains_subcommands(
        self, shell: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main(["completion", shell])
        assert rc == 0
        out = capsys.readouterr().out
        assert "simbox" in out
        for expected in ("doctor", "vm", "iphone", "native", "turbo", "dev", "completion"):
            assert expected in out

    def test_bash_completion_passes_bash_syntax_check(self) -> None:
        script = generate_completion(build_parser(), "bash")
        bash = shutil.which("bash") or "/bin/bash"
        proc = subprocess.run(
            [bash, "-n"],
            input=script,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    def test_invalid_shell_raises_simbox_error(self) -> None:
        with pytest.raises(SimboxError, match="Unsupported shell"):
            generate_completion(build_parser(), "powershell")


class TestVersionAndStructuredExitCodes:
    def test_version_subcommand_and_flag(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert simbox.__version__ == simbox.get_version()
        assert main(["version"]) == 0
        assert capsys.readouterr().out.strip() == f"simbox {simbox.__version__}"

        with pytest.raises(SystemExit) as excinfo:
            main(["--version"])
        assert excinfo.value.code == 0
        assert capsys.readouterr().out.strip() == f"simbox {simbox.__version__}"

    def test_classify_error_exit_code(self) -> None:
        assert classify_error_exit_code(HostCheckError("host")) is ExitCode.HOST_UNREADY
        assert classify_error_exit_code(EngineInstallError("eng")) is ExitCode.MISSING_ENGINE
        assert classify_error_exit_code(IphoneBridgeError("sim")) is ExitCode.GUEST_ERROR
        assert classify_error_exit_code(SshError("ssh")) is ExitCode.GUEST_ERROR
        assert classify_error_exit_code(SimboxError("gen")) is ExitCode.GENERAL_ERROR

    def test_structured_exit_codes_opt_in_preserves_default_contract(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch("simbox.cli.run_doctor", side_effect=HostCheckError("missing kvm")):
            monkeypatch.delenv("SIMBOX_STRUCTURED_EXIT_CODES", raising=False)
            assert main(["doctor"]) == 1
            capsys.readouterr()

            monkeypatch.setenv("SIMBOX_STRUCTURED_EXIT_CODES", "1")
            assert main(["doctor"]) == int(ExitCode.HOST_UNREADY)
            capsys.readouterr()

        with patch("simbox.cli.get_engine_status", side_effect=EngineInstallError("no engine")):
            monkeypatch.setenv("SIMBOX_STRUCTURED_EXIT_CODES", "1")
            assert main(["engine", "status"]) == int(ExitCode.MISSING_ENGINE)
            capsys.readouterr()
