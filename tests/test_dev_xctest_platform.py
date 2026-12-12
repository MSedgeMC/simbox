"""`simbox dev status` must gate `ready_sim` on the XCTest platform `x86sim test` loads."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from simbox.paths import SimboxPaths
from simbox.turbo import NativeTurboClient
from simbox.turbo.dev import annotate_dev_status, probe_xctest_platform


def _make_fake_exe(tmp_path: Path) -> Path:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    return exe


def _status_doc(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": 2,
        "mode": "full",
        "pieces": [
            {"id": "sdk", "title": "iOS SDK", "state": "ok", "detail": "iPhoneSimulator", "fix": ""}
        ],
        "platforms": ["iPhoneSimulator"],
        "ready_sim": True,
        "ready_device": True,
    }
    doc.update(overrides)
    return doc


def _x86sim_sdks() -> Path:
    return Path(os.environ["XDG_DATA_HOME"]) / "x86sim" / "sdks"


def _install_xctest_platform(root: Path, *, framework: bool = True) -> Path:
    platform = root / "iPhoneSimulator.platform"
    target = platform / "Developer" / "Library" / "Frameworks"
    if framework:
        target = target / "XCTest.framework"
    target.mkdir(parents=True)
    return platform


def _piece(doc: dict[str, Any], piece_id: str) -> dict[str, Any]:
    matches = [p for p in doc["pieces"] if isinstance(p, dict) and p.get("id") == piece_id]
    assert len(matches) == 1, f"expected exactly one {piece_id!r} piece, got {matches}"
    return matches[0]


def _stub_dev_status(monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any]) -> list[list[str]]:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")

    monkeypatch.setattr("subprocess.run", fake_run)
    return calls


def _client(tmp_path: Path) -> NativeTurboClient:
    return NativeTurboClient(
        paths=SimboxPaths(home=tmp_path / "simbox_home"),
        binary_path=_make_fake_exe(tmp_path),
    )


def test_dev_status_reports_missing_xctest_platform(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reported bug: x86sim says ready_sim, but no XCTest platform exists on disk."""
    calls = _stub_dev_status(monkeypatch, _status_doc())

    doc = _client(tmp_path).dev_status()

    assert calls and calls[0][1:] == ["dev", "status", "--json"]
    assert doc["ready_sim"] is False
    assert doc["reason"] == "xctest_platform_missing"
    assert "fetch-platform" in doc["hint"]
    piece = _piece(doc, "xctest-platform")
    assert piece["state"] == "missing"
    assert "fetch-platform" in piece["fix"]
    # Unrelated x86sim readiness pieces are preserved untouched.
    assert _piece(doc, "sdk")["state"] == "ok"


def test_dev_status_ready_sim_true_when_xctest_platform_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    platform = _install_xctest_platform(_x86sim_sdks())
    _stub_dev_status(monkeypatch, _status_doc())

    doc = _client(tmp_path).dev_status()

    assert doc["ready_sim"] is True
    assert "reason" not in doc
    piece = _piece(doc, "xctest-platform")
    assert piece["state"] == "ok"
    assert str(platform) in piece["detail"]


def test_dev_status_honours_xctest_platforms_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    override = tmp_path / "Xcode" / "Contents" / "Developer" / "Platforms"
    platform = _install_xctest_platform(override)
    monkeypatch.setenv("X86SIM_XCTEST_PLATFORMS", str(override))
    _stub_dev_status(monkeypatch, _status_doc())

    doc = _client(tmp_path).dev_status()

    assert doc["ready_sim"] is True
    assert str(platform) in _piece(doc, "xctest-platform")["detail"]


def test_dev_status_falls_back_when_override_lacks_xctest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An override that does not hold XCTest must not hide a usable x86sim sdks copy."""
    override = tmp_path / "stale-platforms"
    _install_xctest_platform(override, framework=False)
    monkeypatch.setenv("X86SIM_XCTEST_PLATFORMS", str(override))
    platform = _install_xctest_platform(_x86sim_sdks())
    _stub_dev_status(monkeypatch, _status_doc())

    doc = _client(tmp_path).dev_status()

    assert doc["ready_sim"] is True
    assert str(platform) in _piece(doc, "xctest-platform")["detail"]


def test_probe_rejects_platform_without_xctest_framework(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    platform = _install_xctest_platform(_x86sim_sdks(), framework=False)
    probe = probe_xctest_platform()

    assert probe.available is False
    assert probe.platform_dir is None
    assert platform in probe.searched


def test_probe_accepts_platform_dir_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    platform = _install_xctest_platform(tmp_path / "platforms")
    monkeypatch.setenv("X86SIM_XCTEST_PLATFORMS", str(platform))

    probe = probe_xctest_platform()

    assert probe.available is True
    assert probe.platform_dir == platform.resolve()


def test_probe_ignores_unusable_override_and_falls_back(tmp_path: Path) -> None:
    platform = _install_xctest_platform(_x86sim_sdks())

    probe = probe_xctest_platform({"X86SIM_XCTEST_PLATFORMS": "bad\x00path"})

    assert probe.available is True
    assert probe.platform_dir == platform.resolve()


def test_dev_status_uses_x86sim_data_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = tmp_path / "custom-x86sim-data"
    platform = _install_xctest_platform(data / "sdks")
    monkeypatch.setenv("X86SIM_DATA", str(data))
    _stub_dev_status(monkeypatch, _status_doc())

    doc = _client(tmp_path).dev_status()

    assert doc["ready_sim"] is True
    assert str(platform) in _piece(doc, "xctest-platform")["detail"]


def test_dev_status_keeps_existing_not_ready_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_dev_status(monkeypatch, _status_doc(ready_sim=False))

    doc = _client(tmp_path).dev_status()

    assert doc["ready_sim"] is False
    assert "reason" not in doc
    assert _piece(doc, "xctest-platform")["state"] == "missing"


def test_annotate_replaces_an_existing_xctest_piece(tmp_path: Path) -> None:
    """A future x86sim piece with the same id must be updated, never duplicated."""
    doc = _status_doc(pieces=[{"id": "xctest-platform", "state": "ok", "detail": "stale"}])

    annotated = annotate_dev_status(doc)

    assert len([p for p in annotated["pieces"] if p.get("id") == "xctest-platform"]) == 1
    assert _piece(annotated, "xctest-platform")["state"] == "missing"
    assert annotated["ready_sim"] is False
