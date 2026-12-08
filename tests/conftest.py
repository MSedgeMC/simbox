from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_host_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate every test from host HOME, XDG_DATA_HOME, SIMBOX_HOME, /opt/reims-vgpu, and PATH."""
    fake_home = tmp_path / "_isolated_home"
    fake_xdg = tmp_path / "_isolated_xdg"
    fake_opt = tmp_path / "_isolated_opt_reims"
    fake_home.mkdir(parents=True, exist_ok=True)
    fake_xdg.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg))
    monkeypatch.delenv("SIMBOX_HOME", raising=False)
    monkeypatch.setattr("simbox.paths._OPT_REIMS_DIR", fake_opt)
    monkeypatch.setattr("simbox.paths.shutil.which", lambda _name: None)
