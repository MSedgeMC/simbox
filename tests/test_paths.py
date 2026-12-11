from __future__ import annotations

from pathlib import Path

import pytest

from simbox.errors import SimboxError
from simbox.paths import SIMBOX_HOME_ENV, SimboxPaths


class TestSimboxHomeResolution:
    def test_unexpandable_simbox_home_override_raises_structured_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(SIMBOX_HOME_ENV, "~simbox_nonexistent_user_999999/simbox")
        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV):
            SimboxPaths()

    def test_tilde_simbox_home_override_expands_against_home(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv(SIMBOX_HOME_ENV, "~/custom-simbox")
        assert SimboxPaths().home == tmp_path / "custom-simbox"
