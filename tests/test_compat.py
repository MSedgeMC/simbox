"""Unit tests for simbox.compat upstream baseline compatibility warnings."""

from __future__ import annotations

import logging

import pytest

from simbox.compat import (
    UPSTREAM_COMPAT_BASELINES,
    check_upstream_compatibility,
    get_upstream_baseline,
    normalize_version_tag,
)


class TestUpstreamCompatibility:
    def test_baselines_present_and_aliases_resolve(self) -> None:
        assert "x86sim" in UPSTREAM_COMPAT_BASELINES
        assert "reims-vgpu" in UPSTREAM_COMPAT_BASELINES
        assert get_upstream_baseline("native") == UPSTREAM_COMPAT_BASELINES["x86sim"]
        assert get_upstream_baseline("reims") == UPSTREAM_COMPAT_BASELINES["reims-vgpu"]
        assert get_upstream_baseline("unknown-engine") is None

    def test_normalize_version_tag(self) -> None:
        assert normalize_version_tag("v0.12.6") == "0.12.6"
        assert normalize_version_tag("V0.4.0 ") == "0.4.0"
        assert normalize_version_tag("0.12.6") == "0.12.6"
        assert normalize_version_tag("") is None
        assert normalize_version_tag(None) is None

    def test_matching_baseline_emits_no_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        x86_baseline = UPSTREAM_COMPAT_BASELINES["x86sim"]
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            assert check_upstream_compatibility("x86sim", x86_baseline.verified_tag) is None
            assert check_upstream_compatibility("x86sim", x86_baseline.verified_version) is None
            assert check_upstream_compatibility("x86sim", None) is None
        assert caplog.records == []

    def test_mismatched_version_returns_and_logs_warning(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            msg = check_upstream_compatibility("x86sim", "v99.0.0")
        assert msg is not None
        assert "v99.0.0" in msg
        assert UPSTREAM_COMPAT_BASELINES["x86sim"].verified_tag in msg
        assert any("v99.0.0" in rec.getMessage() for rec in caplog.records)

    def test_emit_warning_false_suppresses_log(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            msg = check_upstream_compatibility("reims-vgpu", "v99.0.0", emit_warning=False)
        assert msg is not None
        assert caplog.records == []
