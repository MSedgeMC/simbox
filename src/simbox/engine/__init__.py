"""reims-vgpu engine management: status, library checks, prebuilt & source installs."""

from __future__ import annotations

from typing import Any

from simbox.core.archive import parse_sha256sums, safe_extract_tar_gz, verify_sha256
from simbox.core.fs import (
    atomic_update_symlink,
    remove_path_force,
    try_atomic_dir_exchange,
)
from simbox.core.net import (
    ALLOWED_API_HOSTS,
    ALLOWED_DOWNLOAD_HOSTS,
    MAX_ARCHIVE_DOWNLOAD_BYTES,
    MAX_CHECKSUMS_BYTES,
    USER_AGENT,
    build_url_opener,
    get_redirect_handler_class,
    read_bounded_stream,
    validate_https_url,
)
from simbox.core.validate import validate_safe_segment
from simbox.engine.libs import (
    check_engine_libs,
    detect_spice_openssl_mismatch,
    parse_ldd_missing,
    should_disable_spice_for_source_build,
)
from simbox.engine.models import (
    MAX_ARCHIVE_MEMBERS,
    MAX_ARCHIVE_UNCOMPRESSED_BYTES,
    MAX_RELEASES_JSON_BYTES,
    MIN_INSTALL_FREE_BYTES,
    REIMS_RELEASES_API,
    REIMS_REPO_URL,
    EngineStatus,
    LibCheckResult,
    QemuRsPatchResult,
    ReleaseAsset,
    ReleaseInfo,
)
from simbox.engine.prebuilt import install_prebuilt_engine, select_linux_x86_64_release
from simbox.engine.source_build import install_engine_from_source
from simbox.engine.status import get_engine_status


def __getattr__(name: str) -> Any:
    if name == "_AllowlistedRedirectHandler":
        return get_redirect_handler_class()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | {"_AllowlistedRedirectHandler"})


__all__ = [
    "ALLOWED_API_HOSTS",
    "ALLOWED_DOWNLOAD_HOSTS",
    "MAX_ARCHIVE_DOWNLOAD_BYTES",
    "MAX_ARCHIVE_MEMBERS",
    "MAX_ARCHIVE_UNCOMPRESSED_BYTES",
    "MAX_CHECKSUMS_BYTES",
    "MAX_RELEASES_JSON_BYTES",
    "MIN_INSTALL_FREE_BYTES",
    "REIMS_RELEASES_API",
    "REIMS_REPO_URL",
    "USER_AGENT",
    "EngineStatus",
    "LibCheckResult",
    "QemuRsPatchResult",
    "ReleaseAsset",
    "ReleaseInfo",
    "atomic_update_symlink",
    "build_url_opener",
    "check_engine_libs",
    "detect_spice_openssl_mismatch",
    "get_engine_status",
    "get_redirect_handler_class",
    "install_engine_from_source",
    "install_prebuilt_engine",
    "parse_ldd_missing",
    "parse_sha256sums",
    "read_bounded_stream",
    "remove_path_force",
    "safe_extract_tar_gz",
    "select_linux_x86_64_release",
    "should_disable_spice_for_source_build",
    "try_atomic_dir_exchange",
    "validate_https_url",
    "validate_safe_segment",
    "verify_sha256",
]
