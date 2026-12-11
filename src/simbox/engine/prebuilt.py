"""Prebuilt reims-vgpu GitHub release discovery, SHA-256 verification, and atomic install."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox.core.archive import (
    parse_sha256sums,
    safe_extract_tar_gz,
    verify_sha256,
)
from simbox.core.fs import (
    atomic_update_symlink,
    atomic_write_json,
    ensure_free_disk_space,
    remove_path_force,
    try_atomic_dir_exchange,
)
from simbox.core.net import (
    ALLOWED_API_HOSTS,
    ALLOWED_DOWNLOAD_HOSTS,
    MAX_ARCHIVE_DOWNLOAD_BYTES,
    MAX_CHECKSUMS_BYTES,
    build_url_opener,
    download_https_file,
    fetch_github_releases,
    get_redirect_handler_class,
    read_bounded_stream,
    validate_https_url,
)
from simbox.core.validate import validate_safe_segment
from simbox.engine.models import (
    BIN_COMPANION_TOOLS,
    MIN_INSTALL_FREE_BYTES,
    REIMS_RELEASES_API,
    EngineStatus,
    ReleaseAsset,
    ReleaseInfo,
)
from simbox.engine.status import get_engine_status, source_manifest_path
from simbox.errors import EngineInstallError
from simbox.paths import SimboxPaths

_source_manifest_path = source_manifest_path

_ALLOWED_API_HOSTS = ALLOWED_API_HOSTS
_ALLOWED_DOWNLOAD_HOSTS = ALLOWED_DOWNLOAD_HOSTS
_BIN_COMPANION_TOOLS = BIN_COMPANION_TOOLS
_validate_safe_segment = validate_safe_segment
_validate_https_url = validate_https_url
_get_redirect_handler_class = get_redirect_handler_class
_build_url_opener = build_url_opener
_read_bounded_stream = read_bounded_stream
_atomic_update_symlink = atomic_update_symlink
_remove_path_force = remove_path_force
_try_atomic_dir_exchange = try_atomic_dir_exchange


def _ensure_free_disk_space(target_dir: Path, min_bytes: int) -> None:
    ensure_free_disk_space(target_dir, min_bytes)


def _fetch_releases(
    api_url: str = REIMS_RELEASES_API,
    *,
    tag: str | None = None,
    timeout: float = 30.0,
) -> list[dict[str, Any]]:
    return fetch_github_releases(
        api_url,
        tag=tag,
        timeout=timeout,
        product_name="reims-vgpu",
        allowed_hosts=_ALLOWED_API_HOSTS,
        opener_factory=_build_url_opener,
        json_loader=json.loads,
    )


def _download_to_file(
    url: str,
    dest_path: Path,
    timeout: float = 120.0,
    *,
    max_bytes: int = MAX_ARCHIVE_DOWNLOAD_BYTES,
) -> Path:
    return download_https_file(
        url,
        dest_path,
        timeout=timeout,
        max_bytes=max_bytes,
        allowed_hosts=_ALLOWED_DOWNLOAD_HOSTS,
        opener_factory=_build_url_opener,
    )


def _extract_release_assets(
    release: dict[str, Any],
) -> tuple[ReleaseAsset | None, ReleaseAsset | None]:
    archive_asset: ReleaseAsset | None = None
    checksums_asset: ReleaseAsset | None = None

    for asset in release.get("assets", []):
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name", ""))
        url = str(asset.get("browser_download_url", ""))
        raw_size = asset.get("size", 0)
        size = (
            raw_size
            if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size >= 0
            else 0
        )
        if not name or not url:
            continue
        if name.startswith("reims-vgpu-") and name.endswith("-linux-x86_64.tar.gz"):
            archive_asset = ReleaseAsset(name=name, download_url=url, size=size)
        elif name == "SHA256SUMS":
            checksums_asset = ReleaseAsset(name=name, download_url=url, size=size)

    return archive_asset, checksums_asset


def _build_release_info(
    release: dict[str, Any],
    release_tag: str,
    archive_asset: ReleaseAsset,
    checksums_asset: ReleaseAsset,
) -> ReleaseInfo:
    version = release_tag.lstrip("v") or release_tag
    _validate_safe_segment(version, label="release version")
    _validate_safe_segment(archive_asset.name, label="archive asset name")
    return ReleaseInfo(
        tag=release_tag,
        version=version,
        name=str(release.get("name") or release_tag),
        archive_asset=archive_asset,
        checksums_asset=checksums_asset,
        published_at=str(release.get("published_at") or ""),
    )


def select_linux_x86_64_release(
    releases: list[dict[str, Any]],
    tag: str | None = None,
    *,
    include_prerelease: bool = False,
) -> ReleaseInfo:
    """Select the requested tag or newest release with linux-x86_64.tar.gz and SHA256SUMS."""
    if not releases:
        raise EngineInstallError("No releases returned from GitHub API")

    if tag is not None:
        for release in releases:
            if release.get("tag_name") == tag:
                archive_asset, checksums_asset = _extract_release_assets(release)
                if archive_asset is None or checksums_asset is None:
                    raise EngineInstallError(
                        f"Release {tag!r} is missing required "
                        "reims-vgpu-*-linux-x86_64.tar.gz or SHA256SUMS assets"
                    )
                return _build_release_info(release, tag, archive_asset, checksums_asset)
        raise EngineInstallError(f"Release tag {tag!r} was not found in reims-vgpu releases")

    candidates: list[ReleaseInfo] = []
    skipped_prerelease = False
    for release in releases:
        if release.get("draft"):
            continue
        release_tag = str(release.get("tag_name") or "").strip()
        if not release_tag:
            continue
        archive_asset, checksums_asset = _extract_release_assets(release)
        if archive_asset is None or checksums_asset is None:
            continue
        if release.get("prerelease") and not include_prerelease:
            skipped_prerelease = True
            continue
        candidates.append(_build_release_info(release, release_tag, archive_asset, checksums_asset))

    if not candidates:
        if skipped_prerelease and not include_prerelease:
            raise EngineInstallError(
                "No stable reims-vgpu release found (only pre-releases matched). "
                "Re-run with --prerelease or specify --tag <TAG>.",
                hint="Use 'simbox engine install --prerelease' or '--tag <TAG>'.",
            )
        raise EngineInstallError(
            "No published reims-vgpu release found with both reims-vgpu-*-linux-x86_64.tar.gz "
            "and SHA256SUMS. Try --prerelease or --tag <TAG>."
        )

    candidates.sort(key=lambda item: item.published_at or "", reverse=True)
    return candidates[0]


def _normalize_extracted_release(staging_dir: Path) -> Path:
    """Unwrap single top-level directory and ensure <release>/bin/reims-ctl is an executable."""
    entries = list(staging_dir.iterdir())
    if len(entries) == 1 and entries[0].is_dir() and not entries[0].is_symlink():
        root = entries[0]
    else:
        root = staging_dir

    bin_dir = root / "bin"
    if os.path.lexists(bin_dir) and (bin_dir.is_symlink() or not bin_dir.is_dir()):
        raise EngineInstallError(
            "Extracted reims-vgpu archive has a symlink or non-directory at bin/"
        )

    reims_ctl = bin_dir / "reims-ctl"
    if os.path.lexists(reims_ctl):
        if reims_ctl.is_symlink() or not reims_ctl.is_file():
            raise EngineInstallError(
                "Extracted bin/reims-ctl must be a regular executable file, not a symlink"
            )
        if not os.access(reims_ctl, os.X_OK):
            raise EngineInstallError("Extracted bin/reims-ctl is not executable")
        return root

    top_ctl = root / "reims-ctl"
    if os.path.lexists(top_ctl):
        if top_ctl.is_symlink() or not top_ctl.is_file():
            raise EngineInstallError(
                "Extracted reims-ctl must be a regular executable file, not a symlink"
            )
        if not os.access(top_ctl, os.X_OK):
            raise EngineInstallError("Extracted reims-ctl is not executable")
        bin_dir.mkdir(parents=True, exist_ok=True)
        shutil.move(str(top_ctl), str(reims_ctl))
        # Only relocate bin/ companions; never relocate reims-vgpu-compile out of qemu/bin/.
        for tool in _BIN_COMPANION_TOOLS:
            top_tool = root / tool
            if top_tool.is_file() and not top_tool.is_symlink():
                shutil.move(str(top_tool), str(bin_dir / tool))
        return root

    raise EngineInstallError(
        "Extracted reims-vgpu archive does not contain executable bin/reims-ctl or reims-ctl"
    )


def install_prebuilt_engine(
    paths: SimboxPaths,
    tag: str | None = None,
    force: bool = False,
    include_prerelease: bool = False,
) -> EngineStatus:
    """Download, SHA-256 verify, safely extract, and atomically activate a reims-vgpu release."""
    _ensure_free_disk_space(paths.home, MIN_INSTALL_FREE_BYTES)
    try:
        paths.ensure_dirs()
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare simbox directories under {paths.home}: {exc}",
            hint="Check directory permissions or set SIMBOX_HOME to a writable path.",
        ) from exc

    releases = _fetch_releases(tag=tag)
    release = select_linux_x86_64_release(releases, tag=tag, include_prerelease=include_prerelease)

    _validate_safe_segment(release.version, label="release version")
    _validate_safe_segment(release.archive_asset.name, label="archive asset name")

    releases_root = paths.engine_releases_dir.resolve()
    release_dir = paths.engine_releases_dir / release.version
    if release_dir.parent.resolve() != releases_root or release_dir.name != release.version:
        raise EngineInstallError(f"Resolved release path {release_dir} escapes releases directory")
    if not release_dir.is_symlink() and release_dir.resolve(strict=False).parent != releases_root:
        raise EngineInstallError(f"Resolved release path {release_dir} escapes releases directory")

    if os.path.lexists(release_dir) and not force:
        if (
            release_dir.is_dir()
            and not release_dir.is_symlink()
            and (release_dir / "bin" / "reims-ctl").is_file()
            and not (release_dir / "bin" / "reims-ctl").is_symlink()
            and os.access(release_dir / "bin" / "reims-ctl", os.X_OK)
        ):
            _atomic_update_symlink(paths.engine_current_link, Path("releases") / release.version)
            _source_manifest_path(paths).unlink(missing_ok=True)
            return get_engine_status(paths)
        raise EngineInstallError(
            f"Existing release entry {release_dir} is incomplete or invalid; re-run with --force"
        )

    try:
        download_tmp_dir = Path(
            tempfile.mkdtemp(prefix=f"reims-{release.version}-", dir=paths.downloads_dir)
        )
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to create download staging directory under {paths.downloads_dir}: {exc}",
            hint="Check directory permissions or set SIMBOX_HOME to a writable path.",
        ) from exc
    staging_dir: Path | None = None
    backup_dir: Path | None = None
    failed_dir: Path | None = None

    try:
        checksums_path = _download_to_file(
            release.checksums_asset.download_url,
            download_tmp_dir / "SHA256SUMS",
            timeout=30.0,
            max_bytes=MAX_CHECKSUMS_BYTES,
        )
        try:
            checksums_text = checksums_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise EngineInstallError(f"Failed to read downloaded SHA256SUMS: {exc}") from exc

        checksums = parse_sha256sums(checksums_text)
        expected_sha256 = checksums.get(release.archive_asset.name)
        if expected_sha256 is None:
            raise EngineInstallError(
                f"SHA256SUMS does not contain an entry for {release.archive_asset.name!r}"
            )

        archive_path = _download_to_file(
            release.archive_asset.download_url,
            download_tmp_dir / release.archive_asset.name,
            timeout=300.0,
            max_bytes=MAX_ARCHIVE_DOWNLOAD_BYTES,
        )
        verified_sha256 = verify_sha256(archive_path, expected_sha256)

        staging_dir = Path(
            tempfile.mkdtemp(prefix=f".stage-{release.version}-", dir=paths.engine_releases_dir)
        )
        safe_extract_tar_gz(archive_path, staging_dir)
        normalized_root = _normalize_extracted_release(staging_dir)

        manifest_payload = {
            "version": release.version,
            "tag": release.tag,
            "sha256": verified_sha256,
            "installed_at": datetime.now(UTC).isoformat(),
            "source": "prebuilt",
            "archive_name": release.archive_asset.name,
        }
        atomic_write_json(normalized_root / "engine-manifest.json", manifest_payload)

        exchanged = False
        had_existing = os.path.lexists(release_dir)
        if had_existing:
            if release_dir.is_dir() and not release_dir.is_symlink():
                exchanged = _try_atomic_dir_exchange(normalized_root, release_dir)
            if exchanged:
                # normalized_root now holds the previous release_dir contents.
                backup_dir = normalized_root
            else:
                backup_dir = paths.engine_releases_dir / (
                    f".backup-{release.version}-{secrets.token_hex(4)}"
                )
                os.rename(release_dir, backup_dir)

        try:
            if not exchanged:
                os.rename(normalized_root, release_dir)
            _atomic_update_symlink(paths.engine_current_link, Path("releases") / release.version)
        except BaseException:
            if backup_dir is not None and os.path.lexists(backup_dir):
                restored = False
                if (
                    exchanged
                    and os.path.lexists(release_dir)
                    and release_dir.is_dir()
                    and not release_dir.is_symlink()
                ):
                    restored = _try_atomic_dir_exchange(backup_dir, release_dir)
                if not restored:
                    if os.path.lexists(release_dir):
                        failed_dir = paths.engine_releases_dir / (
                            f".failed-{release.version}-{secrets.token_hex(4)}"
                        )
                        try:
                            os.rename(release_dir, failed_dir)
                        except OSError:
                            _remove_path_force(release_dir)
                    try:
                        os.rename(backup_dir, release_dir)
                    except OSError as exc:
                        preserved_backup = backup_dir
                        backup_dir = None
                        if exchanged:
                            # Previous release resides under staging_dir; keep it intact.
                            staging_dir = None
                        raise EngineInstallError(
                            "Failed to restore previous engine release; "
                            f"it remains preserved at {preserved_backup}: {exc}"
                        ) from exc
                else:
                    failed_dir = backup_dir
                backup_dir = None
            elif not had_existing and os.path.lexists(release_dir):
                failed_dir = paths.engine_releases_dir / (
                    f".failed-{release.version}-{secrets.token_hex(4)}"
                )
                try:
                    os.rename(release_dir, failed_dir)
                except OSError:
                    _remove_path_force(release_dir)
            raise

        _source_manifest_path(paths).unlink(missing_ok=True)
    finally:
        _remove_path_force(download_tmp_dir)
        if backup_dir is not None:
            _remove_path_force(backup_dir)
        if failed_dir is not None:
            _remove_path_force(failed_dir)
        if staging_dir is not None:
            _remove_path_force(staging_dir)

    return get_engine_status(paths)
