"""Hardened HTTPS networking, redirect validation, bounded streaming, and GitHub Releases API."""

from __future__ import annotations

import contextlib
import json
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from simbox import __version__
from simbox.errors import EngineInstallError

if TYPE_CHECKING:
    import urllib.request

USER_AGENT = f"simbox/{__version__}"
ALLOWED_API_HOSTS = frozenset({"api.github.com"})
ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
MAX_RELEASES_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_CHECKSUMS_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_ARCHIVE_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
MAX_REDIRECTS = 5
DOWNLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MiB


def validate_https_url(url: str, *, allowed_hosts: frozenset[str]) -> str:
    """Validate that url uses HTTPS, has no userinfo, and targets an allowlisted host."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise EngineInstallError(f"Malformed URL {url!r}: {exc}") from exc

    if parsed.scheme.lower() != "https":
        raise EngineInstallError(f"Refusing non-HTTPS URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise EngineInstallError(f"Refusing URL with embedded credentials: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise EngineInstallError(f"Malformed URL {url!r}: {exc}") from exc
    if port is not None and port != 443:
        raise EngineInstallError(
            f"Refusing URL with non-default HTTPS port {port}: {url!r} (only port 443 is allowed)"
        )
    hostname = (parsed.hostname or "").lower()
    if hostname not in allowed_hosts:
        allowed = ", ".join(sorted(allowed_hosts))
        raise EngineInstallError(
            f"Refusing request to untrusted host {hostname!r} (allowed: {allowed})"
        )
    return url


def get_redirect_handler_class() -> type[Any]:
    """Lazily define AllowlistedRedirectHandler to avoid eager urllib.request imports."""
    existing = globals().get("_AllowlistedRedirectHandler")
    if existing is not None:
        return existing

    import urllib.request

    class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
        """Redirect handler enforcing HTTPS, hostname allowlist, and max redirect hops."""

        def __init__(
            self,
            allowed_hosts: frozenset[str],
            *,
            max_redirects: int = MAX_REDIRECTS,
        ) -> None:
            super().__init__()
            self._allowed_hosts = allowed_hosts
            self._max_redirects = max_redirects
            self._redirect_count = 0

        def redirect_request(
            self,
            req: urllib.request.Request,
            fp: Any,
            code: int,
            msg: str,
            headers: Any,
            newurl: str,
        ) -> urllib.request.Request | None:
            self._redirect_count += 1
            try:
                if self._redirect_count > self._max_redirects:
                    raise EngineInstallError(
                        f"Too many HTTP redirects (>{self._max_redirects}) for {req.full_url}"
                    )
                resolved_url = urllib.parse.urljoin(req.full_url, newurl)
                validate_https_url(resolved_url, allowed_hosts=self._allowed_hosts)
            except Exception:
                if fp is not None:
                    with contextlib.suppress(Exception):
                        fp.close()
                raise
            return super().redirect_request(req, fp, code, msg, headers, resolved_url)

    globals()["_AllowlistedRedirectHandler"] = _AllowlistedRedirectHandler
    return _AllowlistedRedirectHandler


def build_url_opener(allowed_hosts: frozenset[str]) -> urllib.request.OpenerDirector:
    """Build a urllib OpenerDirector protected by strict HTTPS redirect validation."""
    import urllib.request

    handler_cls = get_redirect_handler_class()
    return urllib.request.build_opener(handler_cls(allowed_hosts, max_redirects=MAX_REDIRECTS))


def read_bounded_stream(
    resp: Any,
    *,
    max_bytes: int,
    deadline: float,
    url: str,
    sink: BinaryIO | None = None,
) -> bytes:
    """Stream from an HTTP response with strict byte limit and wall-clock deadline."""
    chunks: list[bytes] = []
    total_bytes = 0
    while True:
        if time.monotonic() > deadline:
            raise EngineInstallError(f"Download from {url} exceeded wall-clock deadline")
        chunk = resp.read(DOWNLOAD_CHUNK_SIZE)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            raise EngineInstallError(
                f"Response from {url} exceeded size limit of {max_bytes} bytes"
            )
        if sink is not None:
            sink.write(chunk)
        else:
            chunks.append(chunk)
    return b"" if sink is not None else b"".join(chunks)


def fetch_github_releases(
    api_url: str,
    *,
    tag: str | None = None,
    timeout: float = 30.0,
    product_name: str = "release",
    allowed_hosts: frozenset[str] = ALLOWED_API_HOSTS,
    opener_factory: Callable[[frozenset[str]], Any] | None = None,
    json_loader: Callable[[str], Any] = json.loads,
) -> list[dict[str, Any]]:
    """Fetch GitHub Releases list or single tag release JSON with strict HTTPS & size caps."""
    import http.client
    import urllib.error
    import urllib.request

    base_url = api_url.rstrip("/")
    if tag is not None:
        quoted_tag = urllib.parse.quote(tag, safe="")
        target_url = f"{base_url}/tags/{quoted_tag}"
    else:
        target_url = f"{base_url}?per_page=50" if "?" not in base_url else base_url

    validate_https_url(target_url, allowed_hosts=allowed_hosts)
    req = urllib.request.Request(  # noqa: S310  # HTTPS scheme and host validated above
        target_url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
        },
    )
    opener = (opener_factory or build_url_opener)(allowed_hosts)
    deadline = time.monotonic() + timeout
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_bytes = read_bounded_stream(
                resp,
                max_bytes=MAX_RELEASES_JSON_BYTES,
                deadline=deadline,
                url=target_url,
            )
        payload = json_loader(raw_bytes.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if tag is not None and exc.code == 404:
            raise EngineInstallError(
                f"Release tag {tag!r} was not found in {product_name} releases"
            ) from exc
        raise EngineInstallError(
            f"Failed to fetch {product_name} releases from {target_url}: {exc}"
        ) from exc
    except EngineInstallError:
        raise
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        json.JSONDecodeError,
        UnicodeDecodeError,
        OSError,
        ValueError,
    ) as exc:
        raise EngineInstallError(
            f"Failed to fetch {product_name} releases from {target_url}: {exc}"
        ) from exc

    if tag is not None:
        if not isinstance(payload, dict):
            raise EngineInstallError(
                "Unexpected GitHub release-by-tag response format (expected JSON object)"
            )
        return [payload]

    if not isinstance(payload, list):
        raise EngineInstallError("Unexpected GitHub releases response format (expected JSON list)")
    return payload


def download_https_file(
    url: str,
    dest_path: Path,
    *,
    timeout: float = 120.0,
    max_bytes: int = MAX_ARCHIVE_DOWNLOAD_BYTES,
    allowed_hosts: frozenset[str] = ALLOWED_DOWNLOAD_HOSTS,
    opener_factory: Callable[[frozenset[str]], Any] | None = None,
) -> Path:
    """Download an HTTPS file with redirect allowlisting, byte caps, and incomplete cleanup."""
    import http.client
    import urllib.error
    import urllib.request

    validate_https_url(url, allowed_hosts=allowed_hosts)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310  # validated above
    opener = (opener_factory or build_url_opener)(allowed_hosts)
    deadline = time.monotonic() + timeout
    dest_opened = False
    completed = False
    try:
        with opener.open(req, timeout=timeout) as resp, dest_path.open("wb") as out:
            dest_opened = True
            read_bounded_stream(
                resp,
                max_bytes=max_bytes,
                deadline=deadline,
                url=url,
                sink=out,
            )
        completed = True
    except EngineInstallError:
        raise
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        UnicodeDecodeError,
        OSError,
        ValueError,
    ) as exc:
        raise EngineInstallError(f"Failed to download {url}: {exc}") from exc
    finally:
        if dest_opened and not completed:
            with contextlib.suppress(OSError):
                dest_path.unlink(missing_ok=True)
    return dest_path
