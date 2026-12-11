#!/usr/bin/env bash
set -euo pipefail

# Idempotent OpenCore overlay installer for reims-vgpu macOS 27 x86-64 hybrid drivers.
# Compatible with macOS /bin/bash 3.2 and Apple Xcode/CLT Python 3.9+.

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <path-to-EFI/OC-or-config.plist>" >&2
  exit 2
fi

TARGET_ARG="$1"
# shellcheck disable=SC1007
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd -P)"
MANIFEST_PATH="$SCRIPT_DIR/driver-manifest.json"
OVERLAY_PLIST="$SCRIPT_DIR/opencore-reims-overlay.plist"

if [ ! -f "$MANIFEST_PATH" ] || [ ! -f "$OVERLAY_PLIST" ]; then
  echo "error: driver-manifest.json or opencore-reims-overlay.plist missing in $SCRIPT_DIR" >&2
  exit 1
fi

PYTHON_BIN=""
for candidate in python3 /usr/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  if "$candidate" -c 'import sys' >/dev/null 2>&1; then
    PYTHON_BIN="$candidate"
    break
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  echo "error: a working python3 (Xcode/CLT or Homebrew) is required" >&2
  exit 1
fi

"$PYTHON_BIN" - "$SCRIPT_DIR" "$TARGET_ARG" <<'PYEOF'
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

APPLE_BOOT_ARGS_GUID = "__APPLE_BOOT_ARGS_GUID__"
HASH_CHUNK = 1024 * 1024
MAX_SYMLINK_HOPS = 40


def fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(str(directory), flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def open_regular_nofollow(path: Path) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError("Unsupported non-regular file: " + str(path))
        return fd, st
    except Exception:
        os.close(fd)
        raise


def rmtree_writable(path: Path) -> None:
    if not os.path.lexists(str(path)):
        return
    if path.is_symlink() or not path.is_dir():
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        return
    for dp, dnames, fnames in os.walk(str(path), topdown=False, followlinks=False):
        cur = Path(dp)
        for fn in fnames:
            fp = cur / fn
            if not fp.is_symlink():
                try:
                    os.chmod(str(fp), 0o600)
                except OSError:
                    pass
        for dn in dnames:
            sub = cur / dn
            if not sub.is_symlink():
                try:
                    os.chmod(str(sub), 0o700)
                except OSError:
                    pass
    try:
        os.chmod(str(path), 0o700)
    except OSError:
        pass
    shutil.rmtree(str(path))


def validate_symlink(entry_path: Path, raw_target: str, resolved_root: Path) -> None:
    if not raw_target or "\x00" in raw_target or os.path.isabs(raw_target):
        raise RuntimeError("Unsafe symlink target at " + str(entry_path))
    rel_parent = entry_path.parent.relative_to(resolved_root)
    cur_parts = list(rel_parent.parts)
    pending = raw_target.split("/")
    hops = 0
    while pending:
        part = pending.pop(0)
        if not part or part == ".":
            continue
        if part == "..":
            if not cur_parts:
                raise RuntimeError("Escaping symlink at " + str(entry_path))
            cur_parts.pop()
            continue
        cur_parts.append(part)
        cand = resolved_root.joinpath(*cur_parts)
        try:
            st = os.lstat(str(cand))
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > MAX_SYMLINK_HOPS:
                raise RuntimeError("Symlink loop at " + str(entry_path))
            nxt = os.readlink(str(cand))
            if not nxt or "\x00" in nxt or os.path.isabs(nxt):
                raise RuntimeError("Unsafe chained symlink at " + str(cand))
            cur_parts.pop()
            pending = nxt.split("/") + pending


def hash_artifact(artifact_path: Path, stage_root: Path) -> str:
    st = os.lstat(str(artifact_path))
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError("Staged artifact must not be a symlink: " + str(artifact_path))
    h = hashlib.sha256()
    if stat.S_ISREG(st.st_mode):
        fd, _ = open_regular_nofollow(artifact_path)
        try:
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                while True:
                    chunk = fh.read(HASH_CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
        finally:
            if fd >= 0:
                os.close(fd)
        return h.hexdigest().lower()
    if not stat.S_ISDIR(st.st_mode):
        raise RuntimeError("Unsupported artifact type: " + str(artifact_path))
    bundle_root = artifact_path.resolve()
    for dirpath, dirnames, filenames in os.walk(str(bundle_root), topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        for name in sorted(dirnames + filenames):
            entry = cur / name
            rel = entry.relative_to(bundle_root).as_posix()
            est = os.lstat(str(entry))
            if stat.S_ISLNK(est.st_mode):
                raw_t = os.readlink(str(entry))
                validate_symlink(entry, raw_t, bundle_root)
                h.update(b"L\0" + rel.encode("utf-8") + b"\0" + raw_t.encode("utf-8") + b"\0")
            elif stat.S_ISDIR(est.st_mode):
                h.update(b"D\0" + rel.encode("utf-8") + b"\0")
            elif stat.S_ISREG(est.st_mode):
                fd, fst = open_regular_nofollow(entry)
                try:
                    size = int(fst.st_size)
                    header = (
                        b"F\0" + rel.encode("utf-8") + b"\0" + str(size).encode("ascii") + b"\0"
                    )
                    h.update(header)
                    with os.fdopen(fd, "rb") as fh:
                        fd = -1
                        while True:
                            chunk = fh.read(HASH_CHUNK)
                            if not chunk:
                                break
                            h.update(chunk)
                finally:
                    if fd >= 0:
                        os.close(fd)
            else:
                raise RuntimeError("Unsupported special entry: " + str(entry))
    return h.hexdigest().lower()


def atomic_write_bytes(
    target: Path,
    payload: bytes,
    mode: int | None = None,
    fsync_parent: bool = True,
) -> None:
    if mode is None:
        try:
            mode = stat.S_IMODE(os.stat(str(target)).st_mode)
        except OSError:
            mode = 0o644
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=str(target.parent), prefix=".simbox-", suffix=".tmp", delete=False
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(str(tmp_path), mode)
        os.replace(str(tmp_path), str(target))
        tmp_path = None
        if fsync_parent:
            fsync_dir(target.parent)
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def copy_regular_file_safe(src: Path, dst: Path) -> None:
    fd, fst = open_regular_nofollow(src)
    try:
        mode = (stat.S_IMODE(fst.st_mode) & 0o777) | 0o600
        with os.fdopen(fd, "rb") as src_fh:
            fd = -1
            with dst.open("wb") as dst_fh:
                while True:
                    chunk = src_fh.read(HASH_CHUNK)
                    if not chunk:
                        break
                    dst_fh.write(chunk)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
        os.chmod(str(dst), mode)
    finally:
        if fd >= 0:
            os.close(fd)


def stage_kext_dir(src: Path, stage_kext: Path) -> Path:
    src_st = os.lstat(str(src))
    if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISDIR(src_st.st_mode):
        raise RuntimeError("Staged kext must be a real directory: " + str(src))

    src_root = src.resolve()
    stage_kext.mkdir(parents=False, exist_ok=False)
    os.chmod(str(stage_kext), (stat.S_IMODE(src_st.st_mode) & 0o777) | 0o700)
    for dirpath, dirnames, filenames in os.walk(
        str(src_root), topdown=True, followlinks=False
    ):
        dirnames.sort()
        filenames.sort()
        cur_src = Path(dirpath)
        cur_dst = stage_kext / cur_src.relative_to(src_root)
        for dname in dirnames:
            se = cur_src / dname
            de = cur_dst / dname
            est = os.lstat(str(se))
            if stat.S_ISLNK(est.st_mode):
                raw_t = os.readlink(str(se))
                validate_symlink(se, raw_t, src_root)
                os.symlink(raw_t, str(de))
            elif stat.S_ISDIR(est.st_mode):
                de.mkdir(parents=True, exist_ok=True)
                os.chmod(str(de), (stat.S_IMODE(est.st_mode) & 0o777) | 0o700)
            else:
                raise RuntimeError("Unsupported special entry in kext: " + str(se))
        for fname in filenames:
            se = cur_src / fname
            de = cur_dst / fname
            est = os.lstat(str(se))
            if stat.S_ISLNK(est.st_mode):
                raw_t = os.readlink(str(se))
                validate_symlink(se, raw_t, src_root)
                os.symlink(raw_t, str(de))
            elif stat.S_ISREG(est.st_mode):
                copy_regular_file_safe(se, de)
            else:
                raise RuntimeError("Unsupported special file in kext: " + str(se))

    fsync_dir(stage_kext)
    return stage_kext


def is_safe_artifact_name(art_name: str) -> bool:
    if not isinstance(art_name, str) or not art_name or art_name in (".", ".."):
        return False
    if art_name != art_name.strip():
        return False
    if "/" in art_name or "\\" in art_name or ".." in art_name:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in art_name):
        return False
    return Path(art_name).name == art_name


def main() -> int:
    stage_dir = Path(sys.argv[1]).resolve()
    target_path = Path(sys.argv[2]).expanduser()

    if target_path.is_dir():
        oc_dir = target_path.resolve()
        config_plist = oc_dir / "config.plist"
    else:
        config_plist = target_path.resolve()
        oc_dir = config_plist.parent

    if not config_plist.is_file():
        print("error: OpenCore config.plist not found at " + str(config_plist), file=sys.stderr)
        return 1

    manifest = json.loads((stage_dir / "driver-manifest.json").read_text(encoding="utf-8"))
    with (stage_dir / "opencore-reims-overlay.plist").open("rb") as fh:
        overlay = plistlib.load(fh)

    artifacts = manifest.get("artifacts", [])
    if not artifacts:
        print("error: driver-manifest.json contains no artifacts", file=sys.stderr)
        return 1

    expected_hashes: dict[str, str] = {}
    for art in artifacts:
        art_name = str(art["name"])
        if not is_safe_artifact_name(art_name):
            print("error: unsafe artifact name in manifest: " + art_name, file=sys.stderr)
            return 1
        expected = str(art["sha256"]).lower()
        staged_item = stage_dir / art_name
        if not os.path.lexists(str(staged_item)):
            print("error: missing staged artifact " + art_name, file=sys.stderr)
            return 1
        actual = hash_artifact(staged_item, stage_dir)
        if actual != expected:
            msg = (
                "error: checksum mismatch for "
                + art_name
                + ": expected "
                + expected
                + ", got "
                + actual
            )
            print(msg, file=sys.stderr)
            return 1
        expected_hashes[art_name] = expected

    manifest_kext_names = {
        str(art["name"]).lower()
        for art in artifacts
        if str(art["name"]).lower().endswith(".kext")
    }
    overlay_kext_check = overlay.get("Kernel", {}).get("Add", [])
    if not isinstance(overlay_kext_check, list):
        print("error: opencore-reims-overlay.plist Kernel -> Add must be a list", file=sys.stderr)
        return 1
    overlay_bundle_names = {
        str(item.get("BundlePath", "")).lower()
        for item in overlay_kext_check
        if isinstance(item, dict)
    }
    if overlay_bundle_names != manifest_kext_names:
        print(
            "error: opencore-reims-overlay.plist kext entries do not match driver-manifest.json",
            file=sys.stderr,
        )
        return 1

    original_bytes = config_plist.read_bytes()
    config_mode = stat.S_IMODE(os.stat(str(config_plist)).st_mode)
    try:
        config: dict[str, Any] = plistlib.loads(original_bytes)
    except Exception as exc:
        print("error: invalid OpenCore config.plist: " + str(exc), file=sys.stderr)
        return 1
    if not isinstance(config, dict):
        print("error: OpenCore config.plist root must be a dict", file=sys.stderr)
        return 1

    overlay_kexts = overlay.get("Kernel", {}).get("Add", [])
    overlay_names = {str(item.get("BundlePath", "")).lower() for item in overlay_kexts}

    kernel_section = config.setdefault("Kernel", {})
    if not isinstance(kernel_section, dict):
        print("error: config.plist Kernel section is not a dict", file=sys.stderr)
        return 1
    existing_add = kernel_section.get("Add", [])
    if not isinstance(existing_add, list):
        print("error: config.plist Kernel -> Add is not a list", file=sys.stderr)
        return 1

    preserved = [
        item
        for item in existing_add
        if not (
            isinstance(item, dict)
            and str(item.get("BundlePath", "")).lower() in overlay_names
        )
    ]
    kernel_section["Add"] = preserved + [dict(item) for item in overlay_kexts]

    overlay_boot_args = (
        overlay.get("NVRAM", {})
        .get("Add", {})
        .get(APPLE_BOOT_ARGS_GUID, {})
        .get("boot-args", "")
    )
    if isinstance(overlay_boot_args, str) and overlay_boot_args.strip():
        if "NVRAM" in config:
            nvram_section = config["NVRAM"]
            if not isinstance(nvram_section, dict):
                print("error: config.plist NVRAM section is not a dict", file=sys.stderr)
                return 1
        else:
            nvram_section = {}
            config["NVRAM"] = nvram_section

        if "Add" in nvram_section:
            nvram_add = nvram_section["Add"]
            if not isinstance(nvram_add, dict):
                print("error: config.plist NVRAM -> Add is not a dict", file=sys.stderr)
                return 1
        else:
            nvram_add = {}
            nvram_section["Add"] = nvram_add

        if APPLE_BOOT_ARGS_GUID in nvram_add:
            guid_map = nvram_add[APPLE_BOOT_ARGS_GUID]
            if not isinstance(guid_map, dict):
                print(
                    "error: config.plist NVRAM -> Add -> "
                    + APPLE_BOOT_ARGS_GUID
                    + " is not a dict",
                    file=sys.stderr,
                )
                return 1
        else:
            guid_map = {}
            nvram_add[APPLE_BOOT_ARGS_GUID] = guid_map

        cur_boot_args = guid_map.get("boot-args", "")
        if cur_boot_args is None:
            cur_boot_args = ""
        if not isinstance(cur_boot_args, str):
            print("error: config.plist NVRAM boot-args is not a string", file=sys.stderr)
            return 1
        cur_args = cur_boot_args.split()
        for tok in overlay_boot_args.split():
            if tok not in cur_args:
                cur_args.append(tok)
        guid_map["boot-args"] = " ".join(cur_args)

        if "Delete" in nvram_section:
            nvram_delete = nvram_section["Delete"]
            if not isinstance(nvram_delete, dict):
                print("error: config.plist NVRAM -> Delete is not a dict", file=sys.stderr)
                return 1
        else:
            nvram_delete = {}
            nvram_section["Delete"] = nvram_delete

        if APPLE_BOOT_ARGS_GUID in nvram_delete:
            delete_list = nvram_delete[APPLE_BOOT_ARGS_GUID]
            if not isinstance(delete_list, list):
                print(
                    "error: config.plist NVRAM -> Delete -> "
                    + APPLE_BOOT_ARGS_GUID
                    + " is not a list",
                    file=sys.stderr,
                )
                return 1
        else:
            delete_list = []
            nvram_delete[APPLE_BOOT_ARGS_GUID] = delete_list

        if "boot-args" not in delete_list:
            delete_list.append("boot-args")

    updated_bytes = plistlib.dumps(config, fmt=plistlib.FMT_XML, sort_keys=True)

    kexts_dir = oc_dir / "Kexts"
    kexts_dir.mkdir(parents=True, exist_ok=True)
    kext_names = [
        str(art["name"])
        for art in artifacts
        if str(art["name"]).lower().endswith(".kext")
    ]

    tx_stage_root: Path | None = None
    staged_pairs: list[tuple[Path, Path]] = []
    swapped: list[tuple[Path, Path | None]] = []
    config_replaced = False
    committed = False

    try:
        tx_stage_root = Path(tempfile.mkdtemp(prefix=".simbox-tx-", dir=str(kexts_dir)))

        # Phase 1: stage private kext copies inside tx_stage_root and re-verify
        # their SHA-256 digests BEFORE touching any live kext.
        for art_name in kext_names:
            dst = kexts_dir / art_name
            stage_kext = tx_stage_root / art_name
            stage_kext_dir(stage_dir / art_name, stage_kext)
            staged_actual = hash_artifact(stage_kext, tx_stage_root)
            expected = expected_hashes[art_name]
            if staged_actual != expected:
                msg = (
                    "error: checksum mismatch for privately staged "
                    + art_name
                    + ": expected "
                    + expected
                    + ", got "
                    + staged_actual
                )
                print(msg, file=sys.stderr)
                return 1
            staged_pairs.append((stage_kext, dst))

        # Phase 2 & 3: transactional kext swaps + config.plist commit.
        try:
            while staged_pairs:
                cur_stage, dst = staged_pairs.pop(0)
                backup_kext: Path | None = None
                moved_to_backup = False
                recorded_swap = False
                try:
                    if os.path.lexists(str(dst)):
                        backup_kext = dst.parent / (".simbox-kext-bak-" + os.urandom(6).hex())
                        os.rename(str(dst), str(backup_kext))
                        moved_to_backup = True
                    os.rename(str(cur_stage), str(dst))
                    swapped.append((dst, backup_kext))
                    recorded_swap = True
                except BaseException:
                    if not recorded_swap:
                        if (
                            backup_kext is not None
                            and (moved_to_backup or os.path.lexists(str(backup_kext)))
                            and os.path.lexists(str(backup_kext))
                        ):
                            swapped.append((dst, backup_kext))
                        elif (
                            backup_kext is None
                            and not os.path.lexists(str(cur_stage))
                            and os.path.lexists(str(dst))
                        ):
                            swapped.append((dst, None))
                    raise
                fsync_dir(dst.parent)

            backup_path = config_plist.with_name(config_plist.name + ".bak")
            if not os.path.lexists(str(backup_path)):
                atomic_write_bytes(backup_path, original_bytes, mode=config_mode)

            if updated_bytes != original_bytes:
                atomic_write_bytes(
                    config_plist, updated_bytes, mode=config_mode, fsync_parent=False
                )
            config_replaced = True
            fsync_dir(config_plist.parent)
            committed = True
        except BaseException as tx_exc:
            if not config_replaced and updated_bytes != original_bytes:
                try:
                    if config_plist.read_bytes() == updated_bytes:
                        config_replaced = True
                except OSError:
                    pass
            if config_replaced:
                raise
            rollback_errors: list[str] = []
            for dst, backup_kext in reversed(swapped):
                if backup_kext is None:
                    if os.path.lexists(str(dst)):
                        try:
                            rmtree_writable(dst)
                        except OSError as rm_exc:
                            rollback_errors.append(
                                "failed to remove newly staged kext "
                                + str(dst)
                                + ": "
                                + str(rm_exc)
                            )
                else:
                    if os.path.lexists(str(backup_kext)):
                        if os.path.lexists(str(dst)):
                            try:
                                rmtree_writable(dst)
                            except OSError:
                                pass
                        try:
                            os.rename(str(backup_kext), str(dst))
                        except OSError as restore_exc:
                            rollback_errors.append(
                                "previous kext backup preserved at "
                                + str(backup_kext)
                                + " (restore to "
                                + str(dst)
                                + " failed: "
                                + str(restore_exc)
                                + ")"
                            )
            fsync_dir(kexts_dir)
            if rollback_errors:
                raise RuntimeError(
                    "Overlay install transaction failed ("
                    + str(tx_exc)
                    + "); rollback notes: "
                    + "; ".join(rollback_errors)
                ) from tx_exc
            raise
    finally:
        if tx_stage_root is not None:
            try:
                rmtree_writable(tx_stage_root)
            except OSError:
                pass
        if committed or config_replaced:
            for _, backup_kext in swapped:
                if backup_kext is not None:
                    try:
                        rmtree_writable(backup_kext)
                    except OSError:
                        pass

    print("Installed reims-vgpu OpenCore overlay into " + str(config_plist))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PYEOF
