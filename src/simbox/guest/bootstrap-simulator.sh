#!/usr/bin/env bash
set -euo pipefail

# simbox guest iOS Simulator bootstrapper (macOS Bash 3.2 compatible).
# Inspects macOS/Xcode/simctl runtimes, ensures a default simulator exists
# (default name: simbox-iphone), optionally boots it (--boot), and prints JSON.

SIM_NAME="simbox-iphone"
DO_BOOT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --boot)
      DO_BOOT=1
      shift
      ;;
    --name)
      if [[ $# -lt 2 ]]; then
        echo "error: --name requires a value" >&2
        exit 2
      fi
      SIM_NAME="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: bootstrap-simulator.sh [--boot] [--name SIMULATOR_NAME]"
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

MACOS_VERSION="$(sw_vers -productVersion </dev/null 2>/dev/null || echo "")"
MACOS_BUILD="$(sw_vers -buildVersion </dev/null 2>/dev/null || echo "")"
# shellcheck disable=SC2217 # Explicit </dev/null protects piped `bash -s --` stdin.
ARCH="$(uname -m </dev/null 2>/dev/null || echo "")"
XCODE_PATH="$(xcode-select -p </dev/null 2>/dev/null || echo "")"
XCODE_VERSION=""
if [ -n "$XCODE_PATH" ] && [ -f "$XCODE_PATH/../Info.plist" ]; then
  _XCODE_BUNDLE_ID="$(defaults read "$XCODE_PATH/../Info" CFBundleIdentifier </dev/null 2>/dev/null || echo "")"
  if [ "$_XCODE_BUNDLE_ID" = "com.apple.dt.Xcode" ]; then
    _XCODE_SHORT_VER="$(defaults read "$XCODE_PATH/../Info" CFBundleShortVersionString </dev/null 2>/dev/null || echo "")"
    if [ -n "$_XCODE_SHORT_VER" ]; then
      XCODE_VERSION="Xcode $_XCODE_SHORT_VER"
    fi
  fi
fi
if [ -z "$XCODE_VERSION" ]; then
  XCODE_VERSION="$(xcodebuild -version </dev/null 2>/dev/null | head -n 1 || echo "")"
fi

# Probe real Python execution: macOS ships /usr/bin/python3 as an xcselect stub
# that exits non-zero when Xcode Command Line Tools are not installed.
if python3 -c 'import sys' </dev/null >/dev/null 2>&1; then
  MACOS_VERSION="$MACOS_VERSION" \
  MACOS_BUILD="$MACOS_BUILD" \
  ARCH="$ARCH" \
  XCODE_PATH="$XCODE_PATH" \
  XCODE_VERSION="$XCODE_VERSION" \
  SIM_NAME="$SIM_NAME" \
  DO_BOOT="$DO_BOOT" \
  python3 - <<'PY'
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess


def ver_key(text: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", text)]
    return tuple(nums) if nums else (0,)


def _is_exec_file(path: str) -> bool:
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def resolve_simctl_argv() -> list[str] | None:
    override = os.environ.get("SIMBOX_SIMCTL_BIN", "").strip()
    if override == "xcrun":
        return ["xcrun", "simctl"] if shutil.which("xcrun") else None
    if override and ("/" in override) and _is_exec_file(override):
        return [override]
    if os.environ.get("SIMBOX_DISABLE_DIRECT_SIMCTL", "") != "1":
        direct = "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/Resources/bin/simctl"
        if _is_exec_file(direct):
            return [direct]
        xdp = os.environ.get("XCODE_PATH", "").strip()
        if xdp:
            xcode_simctl = os.path.join(xdp, "usr", "bin", "simctl")
            if _is_exec_file(xcode_simctl):
                return [xcode_simctl]
    if shutil.which("xcrun"):
        return ["xcrun", "simctl"]
    return None


def run_simctl(args: list[str], timeout: float = 120.0) -> subprocess.CompletedProcess[str] | None:
    prefix = resolve_simctl_argv()
    if prefix is None:
        return None
    try:
        return subprocess.run(
            [*prefix, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def parse_json_dict(text: str) -> dict | None:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


target_name = os.environ["SIM_NAME"]
do_boot = os.environ["DO_BOOT"] == "1"

simctl_available = False
runtimes: list[str] = []
simulator_info: dict | None = None

rt_proc = run_simctl(["list", "runtimes", "--json"])
rt_doc = parse_json_dict(rt_proc.stdout) if (rt_proc is not None and rt_proc.returncode == 0) else None

if rt_doc is not None:
    simctl_available = True
    raw_runtimes = rt_doc.get("runtimes", [])
    if not isinstance(raw_runtimes, list):
        raw_runtimes = []

    available_runtimes = [
        r for r in raw_runtimes if isinstance(r, dict) and r.get("isAvailable", False)
    ]
    runtimes = [
        str(r.get("name") or r.get("identifier"))
        for r in available_runtimes
        if r.get("name") or r.get("identifier")
    ]

    ios_runtimes = [
        r for r in available_runtimes if "ios" in str(r.get("identifier", "")).lower()
    ]
    ios_runtimes.sort(
        key=lambda r: ver_key(str(r.get("version") or r.get("name") or "")),
        reverse=True,
    )
    selected_rt_obj = ios_runtimes[0] if ios_runtimes else None
    selected_runtime = str(selected_rt_obj.get("identifier", "")) if selected_rt_obj else ""

    existing_udid = ""
    existing_state = ""
    existing_runtime = ""
    dev_proc = run_simctl(["list", "devices", "--json"])
    dev_doc = (
        parse_json_dict(dev_proc.stdout)
        if (dev_proc is not None and dev_proc.returncode == 0)
        else None
    )
    devices_discovered = dev_doc is not None and isinstance(dev_doc.get("devices"), dict)
    if devices_discovered and dev_doc is not None:
        for _rt, devs in dev_doc["devices"].items():
            if not isinstance(devs, list):
                continue
            for d in devs:
                if (
                    isinstance(d, dict)
                    and d.get("name") == target_name
                    and d.get("isAvailable", False)
                    and d.get("udid")
                ):
                    existing_udid = str(d.get("udid", ""))
                    existing_state = str(d.get("state", ""))
                    existing_runtime = str(_rt)
                    break
            if existing_udid:
                break

    selected_devicetype = ""
    no_supported_iphone = False
    if devices_discovered and not existing_udid and selected_rt_obj is not None:
        supported = selected_rt_obj.get("supportedDeviceTypes")
        has_supported_list = isinstance(supported, list)
        if has_supported_list:
            candidate_types = [
                dt
                for dt in supported
                if isinstance(dt, dict)
                and "iphone" in str(dt.get("name") or dt.get("identifier") or "").lower()
                and dt.get("identifier")
            ]
        else:
            candidate_types = []
            dt_proc = run_simctl(["list", "devicetypes", "--json"])
            dt_doc = (
                parse_json_dict(dt_proc.stdout)
                if (dt_proc is not None and dt_proc.returncode == 0)
                else None
            )
            raw_types = dt_doc.get("devicetypes", []) if dt_doc is not None else []
            if isinstance(raw_types, list):
                candidate_types = [
                    dt
                    for dt in raw_types
                    if isinstance(dt, dict)
                    and "iphone" in str(dt.get("name") or dt.get("identifier") or "").lower()
                    and dt.get("identifier")
                ]
        candidate_types.sort(
            key=lambda dt: ver_key(str(dt.get("name") or dt.get("identifier") or "")),
            reverse=True,
        )
        if candidate_types:
            selected_devicetype = str(candidate_types[0].get("identifier", ""))
        else:
            no_supported_iphone = True

    sim_udid = existing_udid
    sim_runtime = existing_runtime if existing_udid else selected_runtime
    sim_created = False
    sim_booted = existing_state == "Booted"
    boot_status = "skipped"

    if not devices_discovered:
        boot_status = "device_discovery_failed"
    elif not sim_udid:
        if selected_runtime and selected_devicetype:
            create_proc = run_simctl(["create", target_name, selected_devicetype, selected_runtime])
            if create_proc is not None and create_proc.returncode == 0:
                sim_udid = create_proc.stdout.strip()
                sim_created = bool(sim_udid)
                existing_state = "Shutdown"
                sim_runtime = selected_runtime
            else:
                boot_status = "create_failed"
        elif no_supported_iphone:
            boot_status = "no_supported_iphone_devicetype"

    if do_boot and sim_udid:
        if existing_state == "Booted":
            sim_booted = True
            boot_status = "already_booted"
        else:
            boot_proc = run_simctl(["boot", sim_udid])
            if boot_proc is not None and boot_proc.returncode == 0:
                sim_booted = True
                boot_status = "booted"
            else:
                boot_status = "boot_failed"

    simulator_info = {
        "name": target_name,
        "udid": sim_udid or None,
        "runtime": sim_runtime or None,
        "created": sim_created,
        "booted": sim_booted,
        "boot_status": boot_status,
    }

summary = {
    "macos_version": os.environ["MACOS_VERSION"],
    "macos_build": os.environ["MACOS_BUILD"],
    "arch": os.environ["ARCH"],
    "xcode_path": os.environ["XCODE_PATH"] or None,
    "xcode_version": os.environ["XCODE_VERSION"] or None,
    "simctl_available": simctl_available,
    "runtimes": runtimes,
    "simulator": simulator_info,
}
print(json.dumps(summary, indent=2, sort_keys=True))
PY
else
  # Minimal POSIX / macOS Bash 3.2 fallback JSON when working python3 is absent.
  SIMCTL_AVAILABLE=0
  _direct_simctl="/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/Resources/bin/simctl"
  _simctl_override="${SIMBOX_SIMCTL_BIN:-}"
  if [[ "$_simctl_override" == "xcrun" ]]; then
    if command -v xcrun >/dev/null 2>&1 && xcrun simctl list runtimes --json </dev/null >/dev/null 2>&1; then
      SIMCTL_AVAILABLE=1
    fi
  elif [[ -n "$_simctl_override" && "$_simctl_override" == */* && -f "$_simctl_override" && -x "$_simctl_override" ]]; then
    if "$_simctl_override" list runtimes --json </dev/null >/dev/null 2>&1; then
      SIMCTL_AVAILABLE=1
    fi
  elif [[ "${SIMBOX_DISABLE_DIRECT_SIMCTL:-0}" != "1" && -f "$_direct_simctl" && -x "$_direct_simctl" ]]; then
    if "$_direct_simctl" list runtimes --json </dev/null >/dev/null 2>&1; then
      SIMCTL_AVAILABLE=1
    fi
  elif [[ "${SIMBOX_DISABLE_DIRECT_SIMCTL:-0}" != "1" && -n "$XCODE_PATH" && -f "${XCODE_PATH}/usr/bin/simctl" && -x "${XCODE_PATH}/usr/bin/simctl" ]]; then
    if "${XCODE_PATH}/usr/bin/simctl" list runtimes --json </dev/null >/dev/null 2>&1; then
      SIMCTL_AVAILABLE=1
    fi
  elif command -v xcrun >/dev/null 2>&1 && xcrun simctl list runtimes --json </dev/null >/dev/null 2>&1; then
    SIMCTL_AVAILABLE=1
  fi

  json_escape() {
    # Sentinel 'x' preserves trailing newlines; char-by-char awk avoids BSD/GNU gsub differences
    # and works identically under macOS Bash 3.2 (compat32).
    printf '%sx' "$1" | awk '
      BEGIN { ORS=""; line_no=0 }
      {
        line_no++
        lines[line_no] = $0
      }
      END {
        if (line_no == 0) exit
        lines[line_no] = substr(lines[line_no], 1, length(lines[line_no]) - 1)
        for (i = 1; i <= line_no; i++) {
          if (i > 1) printf "\\n"
          s = lines[i]
          n = length(s)
          for (j = 1; j <= n; j++) {
            c = substr(s, j, 1)
            if (c == "\\") printf "\\\\"
            else if (c == "\"") printf "\\\""
            else if (c == "\t") printf "\\t"
            else if (c == "\r") printf "\\r"
            else printf "%s", c
          }
        }
      }
    '
  }

  json_str_or_null() {
    if [[ -n "$1" ]]; then
      printf '"%s"' "$(json_escape "$1")"
    else
      printf 'null'
    fi
  }

  simctl_bool="false"
  [[ "$SIMCTL_AVAILABLE" -eq 1 ]] && simctl_bool="true"
  printf '{\n'
  printf '  "arch": "%s",\n' "$(json_escape "$ARCH")"
  printf '  "macos_build": "%s",\n' "$(json_escape "$MACOS_BUILD")"
  printf '  "macos_version": "%s",\n' "$(json_escape "$MACOS_VERSION")"
  printf '  "runtimes": [],\n'
  printf '  "simctl_available": %s,\n' "$simctl_bool"
  printf '  "simulator": null,\n'
  printf '  "xcode_path": %s,\n' "$(json_str_or_null "$XCODE_PATH")"
  printf '  "xcode_version": %s\n' "$(json_str_or_null "$XCODE_VERSION")"
  printf '}\n'
fi
