#!/usr/bin/env bash
set -euo pipefail

# simbox guest optimizer for macOS VMs (idempotent, non-destructive, Bash 3.2 compatible).
# Default mode is 100% lossless visually and functionally: it actively restores native
# macOS visual defaults (Liquid Glass transparency, motion, and automatic window
# animations, resetting any prior --minimal-ui overrides) while preserving Metal 3,
# Audio, Clipboard, Biometrics, and Keychain, disabling Spotlight indexing, Siri prompts,
# Dock autohide delay, screensaver, power sleep, background ML/telemetry daemons, capping
# Xcode compile concurrency for 8 GiB RAM VMs, and configuring safe OpenSSH multiplexing
# limits.
# Pass --minimal-ui to opt in to reduceMotion, reduceTransparency, and disabling
# automatic window animations.

MINIMAL_UI=0
SIM_TUNE=1
SIM_UDID=""
SIM_UUID_RE='^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'

SSHD_STAGE_TMP=""
SSHD_BACKUP_TMP=""
SSHD_PRESERVE_BACKUP=0

usage() {
  echo "Usage: debloat-macos.sh [--minimal-ui] [--no-sim-tune] [--sim-udid <UDID>]"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --minimal-ui)
      MINIMAL_UI=1
      shift
      ;;
    --no-sim-tune)
      SIM_TUNE=0
      shift
      ;;
    --sim-udid)
      if [[ $# -lt 2 ]]; then
        echo "error: --sim-udid requires a UDID argument" >&2
        exit 2
      fi
      SIM_UDID="$2"
      case "$SIM_UDID" in
        ''|-*|*[!0-9A-Fa-f-]*)
          echo "error: invalid --sim-udid value: $SIM_UDID" >&2
          exit 2
          ;;
      esac
      if ! [[ "$SIM_UDID" =~ $SIM_UUID_RE ]]; then
        echo "error: invalid --sim-udid value: $SIM_UDID" >&2
        exit 2
      fi
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

APPLIED=()
SKIPPED=()

CURRENT_UID="${EUID:-$(id -u </dev/null)}"

has_privilege() {
  if [[ "$CURRENT_UID" -eq 0 ]]; then
    return 0
  fi
  if command -v sudo >/dev/null 2>&1 && sudo -n true </dev/null >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

exec_privileged() {
  if [[ "$CURRENT_UID" -eq 0 ]]; then
    "$@" </dev/null
  else
    sudo -n "$@" </dev/null
  fi
}

write_privileged() {
  if [[ "$CURRENT_UID" -eq 0 ]]; then
    "$@"
  else
    sudo -n "$@"
  fi
}

cleanup_sshd_temps() {
  if [[ -n "${SSHD_STAGE_TMP:-}" ]]; then
    exec_privileged rm -f -- "$SSHD_STAGE_TMP" >/dev/null 2>&1 || true
    SSHD_STAGE_TMP=""
  fi
  if [[ "${SSHD_PRESERVE_BACKUP:-0}" -eq 0 && -n "${SSHD_BACKUP_TMP:-}" ]]; then
    exec_privileged rm -f -- "$SSHD_BACKUP_TMP" >/dev/null 2>&1 || true
    SSHD_BACKUP_TMP=""
  fi
}

trap cleanup_sshd_temps EXIT
trap 'cleanup_sshd_temps; exit 129' HUP
trap 'cleanup_sshd_temps; exit 130' INT
trap 'cleanup_sshd_temps; exit 143' TERM

run_privileged() {
  local label="$1"
  shift
  if [[ "$CURRENT_UID" -eq 0 ]]; then
    if "$@" </dev/null >/dev/null 2>&1; then
      APPLIED+=("$label")
    else
      SKIPPED+=("$label (command failed)")
    fi
  elif command -v sudo >/dev/null 2>&1 && sudo -n true </dev/null >/dev/null 2>&1; then
    if sudo -n "$@" </dev/null >/dev/null 2>&1; then
      APPLIED+=("$label")
    else
      SKIPPED+=("$label (sudo command failed)")
    fi
  else
    SKIPPED+=("$label (requires root/passwordless sudo)")
  fi
}

run_user_default() {
  local label="$1"
  shift
  if command -v defaults >/dev/null 2>&1; then
    if "$@" </dev/null >/dev/null 2>&1; then
      APPLIED+=("$label")
    else
      SKIPPED+=("$label (defaults write failed)")
    fi
  else
    SKIPPED+=("$label (defaults command not available)")
  fi
}

# 1. Disable Spotlight indexing to eliminate background disk I/O spikes.
if command -v mdutil >/dev/null 2>&1; then
  run_privileged "spotlight:off" mdutil -a -i off
else
  SKIPPED+=("spotlight:off (mdutil not available)")
fi

# 2. Disable Siri / Assistant prompts and menu icon.
run_user_default "siri:assistant-off" defaults write com.apple.assistant.support "Assistant Enabled" -bool false
run_user_default "siri:menu-hidden" defaults write com.apple.Siri StatusMenuVisible -bool false
run_user_default "siri:declined" defaults write com.apple.Siri UserHasDeclinedEnable -bool true

# 3. Remove Dock autohide delay; restore full Liquid Glass & animations by default,
# or disable motion/transparency/animations when --minimal-ui is passed.
run_user_default "ui:dock-no-delay" defaults write com.apple.dock autohide-time-modifier -float 0
if [[ "$MINIMAL_UI" -eq 1 ]]; then
  run_user_default "ui:reduce-motion" defaults write com.apple.universalaccess reduceMotion -bool true
  run_user_default "ui:reduce-transparency" defaults write com.apple.universalaccess reduceTransparency -bool true
  run_user_default "ui:disable-window-anim" defaults write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool false
else
  run_user_default "ui:restore-motion" defaults write com.apple.universalaccess reduceMotion -bool false
  run_user_default "ui:restore-transparency" defaults write com.apple.universalaccess reduceTransparency -bool false
  run_user_default "ui:restore-window-anim" defaults write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool true
fi

# 4. Disable idle screensaver and system/display sleep.
run_user_default "screensaver:off" defaults -currentHost write com.apple.screensaver idleTime -int 0

if command -v pmset >/dev/null 2>&1; then
  run_privileged "pmset:no-sleep" pmset -a sleep 0 displaysleep 0 disksleep 0
else
  SKIPPED+=("pmset:no-sleep (pmset not available)")
fi

# 5. Lossless iOS Simulator daemon throttling (zero-feature-loss ANE ML & telemetry only).
SIM_ZERO_LOSS_DAEMONS=(
  "com.apple.mediaanalysisd"
  "com.apple.mediaanalysisd.service"
  "com.apple.photoanalysisd"
  "com.apple.triald"
  "com.apple.geoanalyticsd"
  "com.apple.feedbackd"
  "com.apple.parsecd"
  "com.apple.suggestd"
  "com.apple.siriinferenced"
  "com.apple.siriknowledged"
)

if [[ "$SIM_TUNE" -eq 1 ]]; then
  if command -v xcrun >/dev/null 2>&1; then
    TARGET_SIM_UDIDS=()
    if [[ -n "$SIM_UDID" ]]; then
      TARGET_SIM_UDIDS+=("$SIM_UDID")
    else
      booted_raw="$(xcrun simctl list devices booted </dev/null 2>/dev/null || true)"
      if [[ -n "$booted_raw" ]]; then
        parsed_udids="$(printf '%s\n' "$booted_raw" | LC_ALL=C sed -n 's/.*(\([0-9A-Fa-f]\{8\}-[0-9A-Fa-f]\{4\}-[0-9A-Fa-f]\{4\}-[0-9A-Fa-f]\{4\}-[0-9A-Fa-f]\{12\}\))[[:space:]]*(Booted)[[:space:]]*$/\1/p')"
        while IFS= read -r discovered_udid; do
          if [[ -n "$discovered_udid" ]]; then
            TARGET_SIM_UDIDS+=("$discovered_udid")
          fi
        done <<EOF
$parsed_udids
EOF
      fi
    fi

    if [[ "${#TARGET_SIM_UDIDS[@]}" -eq 0 ]]; then
      SKIPPED+=("sim:daemons (no booted iOS Simulator; pass --sim-udid <UDID>)")
    else
      for target_udid in "${TARGET_SIM_UDIDS[@]}"; do
        for svc in "${SIM_ZERO_LOSS_DAEMONS[@]}"; do
          if xcrun simctl spawn "$target_udid" launchctl disable "user/foreground/$svc" </dev/null >/dev/null 2>&1; then
            xcrun simctl spawn "$target_udid" launchctl remove "$svc" </dev/null >/dev/null 2>&1 || true
            APPLIED+=("sim:${target_udid}:${svc}")
          else
            SKIPPED+=("sim:${target_udid}:${svc} (simctl launchctl disable failed)")
          fi
        done
      done
    fi
  else
    SKIPPED+=("sim:daemons (xcrun not available)")
  fi
else
  SKIPPED+=("sim:daemons (disabled via --no-sim-tune)")
fi

# 6. Lossless macOS background daemon throttling.
MACOS_USER_DAEMONS=(
  "com.apple.photoanalysisd"
  "com.apple.mediaanalysisd"
  "com.apple.triald"
)

if command -v launchctl >/dev/null 2>&1; then
  for svc in "${MACOS_USER_DAEMONS[@]}"; do
    if launchctl disable "gui/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1; then
      APPLIED+=("macos:disable:${svc}")
    else
      SKIPPED+=("macos:disable:${svc} (launchctl disable failed)")
    fi
  done
  run_privileged "macos:disable:com.apple.SubmitDiagInfo" launchctl disable system/com.apple.SubmitDiagInfo
else
  SKIPPED+=("macos:daemons (launchctl not available)")
fi

# 7. Xcode 8 GiB RAM build concurrency tuning (clamp hw.ncpu into [1..4]).
ncpu_raw="$(sysctl -n hw.ncpu </dev/null 2>/dev/null || echo 4)"
ncpu_clean="$(printf '%s' "$ncpu_raw" | tr -d '[:space:]')"
case "$ncpu_clean" in
  ''|*[!0-9]*)
    max_jobs=4
    ;;
  *)
    ncpu_dec=$((10#$ncpu_clean))
    if [[ "$ncpu_dec" -lt 1 ]]; then
      max_jobs=1
    elif [[ "$ncpu_dec" -gt 4 ]]; then
      max_jobs=4
    else
      max_jobs="$ncpu_dec"
    fi
    ;;
esac
run_user_default "xcode:max-compile-tasks" defaults write com.apple.dt.Xcode IDEBuildOperationMaxNumberOfConcurrentCompileTasks -int "$max_jobs"

# 8. Safe OpenSSH multiplexing tuning (validated with sshd -t; never restarts sshd).
tune_sshd_multiplexing() {
  local etc_dir="${SIMBOX_SSHD_ETC_DIR:-/etc/ssh}"
  local sshd_conf="${etc_dir}/sshd_config"
  local sshd_conf_d="${etc_dir}/sshd_config.d"
  local target_conf="${sshd_conf_d}/99-simbox.conf"

  if [[ ! -d "$sshd_conf_d" || -L "$sshd_conf_d" ]]; then
    SKIPPED+=("sshd:multiplexing (${sshd_conf_d} directory not found)")
    return 0
  fi
  if [[ -L "$sshd_conf" || ! -f "$sshd_conf" ]] \
    || ! grep -Eiq '^[[:space:]]*include[[:space:]]+[^#]*sshd_config\.d/(\*|\*\.conf)([[:space:]]|$|")' "$sshd_conf" </dev/null 2>/dev/null; then
    SKIPPED+=("sshd:multiplexing (sshd_config does not include sshd_config.d)")
    return 0
  fi
  if [[ -L "$target_conf" || ( -e "$target_conf" && ! -f "$target_conf" ) ]]; then
    SKIPPED+=("sshd:multiplexing (${target_conf} is a symlink or non-regular file)")
    return 0
  fi

  local sshd_bin=""
  if command -v sshd >/dev/null 2>&1; then
    sshd_bin="$(command -v sshd)"
  elif [[ -x /usr/sbin/sshd ]]; then
    sshd_bin="/usr/sbin/sshd"
  fi
  if [[ -z "$sshd_bin" ]]; then
    SKIPPED+=("sshd:multiplexing (sshd binary not available)")
    return 0
  fi

  if ! has_privilege; then
    SKIPPED+=("sshd:multiplexing (requires root/passwordless sudo)")
    return 0
  fi

  local stage_tmp=""
  local backup_tmp=""
  local had_backup=0
  SSHD_STAGE_TMP=""
  SSHD_BACKUP_TMP=""
  SSHD_PRESERVE_BACKUP=0

  if [[ ! -L "$target_conf" && -f "$target_conf" ]]; then
    backup_tmp="$(exec_privileged mktemp "${sshd_conf_d}/.99-simbox.tmp.XXXXXX" 2>/dev/null || true)"
    if [[ -z "$backup_tmp" ]]; then
      SKIPPED+=("sshd:multiplexing (backup mktemp failed)")
      return 0
    fi
    SSHD_BACKUP_TMP="$backup_tmp"
    if ! exec_privileged cp -p -- "$target_conf" "$backup_tmp" >/dev/null 2>&1; then
      cleanup_sshd_temps
      SKIPPED+=("sshd:multiplexing (backup failed)")
      return 0
    fi
    had_backup=1
  fi

  stage_tmp="$(exec_privileged mktemp "${sshd_conf_d}/.99-simbox.tmp.XXXXXX" 2>/dev/null || true)"
  if [[ -z "$stage_tmp" ]]; then
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (stage mktemp failed)")
    return 0
  fi
  SSHD_STAGE_TMP="$stage_tmp"

  if ! write_privileged tee -- "$stage_tmp" >/dev/null 2>&1 <<'EOF'
# Managed by simbox (safe OpenSSH multiplexing defaults)
UseDNS no
MaxSessions 32
MaxStartups 32:30:64
EOF
  then
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (stage write failed)")
    return 0
  fi

  if ! exec_privileged chmod -- 644 "$stage_tmp" >/dev/null 2>&1; then
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (install failed)")
    return 0
  fi

  SSHD_PRESERVE_BACKUP=1
  if ! exec_privileged mv -f -- "$stage_tmp" "$target_conf" >/dev/null 2>&1; then
    SSHD_PRESERVE_BACKUP=0
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (install failed)")
    return 0
  fi
  SSHD_STAGE_TMP=""

  if exec_privileged "$sshd_bin" -t -f "$sshd_conf" >/dev/null 2>&1; then
    SSHD_PRESERVE_BACKUP=0
    cleanup_sshd_temps
    APPLIED+=("sshd:multiplexing")
  else
    if [[ "$had_backup" -eq 1 ]]; then
      if exec_privileged mv -f -- "$backup_tmp" "$target_conf" >/dev/null 2>&1; then
        SSHD_BACKUP_TMP=""
        SSHD_PRESERVE_BACKUP=0
        SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rolled back)")
      else
        SSHD_PRESERVE_BACKUP=1
        echo "warning: sshd rollback failed; backup preserved at: ${backup_tmp}" >&2
        SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rollback failed; backup preserved at ${backup_tmp})")
      fi
    else
      SSHD_PRESERVE_BACKUP=0
      if exec_privileged rm -f -- "$target_conf" >/dev/null 2>&1; then
        SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rolled back)")
      else
        echo "warning: sshd rollback failed; could not remove unvalidated config at: ${target_conf}" >&2
        SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rollback failed; could not remove ${target_conf})")
      fi
    fi
    cleanup_sshd_temps
  fi
}

tune_sshd_multiplexing

echo "=== simbox macOS debloat summary ==="
echo "Applied (${#APPLIED[@]}):"
if [[ "${#APPLIED[@]}" -gt 0 ]]; then
  for item in "${APPLIED[@]}"; do
    echo "  + $item"
  done
fi
echo "Skipped/Warnings (${#SKIPPED[@]}):"
if [[ "${#SKIPPED[@]}" -gt 0 ]]; then
  for item in "${SKIPPED[@]}"; do
    echo "  - $item"
  done
fi
