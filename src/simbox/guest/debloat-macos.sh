#!/usr/bin/env bash
set -euo pipefail

# simbox guest optimizer for macOS VMs (idempotent, non-destructive, Bash 3.2 compatible).
# Default mode is 100% lossless visually and functionally: it preserves user accessibility
# preferences (restoring only exact pre-`--minimal-ui` values if a state snapshot exists)
# while preserving Metal 3, Audio, Clipboard, Biometrics, and Keychain, disabling Spotlight
# indexing, Siri prompts, Dock autohide delay, screensaver, power sleep, background
# ML/telemetry daemons, capping Xcode compile concurrency for 8 GiB RAM VMs, and
# configuring safe OpenSSH multiplexing limits.
# Pass --minimal-ui to snapshot current UI preferences and opt in to reduceMotion,
# reduceTransparency, and disabling automatic window animations.
# Pass --restore-ui to explicitly reset those three UI preferences to macOS defaults
# (e.g. on a legacy pre-Wave-1 VM without a saved state snapshot).

MINIMAL_UI=0
RESTORE_UI=0
SIM_TUNE=1
SIM_UDID=""
SIM_UUID_RE='^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'

SSHD_STAGE_TMP=""
SSHD_BACKUP_TMP=""
SSHD_PRESERVE_BACKUP=0
SSHD_VALIDATION_PENDING=0
SSHD_HAD_BACKUP=0
SSHD_TARGET_CONF=""

usage() {
  echo "Usage: debloat-macos.sh [--minimal-ui | --restore-ui] [--no-sim-tune] [--sim-udid <UDID>]"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --minimal-ui)
      MINIMAL_UI=1
      shift
      ;;
    --restore-ui)
      RESTORE_UI=1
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

if [[ "$MINIMAL_UI" -eq 1 && "$RESTORE_UI" -eq 1 ]]; then
  echo "error: cannot combine --minimal-ui with --restore-ui" >&2
  exit 2
fi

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

rollback_sshd_dropin() {
  local rc=0
  if [[ "${SSHD_HAD_BACKUP:-0}" -eq 1 ]]; then
    if [[ -n "${SSHD_BACKUP_TMP:-}" ]] \
      && exec_privileged test -e "$SSHD_BACKUP_TMP" >/dev/null 2>&1 \
      && exec_privileged mv -f -- "$SSHD_BACKUP_TMP" "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
      SSHD_BACKUP_TMP=""
      SSHD_PRESERVE_BACKUP=0
      SSHD_HAD_BACKUP=0
      SSHD_TARGET_CONF=""
    else
      SSHD_PRESERVE_BACKUP=1
      echo "warning: sshd rollback failed; backup preserved at: ${SSHD_BACKUP_TMP:-<missing>}" >&2
      rc=1
    fi
  elif [[ -n "${SSHD_TARGET_CONF:-}" ]]; then
    SSHD_PRESERVE_BACKUP=0
    if exec_privileged test -e "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
      if exec_privileged rm -f -- "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
        SSHD_TARGET_CONF=""
      else
        echo "warning: sshd rollback failed; could not remove unvalidated config at: ${SSHD_TARGET_CONF}" >&2
        rc=1
      fi
    else
      SSHD_TARGET_CONF=""
    fi
  fi
  SSHD_VALIDATION_PENDING=0
  return "$rc"
}

cleanup_sshd_temps() {
  if [[ "${SSHD_VALIDATION_PENDING:-0}" -eq 1 ]]; then
    rollback_sshd_dropin || true
  fi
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

# 3. Remove Dock autohide delay; preserve user accessibility preferences by default,
# restore only previously snapshotted --minimal-ui values if present, apply --minimal-ui
# with pre-change state capture, or explicitly reset via --restore-ui.
if [[ -n "${SIMBOX_GUEST_STATE_DIR:-}" ]]; then
  STATE_DIR="$SIMBOX_GUEST_STATE_DIR"
  MINIMAL_UI_STATE_FILE="${STATE_DIR}/minimal-ui.state"
elif [[ -n "${HOME:-}" ]]; then
  STATE_DIR="${HOME}/.local/state/simbox"
  MINIMAL_UI_STATE_FILE="${STATE_DIR}/minimal-ui.state"
else
  STATE_DIR=""
  MINIMAL_UI_STATE_FILE=""
fi

read_user_default_bool() {
  local domain="$1"
  local key="$2"
  local raw=""
  if ! raw="$(defaults read "$domain" "$key" </dev/null 2>/dev/null)"; then
    printf '%s\n' "__UNSET__"
    return 0
  fi
  raw="$(printf '%s' "$raw" | tr -d '[:space:]')"
  case "$raw" in
    1|true|TRUE|True|yes|YES|Yes)
      printf '%s\n' "true"
      ;;
    0|false|FALSE|False|no|NO|No)
      printf '%s\n' "false"
      ;;
    *)
      printf '%s\n' "__UNSET__"
      ;;
  esac
}

save_minimal_ui_state_if_needed() {
  if [[ -z "$STATE_DIR" || -z "$MINIMAL_UI_STATE_FILE" ]]; then
    SKIPPED+=("ui:save-state (HOME and SIMBOX_GUEST_STATE_DIR are unset)")
    return 1
  fi
  if [[ -L "$STATE_DIR" || ( -e "$STATE_DIR" && ! -d "$STATE_DIR" ) ]]; then
    SKIPPED+=("ui:save-state (${STATE_DIR} is a symlink or non-directory)")
    return 1
  fi
  if [[ -L "$MINIMAL_UI_STATE_FILE" || ( -e "$MINIMAL_UI_STATE_FILE" && ! -f "$MINIMAL_UI_STATE_FILE" ) ]]; then
    SKIPPED+=("ui:save-state (${MINIMAL_UI_STATE_FILE} is a symlink or non-regular file)")
    return 1
  fi
  if [[ -f "$MINIMAL_UI_STATE_FILE" ]]; then
    return 0
  fi
  if ! mkdir -p -- "$STATE_DIR" </dev/null >/dev/null 2>&1; then
    SKIPPED+=("ui:save-state (failed to create ${STATE_DIR})")
    return 1
  fi
  chmod -- 700 "$STATE_DIR" </dev/null >/dev/null 2>&1 || true

  local prev_motion=""
  local prev_trans=""
  local prev_anim=""
  local tmp_state=""
  prev_motion="$(read_user_default_bool com.apple.universalaccess reduceMotion)"
  prev_trans="$(read_user_default_bool com.apple.universalaccess reduceTransparency)"
  prev_anim="$(read_user_default_bool NSGlobalDomain NSAutomaticWindowAnimationsEnabled)"

  tmp_state="$(mktemp "${STATE_DIR}/.minimal-ui.state.tmp.XXXXXX" </dev/null 2>/dev/null || true)"
  if [[ -z "$tmp_state" ]]; then
    SKIPPED+=("ui:save-state (mktemp failed)")
    return 1
  fi
  if ! chmod -- 600 "$tmp_state" </dev/null >/dev/null 2>&1 \
    || ! printf 'reduceMotion=%s\nreduceTransparency=%s\nNSAutomaticWindowAnimationsEnabled=%s\n' \
         "$prev_motion" "$prev_trans" "$prev_anim" > "$tmp_state" \
    || ! mv -f -- "$tmp_state" "$MINIMAL_UI_STATE_FILE" </dev/null >/dev/null 2>&1; then
    rm -f -- "$tmp_state" </dev/null >/dev/null 2>&1 || true
    SKIPPED+=("ui:save-state (failed to write ${MINIMAL_UI_STATE_FILE})")
    return 1
  fi
  return 0
}

restore_user_default_bool() {
  local label="$1"
  local domain="$2"
  local key="$3"
  local val="$4"
  if [[ "$val" == "__UNSET__" ]]; then
    if defaults delete "$domain" "$key" </dev/null >/dev/null 2>&1; then
      APPLIED+=("$label")
      return 0
    fi
    if ! defaults read "$domain" "$key" </dev/null >/dev/null 2>&1; then
      APPLIED+=("$label")
      return 0
    fi
    SKIPPED+=("$label (defaults delete failed)")
    return 1
  fi
  if defaults write "$domain" "$key" -bool "$val" </dev/null >/dev/null 2>&1; then
    APPLIED+=("$label")
    return 0
  fi
  SKIPPED+=("$label (defaults write failed)")
  return 1
}

restore_minimal_ui_from_state() {
  if [[ -z "$STATE_DIR" || -z "$MINIMAL_UI_STATE_FILE" ]]; then
    return 0
  fi
  if [[ -L "$STATE_DIR" || ( -e "$STATE_DIR" && ! -d "$STATE_DIR" ) ]]; then
    SKIPPED+=("ui:restore-state (${STATE_DIR} is a symlink or non-directory)")
    return 0
  fi
  if [[ -L "$MINIMAL_UI_STATE_FILE" || ( -e "$MINIMAL_UI_STATE_FILE" && ! -f "$MINIMAL_UI_STATE_FILE" ) ]]; then
    SKIPPED+=("ui:restore-state (${MINIMAL_UI_STATE_FILE} is a symlink or non-regular file)")
    return 0
  fi
  if [[ ! -f "$MINIMAL_UI_STATE_FILE" ]]; then
    return 0
  fi
  if [[ ! -r "$MINIMAL_UI_STATE_FILE" ]]; then
    SKIPPED+=("ui:restore-state (state file unreadable)")
    return 0
  fi
  if ! command -v defaults >/dev/null 2>&1; then
    SKIPPED+=("ui:restore-state (defaults command not available)")
    return 0
  fi

  local saved_motion=""
  local saved_trans=""
  local saved_anim=""
  local line=""
  local key=""
  local val=""
  local invalid=0
  local state_content=""

  if ! state_content="$(cat -- "$MINIMAL_UI_STATE_FILE" </dev/null 2>/dev/null)"; then
    SKIPPED+=("ui:restore-state (state file unreadable)")
    return 0
  fi

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ -z "$line" ]]; then
      continue
    fi
    case "$line" in
      *=*)
        key="${line%%=*}"
        val="${line#*=}"
        ;;
      *)
        invalid=1
        break
        ;;
    esac
    case "$val" in
      true|false|__UNSET__) ;;
      *)
        invalid=1
        break
        ;;
    esac
    case "$key" in
      reduceMotion) saved_motion="$val" ;;
      reduceTransparency) saved_trans="$val" ;;
      NSAutomaticWindowAnimationsEnabled) saved_anim="$val" ;;
      *)
        invalid=1
        break
        ;;
    esac
  done <<EOF
$state_content
EOF

  if [[ "$invalid" -ne 0 || -z "$saved_motion" || -z "$saved_trans" || -z "$saved_anim" ]]; then
    SKIPPED+=("ui:restore-state (invalid state file ${MINIMAL_UI_STATE_FILE})")
    return 0
  fi

  local restore_ok=1
  restore_user_default_bool "ui:restore-motion" com.apple.universalaccess reduceMotion "$saved_motion" || restore_ok=0
  restore_user_default_bool "ui:restore-transparency" com.apple.universalaccess reduceTransparency "$saved_trans" || restore_ok=0
  restore_user_default_bool "ui:restore-window-anim" NSGlobalDomain NSAutomaticWindowAnimationsEnabled "$saved_anim" || restore_ok=0

  if [[ "$restore_ok" -eq 1 && -n "$STATE_DIR" && ! -L "$STATE_DIR" && -d "$STATE_DIR" && ! -L "$MINIMAL_UI_STATE_FILE" && -f "$MINIMAL_UI_STATE_FILE" ]]; then
    rm -f -- "$MINIMAL_UI_STATE_FILE" </dev/null >/dev/null 2>&1 || true
  fi
}

run_user_default "ui:dock-no-delay" defaults write com.apple.dock autohide-time-modifier -float 0
if [[ "$MINIMAL_UI" -eq 1 ]]; then
  if ! command -v defaults >/dev/null 2>&1; then
    SKIPPED+=("ui:reduce-motion (defaults command not available)")
    SKIPPED+=("ui:reduce-transparency (defaults command not available)")
    SKIPPED+=("ui:disable-window-anim (defaults command not available)")
  elif save_minimal_ui_state_if_needed; then
    run_user_default "ui:reduce-motion" defaults write com.apple.universalaccess reduceMotion -bool true
    run_user_default "ui:reduce-transparency" defaults write com.apple.universalaccess reduceTransparency -bool true
    run_user_default "ui:disable-window-anim" defaults write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool false
  else
    SKIPPED+=("ui:minimal-ui (skipped because pre-change state could not be saved)")
  fi
elif [[ "$RESTORE_UI" -eq 1 ]]; then
  if command -v defaults >/dev/null 2>&1; then
    restore_ui_ok=1
    restore_user_default_bool "ui:restore-motion" com.apple.universalaccess reduceMotion "false" || restore_ui_ok=0
    restore_user_default_bool "ui:restore-transparency" com.apple.universalaccess reduceTransparency "false" || restore_ui_ok=0
    restore_user_default_bool "ui:restore-window-anim" NSGlobalDomain NSAutomaticWindowAnimationsEnabled "true" || restore_ui_ok=0
    if [[ "$restore_ui_ok" -eq 1 && -n "$STATE_DIR" && ! -L "$STATE_DIR" && -d "$STATE_DIR" && -n "$MINIMAL_UI_STATE_FILE" && ! -L "$MINIMAL_UI_STATE_FILE" && -f "$MINIMAL_UI_STATE_FILE" ]]; then
      rm -f -- "$MINIMAL_UI_STATE_FILE" </dev/null >/dev/null 2>&1 || true
    fi
  else
    SKIPPED+=("ui:restore-motion (defaults command not available)")
    SKIPPED+=("ui:restore-transparency (defaults command not available)")
    SKIPPED+=("ui:restore-window-anim (defaults command not available)")
  fi
else
  restore_minimal_ui_from_state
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
is_simbox_managed_sshd_dropin() {
  local conf_path="$1"
  local content=""
  if ! content="$(exec_privileged cat -- "$conf_path" 2>/dev/null)"; then
    return 1
  fi
  local line_num=0
  local line=""
  local trimmed=""
  while IFS= read -r line || [[ -n "$line" ]]; do
    line_num=$((line_num + 1))
    line="${line%$'\r'}"
    if [[ "$line_num" -eq 1 ]]; then
      case "$line" in
        "# Managed by simbox"*) ;;
        *) return 1 ;;
      esac
      continue
    fi
    trimmed="$(printf '%s\n' "$line" | LC_ALL=C sed 's/^[[:space:]]*//')"
    if [[ -z "$trimmed" ]]; then
      continue
    fi
    case "$trimmed" in
      \#*) continue ;;
    esac
    if ! printf '%s\n' "$trimmed" | LC_ALL=C grep -Eiq '^(MaxSessions|MaxStartups|UseDNS)([[:space:]]+|=)[[:graph:]]+([[:space:]]*(#.*)?)?$'; then
      return 1
    fi
  done <<EOF
$content
EOF
  if [[ "$line_num" -eq 0 ]]; then
    return 1
  fi
  return 0
}

tune_sshd_multiplexing() {
  local etc_dir="${SIMBOX_SSHD_ETC_DIR:-/etc/ssh}"
  local sshd_conf="${etc_dir}/sshd_config"
  local sshd_conf_d="${etc_dir}/sshd_config.d"
  local target_conf="${sshd_conf_d}/99-simbox.conf"

  if ! has_privilege; then
    SKIPPED+=("sshd:multiplexing (requires root/passwordless sudo)")
    return 0
  fi

  local sshd_bin=""
  if command -v sshd >/dev/null 2>&1; then
    sshd_bin="$(command -v sshd)"
  elif exec_privileged test -x /usr/sbin/sshd >/dev/null 2>&1; then
    sshd_bin="/usr/sbin/sshd"
  fi
  if [[ -z "$sshd_bin" ]]; then
    SKIPPED+=("sshd:multiplexing (sshd binary not available)")
    return 0
  fi

  if exec_privileged test -L "$sshd_conf_d" >/dev/null 2>&1 \
    || ! exec_privileged test -d "$sshd_conf_d" >/dev/null 2>&1; then
    SKIPPED+=("sshd:multiplexing (${sshd_conf_d} directory not found)")
    return 0
  fi
  if exec_privileged test -L "$sshd_conf" >/dev/null 2>&1 \
    || ! exec_privileged test -f "$sshd_conf" >/dev/null 2>&1 \
    || ! exec_privileged grep -Eiq -e '^[[:space:]]*include[[:space:]]+[^#]*sshd_config\.d/(\*|\*\.conf)([[:space:]]|$|")' -- "$sshd_conf" >/dev/null 2>&1; then
    SKIPPED+=("sshd:multiplexing (sshd_config does not include sshd_config.d)")
    return 0
  fi
  if exec_privileged test -L "$target_conf" >/dev/null 2>&1 \
    || { exec_privileged test -e "$target_conf" >/dev/null 2>&1 && ! exec_privileged test -f "$target_conf" >/dev/null 2>&1; }; then
    SKIPPED+=("sshd:multiplexing (${target_conf} is a symlink or non-regular file)")
    return 0
  fi

  local stage_tmp=""
  local backup_tmp=""
  local had_backup=0
  SSHD_STAGE_TMP=""
  SSHD_BACKUP_TMP=""
  SSHD_PRESERVE_BACKUP=0
  SSHD_VALIDATION_PENDING=0
  SSHD_HAD_BACKUP=0
  SSHD_TARGET_CONF=""

  if ! exec_privileged test -L "$target_conf" >/dev/null 2>&1 \
    && exec_privileged test -f "$target_conf" >/dev/null 2>&1; then
    if ! is_simbox_managed_sshd_dropin "$target_conf"; then
      SKIPPED+=("sshd:multiplexing (existing drop-in has custom administrator settings; left untouched)")
      return 0
    fi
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

  SSHD_TARGET_CONF="$target_conf"
  SSHD_HAD_BACKUP="$had_backup"
  SSHD_PRESERVE_BACKUP=1
  SSHD_VALIDATION_PENDING=1
  if ! exec_privileged mv -f -- "$stage_tmp" "$target_conf" >/dev/null 2>&1; then
    SSHD_VALIDATION_PENDING=0
    SSHD_PRESERVE_BACKUP=0
    SSHD_HAD_BACKUP=0
    SSHD_TARGET_CONF=""
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (install failed)")
    return 0
  fi
  SSHD_STAGE_TMP=""

  if exec_privileged "$sshd_bin" -t -f "$sshd_conf" >/dev/null 2>&1; then
    SSHD_VALIDATION_PENDING=0
    SSHD_PRESERVE_BACKUP=0
    SSHD_HAD_BACKUP=0
    SSHD_TARGET_CONF=""
    cleanup_sshd_temps
    APPLIED+=("sshd:multiplexing")
  else
    local saved_backup="${SSHD_BACKUP_TMP:-}"
    local saved_target="${SSHD_TARGET_CONF:-}"
    local saved_had_backup="${SSHD_HAD_BACKUP:-0}"
    if rollback_sshd_dropin; then
      SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rolled back)")
    elif [[ "$saved_had_backup" -eq 1 && -n "$saved_backup" ]]; then
      SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rollback failed; backup preserved at ${saved_backup})")
    else
      SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rollback failed; could not remove ${saved_target})")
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
