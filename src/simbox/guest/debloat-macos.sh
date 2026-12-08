#!/usr/bin/env bash
set -euo pipefail

# simbox guest optimizer for macOS VMs (idempotent, non-destructive).
# Default mode is 100% lossless visually (preserves Liquid Glass transparency,
# motion, and animations) while disabling Spotlight indexing, Siri prompts,
# Dock autohide delay, screensaver, and power sleep.
# Pass --minimal-ui to also opt in to reduceMotion, reduceTransparency, and
# disabling automatic window animations.

MINIMAL_UI=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --minimal-ui)
      MINIMAL_UI=1
      shift
      ;;
    -h|--help)
      echo "Usage: debloat-macos.sh [--minimal-ui]"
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

run_privileged() {
  local label="$1"
  shift
  if [[ "${EUID:-$(id -u </dev/null)}" -eq 0 ]]; then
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

# 3. Remove Dock autohide delay; only disable motion/transparency/animations with --minimal-ui.
run_user_default "ui:dock-no-delay" defaults write com.apple.dock autohide-time-modifier -float 0
if [[ "$MINIMAL_UI" -eq 1 ]]; then
  run_user_default "ui:reduce-motion" defaults write com.apple.universalaccess reduceMotion -bool true
  run_user_default "ui:reduce-transparency" defaults write com.apple.universalaccess reduceTransparency -bool true
  run_user_default "ui:disable-window-anim" defaults write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool false
fi

# 4. Disable idle screensaver and system/display sleep.
run_user_default "screensaver:off" defaults -currentHost write com.apple.screensaver idleTime -int 0

if command -v pmset >/dev/null 2>&1; then
  run_privileged "pmset:no-sleep" pmset -a sleep 0 displaysleep 0 disksleep 0
else
  SKIPPED+=("pmset:no-sleep (pmset not available)")
fi

echo "=== simbox macOS debloat summary ==="
echo "Applied (${#APPLIED[@]}):"
for item in "${APPLIED[@]+"${APPLIED[@]}"}"; do
  echo "  + $item"
done
echo "Skipped/Warnings (${#SKIPPED[@]}):"
for item in "${SKIPPED[@]+"${SKIPPED[@]}"}"; do
  echo "  - $item"
done
