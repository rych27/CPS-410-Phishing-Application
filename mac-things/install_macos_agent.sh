#!/bin/bash
set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$HOME/Library/Application Support/PhishGuard"
LOG_DIR="$HOME/Library/Logs/PhishGuard"
PLIST="$HOME/Library/LaunchAgents/com.phishguard.agent.plist"
PYTHON="$APP_DIR/.venv/bin/python"

mkdir -p "$APP_DIR" "$LOG_DIR" "$(dirname "$PLIST")"
cp -R "$SOURCE_DIR/app" "$SOURCE_DIR/macos" "$APP_DIR/"
cp "$SOURCE_DIR/requirements.txt" "$APP_DIR/"
if [[ ! -x "$PYTHON" ]]; then /usr/bin/python3 -m venv "$APP_DIR/.venv"; fi
"$PYTHON" -m pip install --disable-pip-version-check --requirement "$APP_DIR/requirements.txt"
sed -e "s|__PYTHON__|$PYTHON|g" -e "s|__APP_DIR__|$APP_DIR|g" -e "s|__LOG_DIR__|$LOG_DIR|g" \
  "$SOURCE_DIR/macos/com.phishguard.agent.plist.template" > "$PLIST"
launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "PhishGuard agent is running. Clipboard scanning is disabled by default."
echo "Enable it with: $PYTHON $APP_DIR/macos/phishguardctl.py enable-clipboard"
