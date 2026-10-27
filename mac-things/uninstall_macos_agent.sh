#!/bin/bash
set -euo pipefail
PLIST="$HOME/Library/LaunchAgents/com.phishguard.agent.plist"
launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
echo "PhishGuard background agent stopped and removed. Settings and logs were preserved."
