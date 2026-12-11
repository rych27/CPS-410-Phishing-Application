#!/bin/zsh
cd -- "$(dirname -- "$0")" || exit 1
read -r "scanner_account?Gmail address: " || exit 1
[[ -n "${scanner_account//[[:space:]]/}" ]] || { print -u2 "A Gmail address is required."; exit 2; }
exec python3 gmail_imap.py --account="$scanner_account" --model rules --state gmail-rules-state --watch
