#!/usr/bin/env python3
"""Manage the local PhishGuard macOS background agent."""

import argparse
import json
from urllib.request import urlopen

from phishguard_agent import PORT, set_clipboard_scanning


def main():
    parser = argparse.ArgumentParser(description='PhishGuard background-agent controls')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('status')
    commands.add_parser('enable-clipboard', help='Scan copied URLs and notify on high-risk results')
    commands.add_parser('disable-clipboard', help='Stop automatic clipboard URL scanning')
    command = parser.parse_args().command
    if command == 'status':
        with urlopen(f'http://127.0.0.1:{PORT}/status', timeout=2) as response:
            print(json.dumps(json.load(response), indent=2))
    else:
        enabled = command == 'enable-clipboard'
        set_clipboard_scanning(enabled)
        print('Clipboard scanning ' + ('enabled.' if enabled else 'disabled.'))


if __name__ == '__main__':
    main()
