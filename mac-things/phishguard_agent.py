#!/usr/bin/env python3
"""A transparent, user-level macOS URL scanner background agent."""

import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP_DIR))
from app.scanner import scan  # noqa: E402

SERVICE_NAME = 'PhishGuard'
PORT = int(os.getenv('PHISHGUARD_AGENT_PORT', '8766'))
POLL_SECONDS = float(os.getenv('PHISHGUARD_CLIPBOARD_POLL_SECONDS', '2'))
BASE_DIR = Path(os.getenv('PHISHGUARD_CONFIG_DIR', Path.home() / 'Library' / 'Application Support' / SERVICE_NAME))
CONFIG_PATH = BASE_DIR / 'config.json'
LOG_DIR = Path.home() / 'Library' / 'Logs' / SERVICE_NAME
DEFAULT_CONFIG = {'clipboard_scanning': False, 'notify_at_or_above': 55}
URL_PATTERN = re.compile(r'^(?:https?://)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d{1,5})?(?:[/?#][^\s]*)?$', re.I)


def ensure_config():
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    if not CONFIG_PATH.exists():
        write_config(DEFAULT_CONFIG)


def load_config():
    ensure_config()
    try:
        saved = json.loads(CONFIG_PATH.read_text())
        return {**DEFAULT_CONFIG, **saved}
    except (OSError, json.JSONDecodeError):
        return DEFAULT_CONFIG.copy()


def write_config(config):
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    temporary = CONFIG_PATH.with_suffix('.tmp')
    temporary.write_text(json.dumps(config, indent=2) + '\n')
    temporary.replace(CONFIG_PATH)


def set_clipboard_scanning(enabled):
    config = load_config()
    config['clipboard_scanning'] = enabled
    write_config(config)


def clipboard_url():
    """Return a URL only when the entire clipboard is a URL, never log its contents."""
    try:
        copied = subprocess.run(['pbpaste'], capture_output=True, text=True, timeout=2, check=False).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    if not copied or len(copied) > 2048 or not URL_PATTERN.fullmatch(copied):
        return None
    return copied


def notify(title, message):
    # Argument passing keeps clipboard-derived text out of a shell command.
    try:
        subprocess.run(['osascript', '-e', 'on run argv', '-e', 'display notification (item 2 of argv) with title (item 1 of argv)', '-e', 'end run', title, message], timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        logging.exception('Notification failed')


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.last_checked_host = None
        self.last_checked_at = None
        self.last_score = None
        self.last_verdict = None
        self.last_error = None

    def record(self, result=None, error=None):
        with self.lock:
            self.last_checked_at = datetime.now(timezone.utc).isoformat()
            self.last_error = error
            if result:
                self.last_checked_host = result['host']
                self.last_score = result['score']
                self.last_verdict = result['verdict']

    def status(self):
        with self.lock:
            return {
                'service': SERVICE_NAME,
                'running': True,
                'clipboard_scanning': load_config()['clipboard_scanning'],
                'last_checked_host': self.last_checked_host,
                'last_checked_at': self.last_checked_at,
                'last_score': self.last_score,
                'last_verdict': self.last_verdict,
                'last_error': self.last_error,
            }


STATE = State()


class AgentHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        return

    def do_GET(self):
        if self.path not in {'/health', '/status'}:
            self.send_error(404)
            return
        body = json.dumps({'status': 'ok'} if self.path == '/health' else STATE.status()).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(body)


def monitor_clipboard():
    previous = None
    while True:
        config = load_config()
        if not config['clipboard_scanning']:
            previous = None
            time.sleep(POLL_SECONDS)
            continue
        candidate = clipboard_url()
        if not candidate or candidate == previous:
            time.sleep(POLL_SECONDS)
            continue
        previous = candidate
        try:
            result = scan(candidate)
            STATE.record(result=result)
            logging.info('Scanned clipboard URL for host=%s score=%s', result['host'], result['score'])
            if result['score'] >= config['notify_at_or_above']:
                notify('PhishGuard warning', f"{result['host']} scored {result['score']}/100. Avoid opening it until verified.")
        except Exception as error:
            STATE.record(error='Scan unavailable')
            logging.exception('Clipboard scan failed: %s', error)
        time.sleep(POLL_SECONDS)


def configure_logging():
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(filename=LOG_DIR / 'agent.log', level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')


def main():
    configure_logging()
    ensure_config()
    server = ThreadingHTTPServer(('127.0.0.1', PORT), AgentHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    logging.info('Agent started on loopback port %s', PORT)
    monitor_clipboard()


if __name__ == '__main__':
    main()
