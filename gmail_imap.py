"""Gmail IMAP monitoring with offline scoring, high-risk flags, and CSV history."""
import argparse
from contextlib import closing
import csv
from datetime import datetime, timezone
from email.utils import format_datetime
import getpass
import imaplib
import json
import os
from pathlib import Path
import sqlite3
import ssl
import time

import scanner


CSV_HEADERS = ("Timestamp", "Sender", "Subject", "Risk Score", "Risk Indicators")


def require_ok(result):
    status, data = result
    if status != "OK":
        raise RuntimeError("Gmail IMAP operation failed")
    return data


def csv_cell(value):
    if isinstance(value, str) and (value.startswith(("\t", "\r", "\n"))
                                  or value.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠"))):
        return "'" + value
    return value


def write_log(db, path):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(CSV_HEADERS)
        for (report,) in db.execute("SELECT report FROM messages WHERE report IS NOT NULL ORDER BY rowid"):
            writer.writerow([csv_cell(value) for value in json.loads(report)])
    temporary.replace(path)


def poll(db, account, password, model, state):
    started = int(time.time())
    with imaplib.IMAP4_SSL("imap.gmail.com", ssl_context=ssl.create_default_context(),
                          timeout=60) as mailbox:
        try:
            require_ok(mailbox.login(account, password))
        except imaplib.IMAP4.error as error:
            detail = str(error)
            reason = "Gmail rejected authentication"
            if "AUTHENTICATIONFAILED" in detail:
                reason = "Gmail did not accept this account and app-password combination"
            elif "Application-specific password required" in detail:
                reason = "Gmail requires an app password for this sign-in"
            elif "ALERT" in detail:
                reason = "Gmail returned an account-access alert"
            raise ValueError(reason + ". Check that the app password belongs to the entered email address.") from None
        print("Gmail sign-in succeeded. Opening inbox.", flush=True)
        require_ok(mailbox.select("INBOX"))
        validity = mailbox.response("UIDVALIDITY")[1][0].decode("ascii")
        if not validity.isdigit():
            raise RuntimeError("Missing Gmail UIDVALIDITY")
        previous = db.execute("SELECT value FROM settings WHERE key='cursor'").fetchone()
        date = format_datetime(datetime.fromtimestamp(
            int(previous[0]) - 86400 if previous else started, timezone.utc))[5:16]
        # IMAP dates require day-Mon-year, with English month names.
        date = date.replace(" ", "-")
        unseen = require_ok(mailbox.uid("SEARCH", None, "UNSEEN"))[0].split()
        recent = require_ok(mailbox.uid("SEARCH", None, "SINCE", date))[0].split()
        with db:
            db.executemany("INSERT OR IGNORE INTO messages (validity, uid) VALUES (?, ?)",
                           ((validity, uid.decode("ascii")) for uid in set(unseen + recent)))
            db.execute("INSERT OR REPLACE INTO settings VALUES ('cursor', ?)", (started,))
        # Old UID generations refer to a previous inbox and cannot safely be flagged.
        with db:
            db.execute("UPDATE messages SET done=1 WHERE validity != ?", (validity,))
        failures = 0
        for uid, report in db.execute(
                "SELECT uid, report FROM messages WHERE validity=? AND done=0",
                (validity,)).fetchall():
            try:
                if report is None:
                    parts = require_ok(mailbox.uid("FETCH", uid, "(BODY.PEEK[])"))
                    raw = next((part[1] for part in parts if isinstance(part, tuple)), None)
                    if not isinstance(raw, bytes):
                        raise RuntimeError("No message body returned by Gmail")
                    mail = scanner.extract(raw)
                    score, indicators = scanner.analyze_rules(mail, set())
                    if score < 61:
                        with db:
                            db.execute("UPDATE messages SET done=1 WHERE validity=? AND uid=?",
                                       (validity, uid))
                        continue
                    report = json.dumps([datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                         mail["sender"], mail["subject"], score, "\n".join(indicators)])
                    with db:
                        db.execute("UPDATE messages SET report=? WHERE validity=? AND uid=?",
                                   (report, validity, uid))
                # Both additive updates are safe to retry after a partial failure.
                require_ok(mailbox.uid("STORE", uid, "+FLAGS.SILENT", "(\\Flagged)"))
                require_ok(mailbox.uid("STORE", uid, "+X-GM-LABELS.SILENT",
                                       '("Security Scanner - High Risk")'))
                with db:
                    db.execute("UPDATE messages SET done=1 WHERE validity=? AND uid=?",
                               (validity, uid))
            except Exception as error:
                failures += 1
                print(f"Email queued for retry ({type(error).__name__}).", flush=True)
        write_log(db, state / "risk-log.csv")
        print(f"Scan finished. Pending failures: {failures}.", flush=True)
        return failures


def main():
    parser = argparse.ArgumentParser(description="Scan Gmail with offline rules, star and label high-risk messages, and export a local CSV.")
    parser.add_argument("--account")
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--model", choices=("rules",), default="rules")
    parser.add_argument("--state", type=Path, default=Path("gmail-imap-state"))
    args = parser.parse_args()
    if not args.account:
        parser.error("--account is required for Gmail monitoring")
    account = args.account.strip().lower()
    password = getpass.getpass("Gmail app password (hidden): ").strip().replace(" ", "")
    if not password:
        raise ValueError("App password is required")
    os.umask(0o077)
    args.state.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(args.state / "lock.sqlite3", timeout=0)) as lock:
        lock.execute("BEGIN EXCLUSIVE")
        with closing(sqlite3.connect(args.state / "scan.sqlite3")) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value);
                CREATE TABLE IF NOT EXISTS messages (
                    validity TEXT, uid TEXT, report TEXT, done INTEGER DEFAULT 0,
                    PRIMARY KEY (validity, uid)
                );
            """)
            previous = db.execute("SELECT value FROM settings WHERE key='account'").fetchone()
            if previous and previous[0] != account:
                raise ValueError("Use a different --state directory for each Gmail account")
            with db:
                db.execute("INSERT OR IGNORE INTO settings VALUES ('account', ?)", (account,))
            while True:
                started = time.monotonic()
                try:
                    failures = poll(db, account, password, args.model, args.state)
                except imaplib.IMAP4.error:
                    raise RuntimeError("The IMAP session failed after connection. Retry the command. If sign-in succeeded, the failure is in a later mailbox operation.") from None
                except (OSError, RuntimeError) as error:
                    print(f"Scan interrupted ({type(error).__name__}). Will retry in watch mode.", flush=True)
                    failures = 1
                if not args.watch:
                    return int(bool(failures))
                time.sleep(max(0, 900 - (time.monotonic() - started)))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        raise SystemExit(str(error))
