# CPS-410 Email Security Scanner

A senior design capstone that scores saved email and optionally monitors Gmail.
Scoring uses transparent rules on your computer. The scanner does not open
links or send email. No Ollama or external scoring service is required.

## Try it without Gmail

Use Python 3.10 or newer. From the repository folder:

```sh
python3 scanner.py --eml /path/to/example.eml --model rules
```

Use `--denylist PATH` to supply a local domain list for this command, or omit
`--model rules` to extract message details without scoring. Scores are heuristic
signals, not proof: legitimate messages can be flagged and phishing can be missed.

## Set up Gmail monitoring

1. Use an account you own or are authorized to manage. Create a dedicated
   [Google app password](https://support.google.com/accounts/answer/185833) if your
   account permits it. Do not use your regular Google password.
2. Run either the desktop window or terminal command below. Monitoring reads
   message content over Gmail IMAP. It adds a star and the
   **Security Scanner - High Risk** label to messages scoring **61 or higher**.
   It does not delete or move messages.
3. Use a separate history directory for each account. Only run one scanner per
   history directory. The default desktop and launcher folder is `gmail-rules-state`.

### macOS desktop window

Use a Python installation with Tkinter. `python3 -m tkinter` checks that it can
open a window. Start the app with:

```sh
zsh Open-Scanner.command
```

You can also use `python3 desktop.py`. Enter the Gmail address and app password,
choose a history folder, and click **Start scanning**. Uncheck the repeat option
for one scan. The table shows the latest 200 high-risk records. Select a row to
see which rules fired. **Stop** ends the scan; keep your Mac awake for repeat scans.

### Terminal

```sh
python3 gmail_imap.py --account you@gmail.com --state gmail-rules-state
```

Enter the app password at the hidden prompt. Add `--watch` to poll about every
15 minutes, or use `zsh Rules-Only.command` on macOS for an interactive launcher.
Press Ctrl+C to stop. The desktop passes its password through a pipe, not as a
command-line argument.

### Alerts and local records

Scores of 61–80 are high risk; scores of 81–100 are critical risk. On macOS the
scanner requests a desktop alert with the score but no sender or subject.
Test the alert without accessing Gmail:

```sh
python3 gmail_imap.py --test-notification
```

If no alert appears, check macOS Notification Center and notification settings.
SQLite tracks scanned messages and retries. The history folder's `risk-log.csv`
includes timestamps, senders, subjects, **Risk Score**, and the matched indicators.
Keep that folder private. Do not commit it, app passwords, or real email samples.
Close the scanner before moving its history; revoke its Google app password when
you no longer need it.
