"""Local desktop interface for the Gmail IMAP scanner."""
from collections import deque
import csv
from pathlib import Path
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, font, messagebox, ttk

ROOT = Path(__file__).resolve().parent

BACKGROUND = "#eef3f7"
CARD = "#ffffff"
INK = "#142639"
MUTED = "#4e6275"
BORDER = "#d7e1e9"
NAVY = "#152f47"
TEAL = "#08766b"
TEAL_DARK = "#055a52"
EMPTY = "No detections to show. Messages scoring 61 or higher will appear here."
SELECT = "Select a message to see what triggered its score."


def scanner_command(account, state, watch):
    command = [
        sys.executable, "-u", str(ROOT / "gmail_imap.py"),
        "--account", account, "--model", "rules",
        "--state", str(state), "--password-stdin",
    ]
    if watch:
        command.append("--watch")
    return command


def read_detections(path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8-sig", newline="") as file:
        rows = deque(csv.DictReader(file), maxlen=200)
    return list(reversed(rows))



def dashboard_styles(root):
    style = ttk.Style(root)
    # The built-in clam theme supports our colors on macOS as well as Linux.
    style.theme_use("clam")
    base = font.nametofont("TkDefaultFont", root=root)
    family = base.actual("family")
    mono = font.nametofont("TkFixedFont", root=root).actual("family")
    style.configure(".", font=(family, 11), foreground=INK, background=CARD)
    style.configure("Canvas.TFrame", background=BACKGROUND)
    style.configure("Hero.TFrame", background=NAVY)
    style.configure("Card.TFrame", background=CARD, bordercolor=BORDER, relief="solid", borderwidth=1)
    style.configure("HeroTitle.TLabel", background=NAVY, foreground="#ffffff", font=(family, 24, "bold"))
    style.configure("HeroCopy.TLabel", background=NAVY, foreground="#d3e4f0", font=(family, 11))
    style.configure("HeroTag.TLabel", background="#234863", foreground="#e3f4ff",
                    font=(family, 9, "bold"), padding=(11, 6))
    style.configure("Section.TLabel", font=(family, 14, "bold"), foreground=INK)
    style.configure("Field.TLabel", font=(family, 10, "bold"), foreground=INK)
    style.configure("Muted.TLabel", foreground=MUTED)
    style.configure("Count.TLabel", background="#e1f4f0", foreground=TEAL_DARK,
                    font=(family, 10, "bold"), padding=(10, 4))
    style.configure("Status.TLabel", background="#edf3f8", foreground=NAVY,
                    font=(family, 10, "bold"), padding=(11, 6))
    style.configure("Footer.TLabel", background=BACKGROUND, foreground=MUTED, font=(family, 9))
    style.configure("TEntry", fieldbackground=CARD, foreground=INK, padding=(8, 5),
                    bordercolor=BORDER, lightcolor=CARD, darkcolor=CARD)
    style.map("TEntry", bordercolor=[("focus", TEAL)], fieldbackground=[("disabled", "#edf1f4")])
    style.configure("TButton", padding=(11, 5), background="#f1f5f8", foreground=INK,
                    bordercolor=BORDER, lightcolor="#f1f5f8", darkcolor="#f1f5f8")
    style.map("TButton", background=[("active", "#e2edf4"), ("disabled", "#f3f5f7")],
              foreground=[("disabled", "#718294")], bordercolor=[("focus", TEAL)])
    style.configure("Primary.TButton", background=TEAL, foreground="#ffffff", bordercolor=TEAL,
                    font=(family, 11, "bold"), padding=(15, 6), lightcolor=TEAL, darkcolor=TEAL)
    style.map("Primary.TButton", background=[("disabled", "#edf2f4"), ("active", TEAL_DARK)],
              foreground=[("disabled", "#62788a")], bordercolor=[("focus", NAVY)])
    style.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=INK,
                    bordercolor=BORDER, rowheight=28)
    style.configure("Treeview.Heading", background="#eaf1f6", foreground=NAVY,
                    font=(family, 10, "bold"), padding=(8, 6), relief="flat")
    style.map("Treeview", background=[("selected", "#cfece7")], foreground=[("selected", INK)])
    return family, mono


def risk_score(value):
    value = value or ""
    return int(value) if value.isascii() and value.isdecimal() and len(value) <= 3 else None


class ScannerWindow:
    def __init__(self, root):
        self.root = root
        self.process = None
        self.events = queue.Queue()
        self.stopping = False
        self.closing = False
        self.report_signature = None
        self.detections = []

        root.title("Email Security Scanner")
        root.geometry("1080x820")
        root.minsize(800, 700)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.configure(background=BACKGROUND)
        family, mono = dashboard_styles(root)

        frame = ttk.Frame(root, padding=(18, 14), style="Canvas.TFrame")
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(2, weight=1)

        hero = ttk.Frame(frame, padding=(18, 12), style="Hero.TFrame")
        hero.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        hero.columnconfigure(0, weight=1)
        ttk.Label(hero, text="Email Security Scanner", style="HeroTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(hero, text="Review suspicious Gmail messages and see which rules flagged them.",
                  style="HeroCopy.TLabel").grid(row=1, column=0, sticky="w", pady=(3, 0))
        ttk.Label(hero, text="LOCAL SCORING", style="HeroTag.TLabel").grid(
            row=0, column=1, rowspan=2, sticky="e", padx=(10, 0))

        self.account = tk.StringVar(value="")
        self.password = tk.StringVar()
        self.state = tk.StringVar(value=str(ROOT / "gmail-rules-state"))
        self.watch = tk.BooleanVar(value=True)
        self.status = tk.StringVar(value="Ready")
        self.visible_count = tk.StringVar(value="0 shown")
        self.details = tk.StringVar(value=EMPTY)
        self.fields = []

        setup = ttk.Frame(frame, style="Card.TFrame", padding=(14, 10))
        setup.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        setup.columnconfigure(1, weight=1, uniform="setup")
        setup.columnconfigure(3, weight=1, uniform="setup")
        ttk.Label(setup, text="Scan setup", style="Section.TLabel").grid(
            row=0, column=0, columnspan=5, sticky="w", pady=(0, 4))
        for column, label, variable in (
            (0, "Gmail address", self.account),
            (2, "App password", self.password),
        ):
            ttk.Label(setup, text=label, style="Field.TLabel").grid(
                row=1, column=column, sticky="w", padx=(0, 9))
            entry = ttk.Entry(setup, textvariable=variable, show="•" if column == 2 else "", width=16)
            entry.grid(row=1, column=column + 1, columnspan=2 if column == 2 else 1,
                       sticky="ew", padx=(0, 14 if column == 0 else 0))
            self.fields.append(entry)

        ttk.Label(setup, text="History folder", style="Field.TLabel").grid(
            row=2, column=0, sticky="w", padx=(0, 9), pady=(5, 0))
        state = ttk.Entry(setup, textvariable=self.state, width=16)
        state.grid(row=2, column=1, columnspan=3, sticky="ew", pady=(5, 0))
        self.fields.append(state)
        self.browse_button = ttk.Button(setup, text="Choose…", command=self.browse)
        self.browse_button.grid(row=2, column=4, sticky="ew", padx=(8, 0), pady=(5, 0))
        self.fields.append(self.browse_button)

        actions = ttk.Frame(setup)
        actions.grid(row=3, column=0, columnspan=5, sticky="ew", pady=(7, 0))
        self.start_button = ttk.Button(actions, text="Start scanning", command=self.start, style="Primary.TButton")
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(actions, text="Stop", command=self.stop, state="disabled")
        self.stop_button.pack(side="left", padx=(7, 10))
        ttk.Label(actions, textvariable=self.status, style="Status.TLabel").pack(side="left")
        watch = ttk.Checkbutton(actions, text="Repeat every 15 minutes", variable=self.watch)
        watch.pack(side="right")
        self.fields.append(watch)

        table_card = ttk.Frame(frame, style="Card.TFrame", padding=(14, 10))
        table_card.grid(row=2, column=0, sticky="nsew", pady=(0, 10))
        table_card.rowconfigure(2, weight=1)
        table_card.columnconfigure(0, weight=1)
        ttk.Label(table_card, text="High-risk detections", style="Section.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(table_card, textvariable=self.visible_count, style="Count.TLabel").grid(row=0, column=1, sticky="e")
        ttk.Label(table_card, text="High  61–80    ·    Critical  81–100    ·    Latest 200 records",
                  style="Muted.TLabel").grid(row=1, column=0, columnspan=2, sticky="w", pady=(3, 7))

        self.table = ttk.Treeview(table_card, columns=("time", "sender", "subject", "score"),
                                  show="headings", height=4)
        for key, title, width, minimum in (("time", "Detected at (UTC)", 196, 130),
                                          ("sender", "Sender", 220, 120),
                                          ("subject", "Subject", 330, 140),
                                          ("score", "Risk", 114, 86)):
            anchor = "center" if key == "score" else "w"
            self.table.heading(key, text=title, anchor=anchor)
            self.table.column(key, width=width, minwidth=minimum, anchor=anchor,
                              stretch=key in ("subject", "sender"))
        self.table.grid(row=2, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(table_card, orient="vertical", command=self.table.yview)
        scrollbar.grid(row=2, column=1, sticky="ns")
        self.table.configure(yscrollcommand=scrollbar.set)
        self.table.bind("<<TreeviewSelect>>", self.show_indicators)
        self.table.tag_configure("alternate", background="#f2f6f9")
        self.table.tag_configure("high", foreground="#724718")
        self.table.tag_configure("critical", foreground="#9d312e")
        self.empty_table = ttk.Label(table_card, text=EMPTY, style="Muted.TLabel", padding=9)

        lower = ttk.Frame(frame, style="Canvas.TFrame")
        lower.grid(row=3, column=0, sticky="ew", pady=(0, 7))
        lower.columnconfigure((0, 1), weight=1, uniform="panels")
        for column, title in ((0, "Why it was flagged"), (1, "Scan activity")):
            pane = ttk.Frame(lower, style="Card.TFrame", padding=(12, 8))
            pane.grid(row=0, column=column, sticky="nsew",
                      padx=(0, 5) if column == 0 else (5, 0))
            pane.columnconfigure(0, weight=1)
            ttk.Label(pane, text=title, style="Section.TLabel").grid(
                row=0, column=0, columnspan=2, sticky="w", pady=(0, 5))
            body = tk.Text(pane, height=4, width=32, wrap="word", state="disabled",
                           font=(family if column == 0 else mono, 10),
                           background="#f1f6fa", foreground=INK, selectbackground="#cfece7",
                           selectforeground=INK, padx=8, pady=6, borderwidth=0, relief="flat",
                           highlightthickness=1, highlightcolor=TEAL, highlightbackground=BORDER)
            body.grid(row=1, column=0, sticky="ew")
            scroll = ttk.Scrollbar(pane, orient="vertical", command=body.yview)
            scroll.grid(row=1, column=1, sticky="ns")
            body.configure(yscrollcommand=scroll.set)
            if column == 0:
                self.details_body = body
            else:
                self.activity = body
        self.details.trace_add("write", self.render_details)
        self.render_details()
        self.append_activity("Ready to scan. Activity will appear here.")

        ttk.Label(frame, text="Scoring stays on this Mac. Gmail needs an internet connection.",
                  style="Footer.TLabel").grid(row=4, column=0, sticky="w")
        self.refresh_report()
        self.root.after(200, self.tick)

    def render_details(self, *_):
        self.details_body.configure(state="normal")
        self.details_body.delete("1.0", "end")
        self.details_body.insert("1.0", self.details.get())
        self.details_body.configure(state="disabled")

    def browse(self):
        folder = filedialog.askdirectory(initialdir=ROOT)
        if folder:
            self.state.set(folder)
            self.report_signature = None
            self.refresh_report()

    def append_activity(self, line):
        self.activity.configure(state="normal")
        self.activity.insert("end", line + "\n")
        if int(self.activity.index("end-1c").split(".")[0]) > 500:
            self.activity.delete("1.0", "100.0")
        self.activity.see("end")
        self.activity.configure(state="disabled")

    def start(self):
        if self.process is not None:
            return
        account = self.account.get().strip()
        password = self.password.get().strip()
        if not account or not password or not self.state.get().strip():
            messagebox.showerror("Setup needed", "Enter your Gmail address, app password, and history folder.")
            return
        if "\n" in password or "\r" in password or len(password) > 255:
            self.password.set("")
            messagebox.showerror("Invalid app password", "Enter the app password on one line.")
            return
        state = Path(self.state.get()).expanduser().resolve()
        self.state.set(str(state))
        try:
            process = subprocess.Popen(
                scanner_command(account, state, self.watch.get()),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace", cwd=ROOT,
            )
            self.process = process
            process.stdin.write(password + "\n")
            process.stdin.close()
        except (OSError, BrokenPipeError):
            if self.process is not None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
                if self.process.stdout:
                    self.process.stdout.close()
                self.process = None
            messagebox.showerror("Could not start", "The scanner could not start. Check that its files and Python installation are available.")
            return
        finally:
            self.password.set("")
        self.stopping = False
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        for widget in self.fields:
            widget.configure(state="disabled")
        self.status.set("Connecting to Gmail…")
        self.append_activity("Scanner started.")
        threading.Thread(target=self.collect_output, args=(process,), daemon=True).start()

    def collect_output(self, process):
        try:
            for line in process.stdout:
                self.events.put(("line", line.rstrip()))
        finally:
            process.stdout.close()
            self.events.put(("exit", process.wait()))

    def stop(self):
        if self.process is None:
            return
        self.stopping = True
        self.status.set("Stopping…")
        self.stop_button.configure(state="disabled")
        process = self.process
        process.terminate()
        self.root.after(5000, lambda: process.kill() if process.poll() is None else None)

    def refresh_report(self):
        path = Path(self.state.get()).expanduser() / "risk-log.csv"
        try:
            stat = path.stat() if path.exists() else None
            signature = (str(path), stat.st_mtime_ns, stat.st_size) if stat else (str(path), None)
            if signature == self.report_signature:
                return
            rows = read_detections(path)
        except (OSError, csv.Error, UnicodeError):
            return
        # Keep the selection while the most recent CSV is refreshed.
        selected = self.table.selection()
        previous = self.detections[int(selected[0])] if selected else None
        self.table.delete(*self.table.get_children())
        self.detections = rows
        selected_id = None
        for i, row in enumerate(rows):
            score = risk_score(row.get("Risk Score"))
            level = "critical" if score is not None and score >= 81 else "high"
            label = f"{score} · {level.title()}" if score is not None else "—"
            tags = (level, "alternate") if i % 2 else (level,)
            self.table.insert("", "end", iid=str(i), values=(
                row.get("Timestamp", ""), row.get("Sender", ""),
                row.get("Subject", ""), label,
            ), tags=tags)
            if previous is not None and row == previous and selected_id is None:
                selected_id = str(i)
        self.report_signature = signature
        self.visible_count.set(f"{len(rows)} shown")
        if rows:
            self.empty_table.place_forget()
        else:
            self.empty_table.place(relx=0.5, rely=0.45, anchor="center", in_=self.table)
        if selected_id is not None:
            self.table.selection_set(selected_id)
            self.show_indicators()
        else:
            self.details.set(SELECT if rows else EMPTY)

    def show_indicators(self, event=None):
        selected = self.table.selection()
        if not selected:
            self.details.set(SELECT if self.detections else EMPTY)
            return
        row = self.detections[int(selected[0])]
        self.details.set(row.get("Risk Indicators", "") or "No indicators recorded.")

    def tick(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == "line":
                    self.append_activity(value)
                    if "sign-in succeeded" in value:
                        self.status.set("Scanning inbox…")
                    elif "Scan finished." in value:
                        self.status.set("Waiting for next scan" if self.watch.get() else "Scan finished")
                    elif "queued for retry" in value or "Scan interrupted" in value:
                        self.status.set("Some emails need retry — see activity")
                else:
                    self.process = None
                    self.start_button.configure(state="normal")
                    self.stop_button.configure(state="disabled")
                    for widget in self.fields:
                        widget.configure(state="normal")
                    self.status.set("Stopped" if self.stopping else
                                    ("Scan complete" if value == 0 else "Scanner exited — see activity"))
                    self.append_activity("Scanner stopped." if self.stopping else f"Scanner exited with code {value}.")
        except queue.Empty:
            pass
        self.refresh_report()
        if self.closing and self.process is None:
            self.root.destroy()
        else:
            self.root.after(500, self.tick)

    def close(self):
        if self.process is not None:
            if not messagebox.askyesno("Stop scanning?", "Closing this window will stop the scanner. Continue?"):
                return
            self.closing = True
            self.stop()
        else:
            self.root.destroy()


def main():
    root = tk.Tk()
    ScannerWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
