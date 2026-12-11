"""Local desktop interface for the Gmail IMAP scanner."""
from collections import deque
import csv
from pathlib import Path
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

ROOT = Path(__file__).resolve().parent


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
        root.geometry("1100x820")
        root.minsize(860, 680)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.configure("TLabel", font=("Inter", 12))
        style.configure("Title.TLabel", font=("Inter", 22, "bold"))
        style.configure("Treeview", rowheight=28, font=("Inter", 11))
        style.configure("Treeview.Heading", font=("Inter", 11, "bold"))
        frame = ttk.Frame(root, padding=24)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)

        ttk.Label(frame, text="Email Security Scanner", style="Title.TLabel").grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 5))
        ttk.Label(frame, text="Local Gmail monitoring · Alerts for risk scores of 61 and above").grid(
            row=1, column=0, columnspan=3, sticky="w", pady=(0, 18))
        self.account = tk.StringVar(value="")
        self.password = tk.StringVar()
        self.state = tk.StringVar(value=str(ROOT / "gmail-rules-state"))
        self.watch = tk.BooleanVar(value=True)
        self.status = tk.StringVar(value="Ready")
        self.fields = []
        for row, label, variable in (
            (2, "Gmail address", self.account),
            (3, "App password", self.password),
        ):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", padx=(0, 20), pady=6)
            entry = ttk.Entry(frame, textvariable=variable, show="•" if row == 3 else "")
            entry.grid(row=row, column=1, columnspan=2, sticky="ew", pady=6)
            self.fields.append(entry)
        ttk.Label(frame, text="Scoring engine").grid(row=4, column=0, sticky="w", pady=6)
        ttk.Label(frame, text="Offline rules").grid(row=4, column=1, sticky="w", pady=6)
        ttk.Label(frame, text="History folder").grid(row=5, column=0, sticky="w", pady=6)
        state = ttk.Entry(frame, textvariable=self.state)
        state.grid(row=5, column=1, sticky="ew", pady=6)
        self.fields.append(state)
        self.browse_button = ttk.Button(frame, text="Choose…", command=self.browse)
        self.browse_button.grid(row=5, column=2, padx=(8, 0))
        self.fields.append(self.browse_button)
        watch = ttk.Checkbutton(frame, text="Keep scanning every 15 minutes",
                                variable=self.watch)
        watch.grid(row=6, column=1, sticky="w", pady=(4, 12))
        self.fields.append(watch)
        actions = ttk.Frame(frame)
        actions.grid(row=7, column=0, columnspan=3, sticky="ew", pady=(0, 18))
        self.start_button = ttk.Button(actions, text="Start scanning", command=self.start)
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(actions, text="Stop", command=self.stop, state="disabled")
        self.stop_button.pack(side="left", padx=8)
        ttk.Label(actions, textvariable=self.status).pack(side="left", padx=12)

        ttk.Label(frame, text="High-risk detections", font=("Inter", 14, "bold")).grid(
            row=8, column=0, columnspan=3, sticky="w", pady=(0, 8))
        holder = ttk.Frame(frame)
        holder.grid(row=9, column=0, columnspan=3, sticky="nsew")
        holder.columnconfigure(0, weight=1)
        holder.rowconfigure(0, weight=1)
        self.table = ttk.Treeview(holder, columns=("time", "sender", "subject", "score"),
                                  show="headings", height=7)
        for key, title, width in (("time", "Detected at UTC", 180), ("sender", "Sender", 230),
                                   ("subject", "Subject", 380), ("score", "Risk", 60)):
            self.table.heading(key, text=title)
            self.table.column(key, width=width, minwidth=50, anchor="w", stretch=key != "score")
        self.table.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(holder, orient="vertical", command=self.table.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.table.configure(yscrollcommand=scrollbar.set)
        self.table.bind("<<TreeviewSelect>>", self.show_indicators)
        self.table.tag_configure("critical", foreground="#a12720")
        frame.rowconfigure(9, weight=1)

        self.details = tk.StringVar(value="Select an email to see its risk indicators. Showing the latest 200 detections.")
        ttk.Label(frame, textvariable=self.details, wraplength=980).grid(
            row=10, column=0, columnspan=3, sticky="w", pady=(8, 12))
        ttk.Label(frame, text="Scan activity", font=("Inter", 14, "bold")).grid(
            row=11, column=0, columnspan=3, sticky="w", pady=(0, 6))
        self.activity = tk.Text(
            frame, height=6, wrap="word", font=("Courier", 13),
            state="disabled", background="#f5f6f8", foreground="#17212b",
            insertbackground="#17212b", selectbackground="#245a86",
            selectforeground="#ffffff", padx=10, pady=8, relief="flat",
        )
        self.activity.grid(row=12, column=0, columnspan=3, sticky="ew")
        ttk.Label(frame, text="Scoring runs locally. Gmail access requires internet. Keep your computer awake while scanning.",
                  wraplength=980).grid(row=13, column=0, columnspan=3, sticky="w", pady=(10, 0))
        self.refresh_report()
        self.root.after(200, self.tick)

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
        selected = self.table.selection()
        self.table.delete(*self.table.get_children())
        self.detections = rows
        for i, row in enumerate(rows):
            score = row.get("Risk Score", "")
            self.table.insert("", "end", iid=str(i), values=(
                row.get("Timestamp", ""), row.get("Sender", ""),
                row.get("Subject", ""), score,
            ), tags=("critical",) if score.isascii() and score.isdecimal() and len(score) <= 3 and int(score) >= 81 else ())
        self.report_signature = signature
        if selected:
            self.details.set("Select an email to see its risk indicators.")

    def show_indicators(self, event=None):
        selected = self.table.selection()
        if selected:
            row = self.detections[int(selected[0])]
            self.details.set(row.get("Risk Indicators", "")[:900] or "No indicators recorded.")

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
