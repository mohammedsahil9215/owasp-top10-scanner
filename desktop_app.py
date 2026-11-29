"""
OWASP Top 10 Lite Scanner — Desktop GUI (Tkinter)
Run with: python3 desktop_app.py

Same scanning engine as scanner.py. Lets you pick which checks to run,
shows live progress while scanning, then displays a severity-rated report.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
from datetime import datetime

from scanner import run_all_checks, CHECK_REGISTRY, ALL_CHECK_KEYS
from report_pdf import build_pdf

BG = "#05080a"
CARD = "#0c1410"
TEXT = "#d7ffe0"
MUTED = "#5ea37a"
ACCENT = "#00ff7f"
BORDER = "#15301f"

SEVERITY_COLORS = {
    "High": "#ff4d4d",
    "Medium": "#ffb02e",
    "Low": "#4da6ff",
    "Info": "#6b7280",
}

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}


class ScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("OWASP Top 10 // Lite Scanner")
        self.root.geometry("780x720")
        self.root.configure(bg=BG)

        self.last_scan = None
        self.check_vars = {}  # key -> tk.BooleanVar, for the checkbox selection

        self._build_header()
        self._build_form()
        self._build_check_selector()
        self._build_progress_area()
        self._build_results_area()
        self._build_status_bar()

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------
    def _build_header(self):
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=20, pady=(18, 6))

        tk.Label(header, text="\u25cf", fg=ACCENT, bg=BG,
                 font=("Courier New", 12)).pack(side="left")
        tk.Label(header, text=" OWASP TOP 10 // LITE SCANNER",
                 fg=ACCENT, bg=BG, font=("Courier New", 15, "bold")).pack(side="left")

    def _build_form(self):
        form = tk.Frame(self.root, bg=CARD, highlightbackground=BORDER,
                         highlightthickness=1)
        form.pack(fill="x", padx=20, pady=10)

        def add_label(parent, text):
            tk.Label(parent, text=text, fg=MUTED, bg=CARD,
                     font=("Courier New", 9)).pack(anchor="w", padx=14, pady=(8, 2))

        def add_entry(parent):
            e = tk.Entry(parent, bg="#020403", fg=TEXT, insertbackground=TEXT,
                         relief="flat", font=("Courier New", 10))
            e.pack(fill="x", padx=14, pady=(0, 4), ipady=5)
            return e

        add_label(form, "Target URL")
        self.target_entry = add_entry(form)
        self.target_entry.insert(0, "https://")

        add_label(form, "Session cookie (optional — enables authenticated checks)")
        self.cookie_entry = add_entry(form)

        row = tk.Frame(form, bg=CARD)
        row.pack(fill="x", padx=14, pady=(0, 10))
        left = tk.Frame(row, bg=CARD)
        left.pack(side="left", fill="x", expand=True, padx=(0, 6))
        right = tk.Frame(row, bg=CARD)
        right.pack(side="left", fill="x", expand=True, padx=(6, 0))

        tk.Label(left, text="Account page path", fg=MUTED, bg=CARD,
                 font=("Courier New", 9)).pack(anchor="w")
        self.id_path_entry = tk.Entry(left, bg="#020403", fg=TEXT,
                                       insertbackground=TEXT, relief="flat",
                                       font=("Courier New", 10))
        self.id_path_entry.pack(fill="x", ipady=5)

        tk.Label(right, text="ID parameter name", fg=MUTED, bg=CARD,
                 font=("Courier New", 9)).pack(anchor="w")
        self.id_param_entry = tk.Entry(right, bg="#020403", fg=TEXT,
                                        insertbackground=TEXT, relief="flat",
                                        font=("Courier New", 10))
        self.id_param_entry.pack(fill="x", ipady=5)

        tk.Label(form, text="SQLi / XSS targets are found automatically by crawling "
                             "the site's forms — no setup needed.",
                 fg=MUTED, bg=CARD, font=("Courier New", 8), wraplength=460,
                 justify="left").pack(anchor="w", padx=14, pady=(2, 10))

    def _build_check_selector(self):
        """Checkbox list letting the user pick exactly which checks to run,
        or select/clear all at once."""
        outer = tk.Frame(self.root, bg=CARD, highlightbackground=BORDER,
                          highlightthickness=1)
        outer.pack(fill="x", padx=20, pady=(0, 10))

        top = tk.Frame(outer, bg=CARD)
        top.pack(fill="x", padx=14, pady=(10, 4))
        tk.Label(top, text="CHECKS TO RUN", fg=ACCENT, bg=CARD,
                 font=("Courier New", 9, "bold")).pack(side="left")

        tk.Button(top, text="Select All", bg=CARD, fg=MUTED, relief="flat",
                  font=("Courier New", 8), activebackground=BORDER,
                  command=lambda: self._set_all_checks(True)).pack(side="right", padx=(6, 0))
        tk.Button(top, text="Clear All", bg=CARD, fg=MUTED, relief="flat",
                  font=("Courier New", 8), activebackground=BORDER,
                  command=lambda: self._set_all_checks(False)).pack(side="right")

        grid = tk.Frame(outer, bg=CARD)
        grid.pack(fill="x", padx=14, pady=(2, 12))

        # Two-column checkbox grid
        for i, key in enumerate(ALL_CHECK_KEYS):
            label, _ = CHECK_REGISTRY[key]
            var = tk.BooleanVar(value=True)
            self.check_vars[key] = var

            col = i % 2
            r = i // 2

            cb = tk.Checkbutton(
                grid, text=label, variable=var,
                bg=CARD, fg=TEXT, selectcolor="#020403",
                activebackground=CARD, activeforeground=ACCENT,
                font=("Courier New", 9), anchor="w",
                highlightthickness=0, bd=0
            )
            cb.grid(row=r, column=col, sticky="w", padx=(0, 20), pady=2)

        grid.grid_columnconfigure(0, weight=1)
        grid.grid_columnconfigure(1, weight=1)

        btn_row = tk.Frame(outer, bg=CARD)
        btn_row.pack(fill="x", padx=14, pady=(0, 14))
        self.scan_btn = tk.Button(
            btn_row, text="\u25b6 RUN SCAN", bg=ACCENT, fg="#04140a",
            activebackground="#00b35a", relief="flat",
            font=("Courier New", 10, "bold"), command=self.start_scan
        )
        self.scan_btn.pack(fill="x", ipady=8)

    def _set_all_checks(self, value):
        for var in self.check_vars.values():
            var.set(value)

    def _build_progress_area(self):
        """Live progress bar + status label, shown only while scanning."""
        self.progress_frame = tk.Frame(self.root, bg=BG)
        # Not packed yet — only shown during an active scan (see start_scan)

        self.progress_label = tk.Label(
            self.progress_frame, text="", fg=ACCENT, bg=BG,
            font=("Courier New", 9), anchor="w"
        )
        self.progress_label.pack(fill="x", padx=20, pady=(0, 4))

        style = ttk.Style()
        style.theme_use("default")
        style.configure("Green.Horizontal.TProgressbar",
                         troughcolor=CARD, background=ACCENT,
                         bordercolor=BORDER, lightcolor=ACCENT, darkcolor=ACCENT)

        self.progress_bar = ttk.Progressbar(
            self.progress_frame, style="Green.Horizontal.TProgressbar",
            orient="horizontal", mode="determinate"
        )
        self.progress_bar.pack(fill="x", padx=20, pady=(0, 12))

    def _build_results_area(self):
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True, padx=20, pady=(0, 10))

        self.summary_frame = tk.Frame(outer, bg=BG)
        self.summary_frame.pack(fill="x", pady=(0, 10))
        self.pill_labels = {}
        for sev in ["High", "Medium", "Low", "Info"]:
            pill = tk.Frame(self.summary_frame, bg=CARD, highlightbackground=BORDER,
                             highlightthickness=1)
            pill.pack(side="left", fill="x", expand=True, padx=4)
            num = tk.Label(pill, text="0", fg=SEVERITY_COLORS[sev], bg=CARD,
                            font=("Courier New", 16, "bold"))
            num.pack(pady=(8, 0))
            tk.Label(pill, text=sev.upper(), fg=MUTED, bg=CARD,
                     font=("Courier New", 8)).pack(pady=(0, 8))
            self.pill_labels[sev] = num

        canvas_frame = tk.Frame(outer, bg=BG)
        canvas_frame.pack(fill="both", expand=True)

        self.canvas = tk.Canvas(canvas_frame, bg=BG, highlightthickness=0)
        scrollbar = ttk.Scrollbar(canvas_frame, orient="vertical", command=self.canvas.yview)
        self.findings_frame = tk.Frame(self.canvas, bg=BG)

        self.findings_frame.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        )
        self.canvas.create_window((0, 0), window=self.findings_frame, anchor="nw", width=700)
        self.canvas.configure(yscrollcommand=scrollbar.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.empty_label = tk.Label(
            self.findings_frame, text="Run a scan to see results here.",
            fg=MUTED, bg=BG, font=("Courier New", 10)
        )
        self.empty_label.pack(pady=40)

    def _build_status_bar(self):
        bar = tk.Frame(self.root, bg=CARD, highlightbackground=BORDER,
                        highlightthickness=1)
        bar.pack(fill="x", side="bottom")

        self.status_label = tk.Label(bar, text="Ready.", fg=MUTED, bg=CARD,
                                      font=("Courier New", 9), anchor="w")
        self.status_label.pack(side="left", padx=14, pady=8, fill="x", expand=True)

        self.pdf_btn = tk.Button(
            bar, text="\u2193 Save PDF", bg=CARD, fg=ACCENT,
            activebackground=BORDER, relief="flat",
            font=("Courier New", 9), command=self.save_pdf, state="disabled"
        )
        self.pdf_btn.pack(side="right", padx=14, pady=6)

    # ------------------------------------------------------------------
    # Scan logic
    # ------------------------------------------------------------------
    def start_scan(self):
        target = self.target_entry.get().strip()
        if not target or target == "https://":
            messagebox.showwarning("Missing URL", "Please enter a target URL.")
            return

        selected_keys = [k for k, var in self.check_vars.items() if var.get()]
        if not selected_keys:
            messagebox.showwarning("No checks selected",
                                    "Select at least one check to run.")
            return

        cookie = self.cookie_entry.get().strip() or None
        id_path = self.id_path_entry.get().strip() or None
        id_param = self.id_param_entry.get().strip() or None

        self.scan_btn.config(state="disabled", text="SCANNING...")
        self.status_label.config(text=f"Scanning {target} ...")
        self._clear_results()

        # Show the progress bar for the duration of the scan
        self.progress_frame.pack(fill="x", before=self.summary_frame.master)
        self.progress_bar["value"] = 0
        self.progress_bar["maximum"] = len(selected_keys)
        self.progress_label.config(text="Starting scan...")

        thread = threading.Thread(
            target=self._run_scan_thread,
            args=(target, cookie, id_path, id_param, selected_keys)
        )
        thread.daemon = True
        thread.start()

    def _on_progress(self, done, total, label):
        # Called from the background thread — hop to the main thread to
        # actually touch any Tkinter widgets.
        self.root.after(0, lambda: self._update_progress_ui(done, total, label))

    def _update_progress_ui(self, done, total, label):
        self.progress_bar["maximum"] = total
        self.progress_bar["value"] = done
        if done < total:
            self.progress_label.config(text=f"[{done}/{total}] Running: {label} ...")
        else:
            self.progress_label.config(text=f"[{total}/{total}] {label}")

    def _run_scan_thread(self, target, cookie, id_path, id_param, selected_keys):
        try:
            findings = run_all_checks(
                target, session_cookie=cookie, id_path=id_path, id_param=id_param,
                selected_keys=selected_keys, progress_callback=self._on_progress
            )
        except Exception as e:
            findings = [{
                "category": "Scanner Error", "severity": "Info",
                "title": "Scan failed to complete", "evidence": str(e)
            }]

        findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))

        counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1

        risk = "Info"
        if counts["High"]:
            risk = "High"
        elif counts["Medium"]:
            risk = "Medium"
        elif counts["Low"]:
            risk = "Low"

        self.last_scan = {
            "target": target,
            "findings": findings,
            "counts": counts,
            "risk": risk,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

        self.root.after(0, self._display_results)

    def _clear_results(self):
        for widget in self.findings_frame.winfo_children():
            widget.destroy()
        for sev in self.pill_labels:
            self.pill_labels[sev].config(text="0")

    def _display_results(self):
        self.scan_btn.config(state="normal", text="\u25b6 RUN SCAN")
        data = self.last_scan
        self.status_label.config(
            text=f"Scan complete \u2014 {data['target']} \u2014 overall risk: {data['risk']}"
        )
        self.pdf_btn.config(state="normal")

        # Hide the progress bar now that the scan is done
        self.progress_frame.pack_forget()

        for sev, count in data["counts"].items():
            self.pill_labels[sev].config(text=str(count))

        for widget in self.findings_frame.winfo_children():
            widget.destroy()

        if not data["findings"]:
            tk.Label(self.findings_frame, text="No findings from this scan's checks.",
                     fg=MUTED, bg=BG, font=("Courier New", 10)).pack(pady=40)
            return

        for f in data["findings"]:
            color = SEVERITY_COLORS.get(f["severity"], MUTED)
            card = tk.Frame(self.findings_frame, bg=CARD, highlightbackground=BORDER,
                             highlightthickness=1)
            card.pack(fill="x", pady=5, ipady=4)

            strip = tk.Frame(card, bg=color, width=4)
            strip.pack(side="left", fill="y")

            inner = tk.Frame(card, bg=CARD)
            inner.pack(side="left", fill="both", expand=True, padx=10, pady=8)

            top_row = tk.Frame(inner, bg=CARD)
            top_row.pack(fill="x")
            tk.Label(top_row, text=f["title"], fg=TEXT, bg=CARD,
                     font=("Courier New", 10, "bold"), anchor="w",
                     wraplength=550, justify="left").pack(side="left", fill="x", expand=True)
            tk.Label(top_row, text=f["severity"].upper(), fg="#04140a", bg=color,
                     font=("Courier New", 8, "bold"), padx=8, pady=2).pack(side="right")

            tk.Label(inner, text=f["category"], fg=ACCENT, bg=CARD,
                     font=("Courier New", 8), anchor="w").pack(fill="x", pady=(2, 4))

            tk.Label(
                inner, text=f["evidence"], fg=MUTED, bg="#020403",
                font=("Courier New", 8), anchor="w", justify="left",
                wraplength=640, padx=8, pady=6
            ).pack(fill="x")

    # ------------------------------------------------------------------
    # PDF export
    # ------------------------------------------------------------------
    def save_pdf(self):
        if not self.last_scan:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")],
            initialfile="owasp_scan_report.pdf"
        )
        if not path:
            return

        data = self.last_scan
        pdf_bytes = build_pdf(data["target"], data["scan_time"], data["risk"],
                              data["counts"], data["findings"])
        with open(path, "wb") as f:
            f.write(pdf_bytes)

        self.status_label.config(text=f"Report saved to {path}")


if __name__ == "__main__":
    root = tk.Tk()
    app = ScannerApp(root)
    root.mainloop()
