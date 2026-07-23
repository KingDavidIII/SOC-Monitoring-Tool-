from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .config import AppConfig
from .models import SecurityEvent, Severity
from .service import MonitoringService
from .storage import EventRepository


class SOCDashboard(tk.Tk):
    def __init__(
        self,
        service: MonitoringService,
        repository: EventRepository,
        config: AppConfig,
    ) -> None:
        super().__init__()
        self.service = service
        self.repository = repository
        self.config = config
        self._last_row_id = 0
        self._paused = False
        self._events: dict[str, SecurityEvent] = {}

        self.title("SOC Monitoring v2 — Endpoint Security Dashboard")
        self.geometry("1400x820")
        self.minsize(1050, 650)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_styles()
        self._build_layout()
        self._load_recent()
        self.after(self.config.dashboard.refresh_interval_ms, self._refresh)

    def _build_styles(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", rowheight=28, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", font=("Segoe UI Semibold", 10))
        style.configure("Title.TLabel", font=("Segoe UI Semibold", 20))
        style.configure("CardTitle.TLabel", font=("Segoe UI", 9))
        style.configure("CardValue.TLabel", font=("Segoe UI Semibold", 18))

    def _build_layout(self) -> None:
        root = ttk.Frame(self, padding=14)
        root.pack(fill=tk.BOTH, expand=True)

        header = ttk.Frame(root)
        header.pack(fill=tk.X, pady=(0, 12))
        ttk.Label(header, text="SOC Monitoring v2", style="Title.TLabel").pack(side=tk.LEFT)
        self.status_var = tk.StringVar(value="Starting collectors…")
        ttk.Label(header, textvariable=self.status_var).pack(side=tk.RIGHT)

        cards = ttk.Frame(root)
        cards.pack(fill=tk.X, pady=(0, 12))
        self.count_vars: dict[str, tk.StringVar] = {}
        for index, name in enumerate(("TOTAL", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")):
            card = ttk.LabelFrame(cards, padding=10)
            card.grid(row=0, column=index, sticky="nsew", padx=(0, 8 if index < 5 else 0))
            cards.columnconfigure(index, weight=1)
            ttk.Label(card, text=f"{name} · 24H", style="CardTitle.TLabel").pack(anchor=tk.W)
            variable = tk.StringVar(value="0")
            self.count_vars[name] = variable
            ttk.Label(card, textvariable=variable, style="CardValue.TLabel").pack(anchor=tk.W)

        toolbar = ttk.Frame(root)
        toolbar.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(toolbar, text="Minimum severity:").pack(side=tk.LEFT)
        self.filter_var = tk.StringVar(value="INFO")
        filter_box = ttk.Combobox(
            toolbar,
            textvariable=self.filter_var,
            values=[severity.name for severity in Severity],
            state="readonly",
            width=12,
        )
        filter_box.pack(side=tk.LEFT, padx=(6, 12))
        filter_box.bind("<<ComboboxSelected>>", lambda _event: self._render_all())

        self.pause_button = ttk.Button(toolbar, text="Pause", command=self._toggle_pause)
        self.pause_button.pack(side=tk.LEFT)
        ttk.Button(toolbar, text="Export CSV", command=self._export_csv).pack(side=tk.LEFT, padx=8)
        ttk.Button(
            toolbar,
            text="Event details",
            command=self._show_selected_details,
        ).pack(side=tk.LEFT)

        columns = ("time", "severity", "risk", "category", "rule", "title", "message")
        table_frame = ttk.Frame(root)
        table_frame.pack(fill=tk.BOTH, expand=True)
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        headings = {
            "time": "Time",
            "severity": "Severity",
            "risk": "Risk",
            "category": "Category",
            "rule": "Rule",
            "title": "Title",
            "message": "Details",
        }
        widths = {
            "time": 150,
            "severity": 90,
            "risk": 60,
            "category": 100,
            "rule": 150,
            "title": 180,
            "message": 550,
        }
        for column in columns:
            self.tree.heading(column, text=headings[column])
            self.tree.column(column, width=widths[column], minwidth=60, stretch=column == "message")
        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<Double-1>", lambda _event: self._show_selected_details())

        self.tree.tag_configure("INFO", foreground="#4f5b66")
        self.tree.tag_configure("LOW", foreground="#2563eb")
        self.tree.tag_configure("MEDIUM", foreground="#b45309")
        self.tree.tag_configure("HIGH", foreground="#c2410c")
        self.tree.tag_configure("CRITICAL", foreground="#b91c1c")

    def _load_recent(self) -> None:
        rows = self.repository.fetch_recent(limit=self.config.dashboard.max_rows)
        for row_id, event in rows:
            self._events[event.event_id] = event
            self._last_row_id = max(self._last_row_id, row_id)
        self._render_all()
        self._refresh_counts()

    def _refresh(self) -> None:
        if not self._paused:
            for row_id, event in self.repository.fetch_after(self._last_row_id, limit=1000):
                self._last_row_id = row_id
                self._events[event.event_id] = event
            self._trim_events()
            self._render_all()
            self._refresh_counts()
            self._refresh_health()
        self.after(self.config.dashboard.refresh_interval_ms, self._refresh)

    def _render_all(self) -> None:
        minimum = Severity.parse(self.filter_var.get())
        selected = self.tree.selection()
        selected_id = selected[0] if selected else None
        self.tree.delete(*self.tree.get_children())
        for event in self._events.values():
            if event.severity < minimum:
                continue
            self.tree.insert(
                "",
                tk.END,
                iid=event.event_id,
                values=(
                    event.observed_at.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
                    event.severity.name,
                    event.risk_score,
                    event.category.value,
                    event.rule_id,
                    event.title,
                    event.message,
                ),
                tags=(event.severity.name,),
            )
        if selected_id and self.tree.exists(selected_id):
            self.tree.selection_set(selected_id)
        children = self.tree.get_children()
        if children:
            self.tree.see(children[-1])

    def _trim_events(self) -> None:
        overflow = len(self._events) - self.config.dashboard.max_rows
        if overflow <= 0:
            return
        for event_id in list(self._events)[:overflow]:
            self._events.pop(event_id, None)

    def _refresh_counts(self) -> None:
        counts = self.repository.summary_counts(hours=24)
        for name, variable in self.count_vars.items():
            variable.set(str(counts.get(name, 0)))

    def _refresh_health(self) -> None:
        health = self.service.collector_health()
        healthy = sum(1 for item in health if item.alive and not item.last_error)
        errors = [item.name for item in health if item.last_error]
        if errors:
            self.status_var.set(f"Degraded · errors: {', '.join(errors)}")
        else:
            self.status_var.set(f"Running · {healthy}/{len(health)} collectors healthy")

    def _toggle_pause(self) -> None:
        self._paused = not self._paused
        self.pause_button.configure(text="Resume" if self._paused else "Pause")
        self.status_var.set("Dashboard paused; monitoring continues" if self._paused else "Running")

    def _export_csv(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Export SOC events",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="soc_events_export.csv",
        )
        if not destination:
            return
        try:
            count = self.repository.export_csv(Path(destination))
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc), parent=self)
            return
        messagebox.showinfo("Export complete", f"Exported {count} events.", parent=self)

    def _show_selected_details(self) -> None:
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Event details", "Select an event first.", parent=self)
            return
        event = self._events.get(selected[0])
        if event is None:
            return
        details = json.dumps(event.to_dict(), indent=2, default=str)
        dialog = tk.Toplevel(self)
        dialog.title(f"Event details — {event.event_id}")
        dialog.geometry("900x650")
        text = tk.Text(dialog, wrap="none", font=("Consolas", 10))
        text.insert("1.0", details)
        text.configure(state="disabled")
        text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    def _on_close(self) -> None:
        self.status_var.set("Stopping collectors…")
        self.update_idletasks()
        self.service.stop()
        self.destroy()
