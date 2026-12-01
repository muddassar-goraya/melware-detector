# app.py
"""Malware Detector - Cyber Threat Sentinel & Automated SOC Inspection Dashboard

An enterprise-grade, high-tech Security Operations Center (SOC) dashboard featuring:
- Adaptive Self-Learning AI Engine (continuous training from history & live scans)
- Active User Feedback: Confirm Verdict & Instant Override / Teach AI
- Live AI Model Status badge & SOC metric cards (Total, Safe, Threats, Threat Rate)
- Smooth Graphical Risk Meter bars & clean status pill badges
- Automated Threat Detection Pipeline (Instant analysis on file drop or URL entry)
- Drag-and-Drop Zone with modern cyber styling & hover highlights
- Live Browser / Online Web Link Forensics (HTTP, SSL, headers, and DOM inspection)
- Searchable History Sidebar with persistent storage
"""

import json
import math
import os
import re
import threading
import tkinter as tk
import urllib.parse
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional, Union

# Drag and drop support via tkinterdnd2 with graceful fallback
try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    HAS_DND = True
except ImportError:
    HAS_DND = False

from detector import _is_url, analyze_input
from learning_engine import get_ai_engine

# --- Enterprise SOC Modern Cyber Palette ---
BG_DARK = "#070c14"          # Deep void black-slate
SIDEBAR_BG = "#0b1320"       # History sidebar
HEADER_BG = "#09101c"        # Top header background
PANEL_BG = "#0f1a2c"         # Card / container background
BORDER_DARK = "#16253b"      # Subtle dark border
BORDER_GLOW = "#1e3a5f"      # Highlight border

# Text hierarchy
TEXT_MAIN = "#f8fafc"        # High-contrast white
TEXT_MUTED = "#94a3b8"       # Subtle slate text
TEXT_DIM = "#64748b"         # Dim helper text

# Emerald Green (Safe / Clean)
SAFE_GREEN = "#10b981"
SAFE_GLOW = "#34d399"
SAFE_BG = "#06281e"
SAFE_BORDER = "#065f46"
SAFE_PILL_BG = "#064e3b"
SAFE_PILL_FG = "#6ee7b7"

# Neon Red (Threats / Malicious)
DANGER_RED = "#f43f5e"
DANGER_GLOW = "#fb7185"
DANGER_BG = "#2b0d19"
DANGER_BORDER = "#881337"
DANGER_PILL_BG = "#4c0519"
DANGER_PILL_FG = "#fda4af"

# Cyber Cyan (Verified Publishers / Info)
ACCENT_CYAN = "#38bdf8"
CYAN_GLOW = "#67e8f9"
CYAN_BG = "#082333"
CYAN_BORDER = "#0e7490"
CYAN_PILL_BG = "#083344"
CYAN_PILL_FG = "#7dd3fc"

# Electric Purple / Violet (AI Learning & Adaptive Engine)
AI_PURPLE = "#a855f7"
AI_GLOW = "#c084fc"
AI_BG = "#1e1035"
AI_BORDER = "#6b21a8"
AI_PILL_BG = "#3b0764"
AI_PILL_FG = "#d8b4fe"

# Interactive Elements
ACCENT_BLUE = "#2563eb"      # Primary button
INPUT_BG = "#0c1524"         # Input background
DROPZONE_BG = "#0a1322"      # Drop zone background
DROPZONE_HOVER = "#13233c"   # Drop zone active hover

HISTORY_FILE = Path(__file__).parent / "scan_history.json"


class GraphicalRiskMeter(tk.Canvas):
    """Smooth graphical risk meter bar replacing ASCII text bars."""

    def __init__(self, parent, danger_score: float, width: int = 340, height: int = 24, bg: str = BG_DARK):
        super().__init__(
            parent,
            width=width,
            height=height,
            bg=bg,
            highlightthickness=0,
            borderwidth=0,
        )
        self.width = width
        self.height = height
        self.danger_score = max(0.0, min(100.0, danger_score))
        self.draw()

    def draw(self):
        self.delete("all")
        w, h = self.width, self.height
        pad = 2

        # Draw outer trough
        self.create_rectangle(
            pad, pad, w - pad, h - pad,
            fill="#0f172a",
            outline="#1e293b",
            width=1,
        )

        # Calculate fill width
        fill_w = int((self.danger_score / 100.0) * (w - 2 * pad - 2))
        fill_w = max(4, fill_w) if self.danger_score > 0 else 0

        # Determine accent color based on severity
        if self.danger_score >= 70.0:
            bar_color = DANGER_RED
            glow_color = DANGER_GLOW
        elif self.danger_score >= 35.0:
            bar_color = "#f59e0b"
            glow_color = "#fbbf24"
        else:
            bar_color = SAFE_GREEN
            glow_color = SAFE_GLOW

        # Draw filled bar
        if fill_w > 0:
            self.create_rectangle(
                pad + 1, pad + 1, pad + 1 + fill_w, h - pad - 1,
                fill=bar_color,
                outline=glow_color,
                width=1,
            )

        # Draw risk percentage text overlay
        safe_score = round(100.0 - self.danger_score, 1)
        text_str = f"Danger: {self.danger_score:.1f}%  |  Safe: {safe_score:.1f}%"
        # Shadow
        self.create_text(
            w // 2 + 1, h // 2 + 1,
            text=text_str,
            font=("Segoe UI", 9, "bold"),
            fill="#000000",
        )
        # Foreground
        self.create_text(
            w // 2, h // 2,
            text=text_str,
            font=("Segoe UI", 9, "bold"),
            fill="#ffffff",
        )


class HistoryStore:
    """Manages persistent JSON history for scans."""

    def __init__(self, filepath: Path = HISTORY_FILE):
        self.filepath = filepath
        self.records: List[Dict[str, Any]] = []
        self.load()

    def load(self) -> List[Dict[str, Any]]:
        if self.filepath.exists():
            try:
                with open(self.filepath, "r", encoding="utf-8") as f:
                    self.records = json.load(f)
                    if not isinstance(self.records, list):
                        self.records = []
            except Exception:
                self.records = []
        else:
            self.records = []
        return self.records

    def save(self) -> None:
        try:
            with open(self.filepath, "w", encoding="utf-8") as f:
                json.dump(self.records, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"Error saving history: {e}")

    def add(self, item: Dict[str, Any]) -> None:
        self.records.insert(0, item)
        if len(self.records) > 200:
            self.records = self.records[:200]
        self.save()

    def update_record(self, record_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        for r in self.records:
            if r.get("id") == record_id:
                r.update(updates)
                self.save()
                return r
        return None

    def clear(self) -> None:
        self.records = []
        self.save()

    def get_stats(self) -> Dict[str, Any]:
        total = len(self.records)
        threats = sum(1 for r in self.records if r.get("is_danger", False))
        clean = total - threats
        rate = (threats / total * 100) if total > 0 else 0.0
        return {
            "total": total,
            "threats": threats,
            "clean": clean,
            "rate": rate,
        }


_BaseTk = TkinterDnD.Tk if HAS_DND else tk.Tk


class MalwareDetectorApp(_BaseTk):
    def __init__(self):
        super().__init__()
        self.title("⚡ Cyber Threat Sentinel - Enterprise SOC Operations")
        self.geometry("1120x760")
        self.minsize(960, 640)
        self.configure(bg=BG_DARK)

        # Core State
        self.history_store = HistoryStore()
        self.ai_engine = get_ai_engine()
        self.is_scanning = False
        self.scan_queue: List[Any] = []

        self._init_styles()
        self._build_layout()
        self._setup_drag_and_drop()
        self._refresh_stats()
        self._refresh_ai_model_status()
        self._populate_history_sidebar()

        # Initial message in the chat feed
        if not self.history_store.records:
            self._insert_system_welcome()
        else:
            self._insert_chat_intro()

    def _init_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Cyan.Horizontal.TProgressbar",
            troughcolor=PANEL_BG,
            background=ACCENT_CYAN,
            bordercolor=PANEL_BG,
            lightcolor=ACCENT_CYAN,
            darkcolor=ACCENT_CYAN,
        )

    def _build_layout(self):
        self.main_container = tk.Frame(self, bg=BG_DARK)
        self.main_container.pack(fill="both", expand=True)

        self._build_sidebar()
        self._build_main_panel()

    # -------------------------------------------------------------
    # SIDEBAR: RECENT HISTORY & SEARCH
    # -------------------------------------------------------------
    def _build_sidebar(self):
        self.sidebar = tk.Frame(self.main_container, bg=SIDEBAR_BG, width=320)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        # Sidebar Header
        sb_header = tk.Frame(self.sidebar, bg=SIDEBAR_BG, padx=14, pady=12)
        sb_header.pack(fill="x")

        title_box = tk.Frame(sb_header, bg=SIDEBAR_BG)
        title_box.pack(side="left")

        tk.Label(
            title_box,
            text="🛡️ Scan History",
            font=("Segoe UI", 11, "bold"),
            bg=SIDEBAR_BG,
            fg=TEXT_MAIN,
        ).pack(anchor="w")

        tk.Label(
            title_box,
            text="Trained SOC Threat Database",
            font=("Segoe UI", 8),
            bg=SIDEBAR_BG,
            fg=TEXT_MUTED,
        ).pack(anchor="w")

        clear_btn = tk.Button(
            sb_header,
            text="Clear",
            command=self._confirm_clear_history,
            font=("Segoe UI", 8, "bold"),
            bg="#26101c",
            fg=DANGER_GLOW,
            activebackground="#4c0519",
            activeforeground="#ffffff",
            relief="flat",
            padx=8,
            pady=3,
            cursor="hand2",
            highlightbackground=DANGER_BORDER,
            highlightthickness=1,
        )
        clear_btn.pack(side="right")

        # Search / Filter Bar
        search_box = tk.Frame(self.sidebar, bg="#0d1829", padx=10, pady=6, highlightbackground=BORDER_DARK, highlightthickness=1)
        search_box.pack(fill="x", padx=12, pady=(0, 8))

        tk.Label(
            search_box,
            text="🔍",
            font=("Segoe UI", 9),
            bg="#0d1829",
            fg=TEXT_MUTED,
        ).pack(side="left", padx=(0, 4))

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._filter_history())

        search_entry = tk.Entry(
            search_box,
            textvariable=self.search_var,
            font=("Segoe UI", 9),
            bg="#0d1829",
            fg=TEXT_MAIN,
            insertbackground=TEXT_MAIN,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
        )
        search_entry.pack(side="left", fill="x", expand=True)

        # Scrollable History Canvas
        history_frame = tk.Frame(self.sidebar, bg=SIDEBAR_BG)
        history_frame.pack(fill="both", expand=True, padx=4, pady=2)

        self.history_canvas = tk.Canvas(
            history_frame,
            bg=SIDEBAR_BG,
            borderwidth=0,
            highlightthickness=0,
        )
        self.history_scrollbar = tk.Scrollbar(
            history_frame,
            orient="vertical",
            command=self.history_canvas.yview,
            bg=SIDEBAR_BG,
            troughcolor=SIDEBAR_BG,
            width=8,
        )
        self.history_cards_frame = tk.Frame(self.history_canvas, bg=SIDEBAR_BG)

        self.history_canvas.create_window((0, 0), window=self.history_cards_frame, anchor="nw", tags="inner_frame")
        self.history_canvas.configure(yscrollcommand=self.history_scrollbar.set)

        self.history_canvas.pack(side="left", fill="both", expand=True)
        self.history_scrollbar.pack(side="right", fill="y")

        self.history_cards_frame.bind(
            "<Configure>",
            lambda e: self.history_canvas.configure(scrollregion=self.history_canvas.bbox("all")),
        )
        self.history_canvas.bind(
            "<Configure>",
            lambda e: self.history_canvas.itemconfig("inner_frame", width=e.width),
        )

        def _on_sidebar_mousewheel(event):
            self.history_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        self.history_canvas.bind("<MouseWheel>", _on_sidebar_mousewheel)
        self.history_cards_frame.bind("<MouseWheel>", _on_sidebar_mousewheel)

    # -------------------------------------------------------------
    # MAIN AREA: STATS BAR, CHAT FEED, AND AUTOMATED INPUT CONSOLE
    # -------------------------------------------------------------
    def _build_main_panel(self):
        self.main_panel = tk.Frame(self.main_container, bg=BG_DARK)
        self.main_panel.pack(side="right", fill="both", expand=True)

        self._build_top_dashboard_stats()
        self._build_chat_feed()
        self._build_automated_input_console()

    def _build_top_dashboard_stats(self):
        stats_bar = tk.Frame(self.main_panel, bg=HEADER_BG, padx=16, pady=8, highlightbackground=BORDER_DARK, highlightthickness=1)
        stats_bar.pack(fill="x")

        # Top row: Brand & AI Model Status Badge
        top_row = tk.Frame(stats_bar, bg=HEADER_BG)
        top_row.pack(fill="x", pady=(0, 6))

        info_col = tk.Frame(top_row, bg=HEADER_BG)
        info_col.pack(side="left", fill="y")

        tk.Label(
            info_col,
            text="⚡ Cyber Threat Sentinel",
            font=("Segoe UI", 12, "bold"),
            bg=HEADER_BG,
            fg=ACCENT_CYAN,
        ).pack(anchor="w")

        tk.Label(
            info_col,
            text="Enterprise SOC Threat Intelligence & Heuristic Forensics",
            font=("Segoe UI", 8),
            bg=HEADER_BG,
            fg=TEXT_MUTED,
        ).pack(anchor="w")

        # AI Model Status Badge (Requirement: 🧠 AI Model: Active | Trained on [X] History Samples | Model Confidence/Maturity: [Y]%)
        self.ai_badge_frame = tk.Frame(
            top_row,
            bg=AI_BG,
            highlightbackground=AI_BORDER,
            highlightthickness=1,
            padx=12,
            pady=4,
        )
        self.ai_badge_frame.pack(side="right")

        self.ai_status_lbl = tk.Label(
            self.ai_badge_frame,
            text="🧠 AI Model: Active | Trained on 0 History Samples | Model Confidence/Maturity: 0%",
            font=("Segoe UI", 9, "bold"),
            bg=AI_BG,
            fg=AI_GLOW,
        )
        self.ai_status_lbl.pack(anchor="center")

        # Bottom row: 4 Sleek Glowing Stat Cards
        cards_row = tk.Frame(stats_bar, bg=HEADER_BG)
        cards_row.pack(fill="x")

        self.stat_total_lbl = self._create_stat_card(cards_row, "Total Scans", "0", ACCENT_CYAN, CYAN_BG, CYAN_BORDER)
        self.stat_clean_lbl = self._create_stat_card(cards_row, "Safe / Clean", "0", SAFE_GREEN, SAFE_BG, SAFE_BORDER)
        self.stat_threats_lbl = self._create_stat_card(cards_row, "Threats", "0", DANGER_RED, DANGER_BG, DANGER_BORDER)
        self.stat_rate_lbl = self._create_stat_card(cards_row, "Threat Rate", "0%", "#fbbf24", "#2a1c09", "#92400e")
        self.stat_ai_samples_lbl = self._create_stat_card(cards_row, "AI Memory", "0", AI_GLOW, AI_BG, AI_BORDER)

    def _create_stat_card(
        self, parent, title: str, value: str, value_color: str, bg_color: str, border_color: str
    ) -> tk.Label:
        card = tk.Frame(
            parent,
            bg=bg_color,
            padx=12,
            pady=4,
            relief="flat",
            highlightbackground=border_color,
            highlightthickness=1,
        )
        card.pack(side="left", padx=4, fill="x", expand=True)

        tk.Label(
            card,
            text=title,
            font=("Segoe UI", 7, "bold"),
            bg=bg_color,
            fg=TEXT_MUTED,
        ).pack(anchor="center")

        v_lbl = tk.Label(
            card,
            text=value,
            font=("Segoe UI", 11, "bold"),
            bg=bg_color,
            fg=value_color,
        )
        v_lbl.pack(anchor="center")
        return v_lbl

    def _refresh_ai_model_status(self):
        """Updates the top header AI Model Status badge and AI memory counter."""
        summary = self.ai_engine.get_status_summary()
        self.ai_status_lbl.configure(text=summary["status_text"])
        if hasattr(self, "stat_ai_samples_lbl"):
            self.stat_ai_samples_lbl.configure(text=f"{summary['sample_count']} smp")

    def _build_chat_feed(self):
        feed_container = tk.Frame(self.main_panel, bg=BG_DARK, padx=16, pady=6)
        feed_container.pack(fill="both", expand=True)

        self.chat_text = tk.Text(
            feed_container,
            bg=BG_DARK,
            fg=TEXT_MAIN,
            insertbackground=TEXT_MAIN,
            borderwidth=0,
            highlightthickness=0,
            wrap="word",
            font=("Segoe UI", 10),
            padx=8,
            pady=6,
        )
        scrollbar = tk.Scrollbar(
            feed_container,
            orient="vertical",
            command=self.chat_text.yview,
            bg=BG_DARK,
            troughcolor=BG_DARK,
            width=10,
        )
        self.chat_text.configure(yscrollcommand=scrollbar.set)

        self.chat_text.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Rich styling tags
        self.chat_text.tag_configure("system_title", font=("Segoe UI", 12, "bold"), foreground=ACCENT_CYAN)
        self.chat_text.tag_configure("timestamp", font=("Segoe UI", 8), foreground=TEXT_MUTED)
        self.chat_text.tag_configure("user_bubble_tag", font=("Segoe UI", 10, "bold"), foreground="#67e8f9")
        self.chat_text.tag_configure("danger_head", font=("Segoe UI", 13, "bold"), foreground=DANGER_RED)
        self.chat_text.tag_configure("safe_head", font=("Segoe UI", 13, "bold"), foreground=SAFE_GREEN)
        self.chat_text.tag_configure("status_bold", font=("Segoe UI", 10, "bold"), foreground=TEXT_MAIN)
        self.chat_text.tag_configure("detail_bullet", font=("Segoe UI", 9), foreground="#cbd5e1")
        self.chat_text.tag_configure("ai_detail", font=("Segoe UI", 9, "bold"), foreground=AI_GLOW)
        self.chat_text.tag_configure("meta_info", font=("Segoe UI", 9, "italic"), foreground="#93c5fd")
        self.chat_text.tag_configure("score_bar", font=("Consolas", 10, "bold"), foreground=ACCENT_CYAN)
        self.chat_text.tag_configure("divider", font=("Segoe UI", 6), foreground=BORDER_DARK)

        self.chat_text.configure(state="disabled")

    def _build_automated_input_console(self):
        console_frame = tk.Frame(self.main_panel, bg=HEADER_BG, padx=16, pady=8, highlightbackground=BORDER_DARK, highlightthickness=1)
        console_frame.pack(fill="x", side="bottom")

        # 1. DRAG-AND-DROP ZONE
        self.drop_zone = tk.Frame(
            console_frame,
            bg=DROPZONE_BG,
            highlightbackground=BORDER_GLOW,
            highlightthickness=1,
            padx=14,
            pady=8,
            cursor="hand2",
        )
        self.drop_zone.pack(fill="x", pady=(0, 6))

        dz_inner = tk.Frame(self.drop_zone, bg=DROPZONE_BG)
        dz_inner.pack(anchor="center")

        self.drop_zone_title = tk.Label(
            dz_inner,
            text="⚡ 📥 Drag & Drop File Here (.txt, .log, .exe, .bat, etc.) or Click to Browse",
            font=("Segoe UI", 9, "bold"),
            bg=DROPZONE_BG,
            fg=ACCENT_CYAN,
        )
        self.drop_zone_title.pack(anchor="center")

        self.drop_zone_sub = tk.Label(
            dz_inner,
            text="🧠 Automated Adaptive Pipeline: Instant Heuristic Forensics & AI Feature Extraction",
            font=("Segoe UI", 8),
            bg=DROPZONE_BG,
            fg=TEXT_MUTED,
        )
        self.drop_zone_sub.pack(anchor="center", pady=(1, 0))

        # Dropzone Hover & Click Bindings
        def _on_dz_enter(e):
            self.drop_zone.configure(bg=DROPZONE_HOVER, highlightbackground=ACCENT_CYAN)
            dz_inner.configure(bg=DROPZONE_HOVER)
            self.drop_zone_title.configure(bg=DROPZONE_HOVER, fg="#67e8f9")
            self.drop_zone_sub.configure(bg=DROPZONE_HOVER, fg=TEXT_MAIN)

        def _on_dz_leave(e):
            self.drop_zone.configure(bg=DROPZONE_BG, highlightbackground=BORDER_GLOW)
            dz_inner.configure(bg=DROPZONE_BG)
            self.drop_zone_title.configure(bg=DROPZONE_BG, fg=ACCENT_CYAN)
            self.drop_zone_sub.configure(bg=DROPZONE_BG, fg=TEXT_MUTED)

        for w in (self.drop_zone, dz_inner, self.drop_zone_title, self.drop_zone_sub):
            w.bind("<Enter>", _on_dz_enter)
            w.bind("<Leave>", _on_dz_leave)
            w.bind("<Button-1>", lambda e: self._upload_file_auto_scan())

        # Progress bar
        self.progress_frame = tk.Frame(console_frame, bg=HEADER_BG)
        self.progress_frame.pack(fill="x", pady=(0, 6))

        self.progress_status_lbl = tk.Label(
            self.progress_frame,
            text="⚡ Automated Pipeline: Initializing deep forensic & heuristic analysis...",
            font=("Segoe UI", 8, "italic"),
            bg=HEADER_BG,
            fg=ACCENT_CYAN,
        )
        self.progress_status_lbl.pack(anchor="w", pady=(0, 2))

        self.progress = ttk.Progressbar(
            self.progress_frame,
            orient="horizontal",
            mode="indeterminate",
            style="Cyan.Horizontal.TProgressbar",
            length=300,
        )
        self.progress.pack(fill="x")
        self.progress_frame.pack_forget()

        # 2. INPUT ROW
        input_row = tk.Frame(console_frame, bg=INPUT_BG, highlightbackground=BORDER_GLOW, highlightthickness=1)
        input_row.pack(fill="x")

        self.upload_btn = tk.Button(
            input_row,
            text="📁 Upload File",
            command=self._upload_file_auto_scan,
            font=("Segoe UI", 9, "bold"),
            bg="#16283f",
            fg=ACCENT_CYAN,
            activebackground="#1e3b5e",
            activeforeground="#ffffff",
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
            highlightbackground="#0284c7",
            highlightthickness=1,
        )
        self.upload_btn.pack(side="left", padx=3, pady=3)

        self.input_entry = tk.Entry(
            input_row,
            font=("Segoe UI", 10),
            bg=INPUT_BG,
            fg=TEXT_MAIN,
            insertbackground=TEXT_MAIN,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
        )
        self.input_entry.pack(side="left", fill="x", expand=True, padx=8)
        self.input_entry.bind("<Return>", lambda e: self._submit_input_auto_scan())

        self.placeholder = "Enter URL (e.g. https://example.com), script command (e.g. rundll32), or drop file above..."
        self._set_placeholder()
        self.input_entry.bind("<FocusIn>", self._on_entry_focus_in)
        self.input_entry.bind("<FocusOut>", self._on_entry_focus_out)

        self.scan_btn = tk.Button(
            input_row,
            text="⚡ Auto-Inspect",
            command=self._submit_input_auto_scan,
            font=("Segoe UI", 9, "bold"),
            bg=ACCENT_BLUE,
            fg="#ffffff",
            activebackground="#1d4ed8",
            activeforeground="#ffffff",
            relief="flat",
            padx=16,
            pady=6,
            cursor="hand2",
            highlightbackground="#60a5fa",
            highlightthickness=1,
        )
        self.scan_btn.pack(side="right", padx=3, pady=3)

    # -------------------------------------------------------------
    # DRAG AND DROP SETUP
    # -------------------------------------------------------------
    def _setup_drag_and_drop(self):
        if not HAS_DND:
            self.drop_zone_title.configure(text="📁 FILE UPLOAD ZONE: Click Here to Select File (.txt, .log, .exe, etc.)")
            return

        def _parse_dnd_paths(event_data: str) -> List[Path]:
            pattern = r'\{([^}]+)\}|(\S+)'
            matches = re.findall(pattern, event_data)
            paths = []
            for m in matches:
                raw_p = (m[0] or m[1]).strip('"\'')
                p = Path(raw_p)
                if p.exists():
                    paths.append(p)
            return paths

        def _on_dnd_enter(event):
            self.drop_zone.configure(bg="#1a3556", highlightbackground=ACCENT_CYAN)
            self.drop_zone_title.configure(bg="#1a3556", fg="#67e8f9", text="📥 Drop File Now for Instant Automated Scan...")
            self.drop_zone_sub.configure(bg="#1a3556", fg=TEXT_MAIN)

        def _on_dnd_leave(event):
            self.drop_zone.configure(bg=DROPZONE_BG, highlightbackground=BORDER_GLOW)
            self.drop_zone_title.configure(bg=DROPZONE_BG, fg=ACCENT_CYAN, text="⚡ 📥 Drag & Drop File Here (.txt, .log, .exe, .bat, etc.) or Click to Browse")
            self.drop_zone_sub.configure(bg=DROPZONE_BG, fg=TEXT_MUTED)

        def _on_drop(event):
            _on_dnd_leave(event)
            paths = _parse_dnd_paths(event.data)
            if paths:
                for p in paths:
                    self._start_automated_pipeline(p, scan_type="file")
            else:
                data_str = str(event.data).strip()
                if data_str:
                    self._start_automated_pipeline(data_str)

        for target in (self.drop_zone, self.chat_text, self):
            try:
                target.drop_target_register(DND_FILES)
                target.dnd_bind("<<DropEnter>>", _on_dnd_enter)
                target.dnd_bind("<<DropLeave>>", _on_dnd_leave)
                target.dnd_bind("<<Drop>>", _on_drop)
            except Exception:
                pass

    def _set_placeholder(self):
        self.input_entry.delete(0, tk.END)
        self.input_entry.insert(0, self.placeholder)
        self.input_entry.configure(fg=TEXT_MUTED)

    def _on_entry_focus_in(self, event):
        if self.input_entry.get() == self.placeholder:
            self.input_entry.delete(0, tk.END)
            self.input_entry.configure(fg=TEXT_MAIN)

    def _on_entry_focus_out(self, event):
        if not self.input_entry.get().strip():
            self._set_placeholder()

    # -------------------------------------------------------------
    # AUTOMATED ACTIONS: FILE UPLOAD & URL/TEXT INPUT
    # -------------------------------------------------------------
    def _upload_file_auto_scan(self):
        path = filedialog.askopenfilename(
            title="Select File for Instant Automated Threat Scan",
            filetypes=[
                ("All Supported Files", "*.*"),
                ("Log & Text Files", "*.log;*.txt;*.json;*.xml;*.csv;*.ini;*.cfg"),
                ("Executables & Binaries", "*.exe;*.dll;*.sys;*.scr;*.ocx"),
                ("Scripts & Code", "*.bat;*.cmd;*.ps1;*.vbs;*.js;*.py;*.sh;*.php;*.html"),
                ("Media & Documents", "*.mp4;*.png;*.jpg;*.pdf;*.docx"),
            ],
        )
        if path:
            self._start_automated_pipeline(Path(path), scan_type="file")

    def _submit_input_auto_scan(self):
        text = self.input_entry.get().strip()
        if not text or text == self.placeholder:
            messagebox.showinfo(
                "Malware Detector",
                "Please enter a URL (e.g. https://example.com), script command, or drop a file to scan.",
            )
            return

        self._set_placeholder()
        self._start_automated_pipeline(text)

    # -------------------------------------------------------------
    # AUTOMATED SCAN PIPELINE (THREADED)
    # -------------------------------------------------------------
    def _start_automated_pipeline(self, source: Union[Path, str], scan_type: Optional[str] = None):
        display_name = ""
        full_target = str(source)

        if isinstance(source, Path) or (isinstance(source, str) and os.path.exists(source)):
            p = Path(source)
            scan_type = "file"
            display_name = p.name
        else:
            src_str = str(source).strip()
            if _is_url(src_str):
                scan_type = "url"
                display_name = src_str if len(src_str) <= 45 else src_str[:42] + "..."
            else:
                scan_type = "text"
                display_name = src_str if len(src_str) <= 45 else src_str[:42] + "..."

        self.is_scanning = True
        self.scan_btn.configure(state="disabled", bg="#1e293b", fg=TEXT_MUTED)
        self.upload_btn.configure(state="disabled")

        status_text = (
            f"⚡ Automated Pipeline: Live inspecting URL & web headers ({display_name})..."
            if scan_type == "url"
            else f"⚡ Automated Pipeline: Analyzing file contents & heuristics ({display_name})..."
        )
        self.progress_status_lbl.configure(text=status_text)
        self.progress_frame.pack(fill="x", pady=(0, 6))
        self.progress.start(10)

        timestamp = datetime.now().strftime("%I:%M %p")
        self._append_user_chat_bubble(display_name, scan_type, timestamp, full_target)

        thread = threading.Thread(
            target=self._run_pipeline_worker,
            args=(source, display_name, scan_type, timestamp, full_target),
            daemon=True,
        )
        thread.start()

    def _run_pipeline_worker(self, source, display_name, scan_type, timestamp, full_target):
        try:
            result = analyze_input(source)
            is_danger = result.get("is_danger", False)
            danger_score = result.get("danger_score", 0.0)
            safe_score = result.get("safe_score", 100.0)
            details = result.get("details", [])
            label = result.get("label", "Safe")
            meta = result.get("meta", {})
            ai_pred = result.get("ai_prediction", {})

            record = {
                "id": str(datetime.now().timestamp()),
                "timestamp": timestamp,
                "date": datetime.now().strftime("%Y-%m-%d"),
                "type": scan_type,
                "name": display_name,
                "full_target": full_target,
                "is_danger": is_danger,
                "danger_score": danger_score,
                "safe_score": safe_score,
                "label": label,
                "details": details,
                "meta": meta,
                "ai_prediction": ai_pred,
            }

            self.history_store.add(record)
            self.after(0, lambda: self._on_pipeline_success(record))
        except Exception as e:
            self.after(0, lambda: self._on_pipeline_error(str(e), display_name))

    def _on_pipeline_success(self, record: Dict[str, Any]):
        self._stop_progress()
        self._append_scan_result_bubble(record)
        self._refresh_stats()
        self._refresh_ai_model_status()
        self._populate_history_sidebar()

    def _on_pipeline_error(self, err_msg: str, display_name: str):
        self._stop_progress()
        self._append_error_bubble(err_msg, display_name)

    def _stop_progress(self):
        self.is_scanning = False
        self.progress.stop()
        self.progress_frame.pack_forget()
        self.scan_btn.configure(state="normal", bg=ACCENT_BLUE, fg="#ffffff")
        self.upload_btn.configure(state="normal")

    # -------------------------------------------------------------
    # CHAT FEED RENDERING
    # -------------------------------------------------------------
    def _insert_system_welcome(self):
        self.chat_text.configure(state="normal")
        self.chat_text.insert(tk.END, "🛡️ Cyber Threat Sentinel Online\n", "system_title")
        self.chat_text.insert(
            tk.END,
            "Enterprise Security Operations Dashboard & Adaptive AI Engine initialized.\n"
            "• Self-Learning AI Engine: Continuously trains on every scan & user feedback override.\n"
            "• Drag-and-Drop: Drop any file (.txt, .log, .exe, .bat, etc.) above for deep analysis.\n"
            "• Online Threat Intelligence: Live browser, SSL, and header forensics on any URL.\n"
            "• Interactive SOC Feedback: Use [👍 Confirm] or [🔄 Override / Teach AI] to tune model weights.\n\n"
            "Drop a file or enter a target command/URL below to begin inspection.\n\n",
            "detail_bullet",
        )
        self.chat_text.insert(tk.END, "─" * 76 + "\n\n", "divider")
        self.chat_text.configure(state="disabled")

    def _insert_chat_intro(self):
        self.chat_text.configure(state="normal")
        self.chat_text.insert(tk.END, "🛡️ Cyber Threat Sentinel Ready\n", "system_title")
        summary = self.ai_engine.get_status_summary()
        self.chat_text.insert(
            tk.END,
            f"History database loaded: {len(self.history_store.records)} past scan records.\n"
            f"Adaptive AI Model: Active ({summary['sample_count']} samples trained | {summary['maturity']}% maturity).\n"
            "Select any item from the history sidebar to review forensic audits, or drop a target below.\n\n",
            "detail_bullet",
        )
        self.chat_text.insert(tk.END, "─" * 76 + "\n\n", "divider")
        self.chat_text.configure(state="disabled")

    def _append_user_chat_bubble(self, target_name: str, scan_type: str, timestamp: str, full_target: str = ""):
        type_icon = "📁 File" if scan_type == "file" else ("🌐 Online URL" if scan_type == "url" else "📝 Script/Command")
        self.chat_text.configure(state="normal")
        self.chat_text.insert(tk.END, f"\n👤 Automated Scan Request [{timestamp}]\n", "timestamp")
        self.chat_text.insert(tk.END, f"   Target: {target_name} ({type_icon})\n", "user_bubble_tag")
        if full_target and full_target != target_name and len(full_target) < 140:
            self.chat_text.insert(tk.END, f"   Target Details: {full_target}\n", "timestamp")
        self.chat_text.insert(tk.END, "\n")
        self.chat_text.configure(state="disabled")
        self.chat_text.see(tk.END)

    def _append_scan_result_bubble(self, record: Dict[str, Any]):
        self.chat_text.configure(state="normal")

        is_danger = record.get("is_danger", False)
        danger_score = record.get("danger_score", 0.0)
        safe_score = record.get("safe_score", 100.0)
        details = record.get("details", [])
        timestamp = record.get("timestamp", "")
        name = record.get("name", "Unknown Target")
        scan_type = record.get("type", "text")
        full_target = record.get("full_target", "")
        meta = record.get("meta", {})
        ai_pred = record.get("ai_prediction", {})

        is_trusted_pub = meta.get("is_trusted_publisher", False) or "Verified Trusted Publisher" in record.get("label", "")
        if is_danger:
            header = f"🚨 THREAT DETECTED — DANGER: {danger_score:.1f}%\n"
            h_tag = "danger_head"
            verdict = "Status: Potentially Malicious / Security Threat Identified\n"
        elif is_trusted_pub:
            header = f"🛡️ SAFE & CLEAN (Verified Trusted Publisher) — SAFE: {safe_score:.1f}%\n"
            h_tag = "safe_head"
            verdict = "Status: SAFE & CLEAN (Verified Trusted Publisher) / Authenticated Application\n"
        else:
            header = f"✅ SAFE & CLEAN — SAFE: {safe_score:.1f}%\n"
            h_tag = "safe_head"
            verdict = "Status: Clean / No Known Malicious Constructs Flagged\n"

        self.chat_text.insert(tk.END, f"🤖 Sentinel SOC Audit Report [{timestamp}]\n", "timestamp")
        self.chat_text.insert(tk.END, f"   {header}", h_tag)

        # Graphical Risk Meter Bar (replaces ASCII text progress bars)
        self.chat_text.insert(tk.END, "   ")
        meter = GraphicalRiskMeter(self.chat_text, danger_score, width=340, height=22)
        self.chat_text.window_create(tk.END, window=meter)
        self.chat_text.insert(tk.END, "\n")

        self.chat_text.insert(tk.END, f"   {verdict}", "status_bold")
        self.chat_text.insert(tk.END, f"   Target: {name}\n", "detail_bullet")

        # URL Forensics & Browser Button
        if scan_type == "url":
            if meta.get("live_checked"):
                code = meta.get("status_code", "Unknown")
                server = meta.get("server", "Unknown")
                title = meta.get("page_title", "")
                self.chat_text.insert(tk.END, f"   Live Web Inspection: HTTP {code} • Server: {server}\n", "meta_info")
                if title:
                    self.chat_text.insert(tk.END, f"   Webpage Title: \"{title}\"\n", "meta_info")

            target_url = full_target
            if not target_url.lower().startswith(("http://", "https://", "ftp://")):
                target_url = "https://" + target_url

            self.chat_text.insert(tk.END, "   Action: ", "timestamp")
            open_btn = tk.Button(
                self.chat_text,
                text="🌐 Open Link in Browser",
                command=lambda u=target_url: webbrowser.open(u),
                font=("Segoe UI", 8, "bold"),
                bg="#1e3a5f",
                fg=ACCENT_CYAN,
                activebackground="#2563eb",
                activeforeground="#ffffff",
                relief="flat",
                padx=8,
                pady=1,
                cursor="hand2",
            )
            self.chat_text.window_create(tk.END, window=open_btn)
            self.chat_text.insert(tk.END, "\n")

        # File Properties
        elif scan_type == "file" and meta:
            size_kb = round(meta.get("size_bytes", 0) / 1024, 1)
            ext = meta.get("extension", "")
            lines = meta.get("line_count")
            entropy = meta.get("entropy")
            info_parts = [f"Size: {size_kb} KB", f"Type: {ext.upper() or 'Binary'}"]
            if lines is not None:
                info_parts.append(f"Lines: {lines}")
            if entropy is not None:
                info_parts.append(f"Entropy: {entropy}/8.0")
            if meta.get("publisher_summary"):
                info_parts.append(f"Publisher: {meta['publisher_summary']}")
            self.chat_text.insert(tk.END, f"   File Properties: {' • '.join(info_parts)}\n", "meta_info")

        # Forensic Details & Heuristics
        if details:
            self.chat_text.insert(tk.END, "   Forensic Indicators & AI Insights:\n", "status_bold")
            for d in details:
                bullet_str = d if d.startswith("•") else f"• {d}"
                tag = "ai_detail" if "🧠" in bullet_str or "AI" in bullet_str else "detail_bullet"
                self.chat_text.insert(tk.END, f"     {bullet_str}\n", tag)
        else:
            self.chat_text.insert(tk.END, "   Forensic Indicators: Clean profile with no threat markers.\n", "detail_bullet")

        # Two Quick Feedback Buttons: [👍 Confirm AI Verdict] and [🔄 Override / Teach AI (Flip Safe/Threat)]
        self.chat_text.insert(tk.END, "\n   ")
        feedback_frame = tk.Frame(self.chat_text, bg=BG_DARK)

        confirm_btn = tk.Button(
            feedback_frame,
            text="👍 Confirm AI Verdict",
            font=("Segoe UI", 8, "bold"),
            bg=SAFE_PILL_BG,
            fg=SAFE_PILL_FG,
            activebackground="#047857",
            activeforeground="#ffffff",
            relief="flat",
            padx=10,
            pady=3,
            cursor="hand2",
            highlightbackground=SAFE_BORDER,
            highlightthickness=1,
        )
        confirm_btn.pack(side="left", padx=(0, 6))

        override_btn = tk.Button(
            feedback_frame,
            text="🔄 Override / Teach AI (Flip Safe/Threat)",
            font=("Segoe UI", 8, "bold"),
            bg=AI_PILL_BG,
            fg=AI_PILL_FG,
            activebackground="#6b21a8",
            activeforeground="#ffffff",
            relief="flat",
            padx=10,
            pady=3,
            cursor="hand2",
            highlightbackground=AI_BORDER,
            highlightthickness=1,
        )
        override_btn.pack(side="left", padx=(0, 6))

        feedback_status_lbl = tk.Label(
            feedback_frame,
            text="",
            font=("Segoe UI", 8, "italic"),
            bg=BG_DARK,
            fg=TEXT_MUTED,
        )
        feedback_status_lbl.pack(side="left", padx=(4, 0))

        confirm_btn.configure(
            command=lambda r=record, bc=confirm_btn, bo=override_btn, sl=feedback_status_lbl:
                self._on_confirm_verdict(r, bc, bo, sl)
        )
        override_btn.configure(
            command=lambda r=record, bc=confirm_btn, bo=override_btn, sl=feedback_status_lbl:
                self._on_override_verdict(r, bc, bo, sl)
        )

        self.chat_text.window_create(tk.END, window=feedback_frame)
        self.chat_text.insert(tk.END, "\n\n" + "─" * 76 + "\n\n", "divider")
        self.chat_text.configure(state="disabled")
        self.chat_text.see(tk.END)

    def _on_confirm_verdict(self, record: Dict[str, Any], btn_confirm: tk.Button, btn_override: tk.Button, status_lbl: tk.Label):
        """Reinforces existing model weights with positive feedback."""
        rec_id = record.get("id")
        is_danger = record.get("is_danger", False)
        updates = {"user_feedback": "confirm"}
        record.update(updates)
        self.history_store.update_record(rec_id, updates)

        target = record.get("full_target") or record.get("name") or ""
        self.ai_engine.apply_user_feedback(target, is_danger, feedback_type="confirm")

        status_lbl.configure(
            text="✅ AI Verdict Confirmed! Positive reinforcement applied to model weights.",
            fg=SAFE_GLOW,
        )
        btn_confirm.configure(text="✅ Confirmed", state="disabled", bg="#06281e", fg=SAFE_GLOW)
        btn_override.configure(state="disabled")

        self._refresh_ai_model_status()

    def _on_override_verdict(self, record: Dict[str, Any], btn_confirm: tk.Button, btn_override: tk.Button, status_lbl: tk.Label):
        """Overrides AI verdict, flips Safe/Threat, and immediately trains model."""
        rec_id = record.get("id")
        current_is_danger = record.get("is_danger", False)
        new_is_danger = not current_is_danger
        new_label = "Danger" if new_is_danger else "Safe"
        new_danger_score = 98.0 if new_is_danger else 2.0
        new_safe_score = round(100.0 - new_danger_score, 1)

        updates = {
            "is_danger": new_is_danger,
            "label": new_label,
            "status": new_label,
            "danger_score": new_danger_score,
            "safe_score": new_safe_score,
            "user_feedback": "override",
        }
        record.update(updates)
        self.history_store.update_record(rec_id, updates)

        target = record.get("full_target") or record.get("name") or ""
        self.ai_engine.apply_user_feedback(target, new_is_danger, feedback_type="override")

        target_tag = "Threat" if new_is_danger else "Safe"
        status_lbl.configure(
            text=f"🧠 Model Corrected! AI Learned this pattern as {target_tag} (Rescans will predict {target_tag})",
            fg=AI_GLOW,
        )
        btn_override.configure(text=f"🔄 Overridden ({target_tag})", state="disabled", bg="#1e1035", fg=AI_PURPLE)
        btn_confirm.configure(state="disabled")

        # Immediately refresh all dashboard views
        self._refresh_stats()
        self._refresh_ai_model_status()
        self._populate_history_sidebar()

    def _append_error_bubble(self, err_msg: str, display_name: str):
        self.chat_text.configure(state="normal")
        self.chat_text.insert(tk.END, "⚠️ Sentinel Scan Notice / Error\n", "danger_head")
        self.chat_text.insert(tk.END, f"   Target: {display_name}\n", "detail_bullet")
        self.chat_text.insert(tk.END, f"   Details: {err_msg}\n\n", "detail_bullet")
        self.chat_text.insert(tk.END, "─" * 76 + "\n\n", "divider")
        self.chat_text.configure(state="disabled")
        self.chat_text.see(tk.END)

    # -------------------------------------------------------------
    # SIDEBAR HISTORY CARDS WITH STATUS PILL BADGES & MINI METERS
    # -------------------------------------------------------------
    def _populate_history_sidebar(self, query: str = ""):
        for widget in self.history_cards_frame.winfo_children():
            widget.destroy()

        records = self.history_store.records
        query_norm = query.strip().lower()

        filtered = [
            r for r in records
            if not query_norm
            or query_norm in r.get("name", "").lower()
            or query_norm in r.get("full_target", "").lower()
            or query_norm in ("threat" if r.get("is_danger") else "safe")
        ]

        if not filtered:
            msg = "No scan history found" if not query_norm else f"No matches for '{query}'"
            tk.Label(
                self.history_cards_frame,
                text=msg,
                font=("Segoe UI", 9, "italic"),
                bg=SIDEBAR_BG,
                fg=TEXT_MUTED,
                pady=20,
            ).pack(fill="x")
            return

        for record in filtered:
            self._create_history_card(record)

    def _create_history_card(self, record: Dict[str, Any]):
        is_danger = record.get("is_danger", False)
        name = record.get("name", "Unknown")
        scan_type = record.get("type", "text")
        timestamp = record.get("timestamp", "")
        danger_score = record.get("danger_score", 0.0)
        safe_score = record.get("safe_score", 100.0)

        type_icon = "📁" if scan_type == "file" else ("🌐" if scan_type == "url" else "📝")
        meta = record.get("meta", {})
        is_trusted = meta.get("is_trusted_publisher", False) or "Verified Trusted Publisher" in record.get("label", "")

        # Pill badge styling configuration
        if is_danger:
            pill_text = f"🚨 {danger_score:.0f}% Threat"
            pill_bg = DANGER_PILL_BG
            pill_fg = DANGER_PILL_FG
            pill_border = DANGER_BORDER
            card_border = "#4c0519"
            bar_color = DANGER_RED
        elif is_trusted:
            pill_text = "🛡️ Verified"
            pill_bg = CYAN_PILL_BG
            pill_fg = CYAN_PILL_FG
            pill_border = CYAN_BORDER
            card_border = "#0c2738"
            bar_color = ACCENT_CYAN
        else:
            pill_text = f"🛡️ {safe_score:.0f}% Clean"
            pill_bg = SAFE_PILL_BG
            pill_fg = SAFE_PILL_FG
            pill_border = SAFE_BORDER
            card_border = "#063024"
            bar_color = SAFE_GREEN

        card = tk.Frame(
            self.history_cards_frame,
            bg=PANEL_BG,
            padx=10,
            pady=7,
            relief="flat",
            highlightbackground=card_border,
            highlightthickness=1,
            cursor="hand2",
        )
        card.pack(fill="x", padx=8, pady=3)

        # Top row: Type icon + Target name + Clean Status Pill Badge
        top_row = tk.Frame(card, bg=PANEL_BG)
        top_row.pack(fill="x")

        tk.Label(
            top_row,
            text=f"{type_icon} ",
            font=("Segoe UI", 9),
            bg=PANEL_BG,
            fg=TEXT_MAIN,
        ).pack(side="left")

        short_name = name if len(name) <= 18 else name[:16] + "..."
        name_lbl = tk.Label(
            top_row,
            text=short_name,
            font=("Segoe UI", 9, "bold"),
            bg=PANEL_BG,
            fg=TEXT_MAIN,
            anchor="w",
        )
        name_lbl.pack(side="left", fill="x", expand=True)

        # Clean Status Pill Badge
        pill_frame = tk.Frame(
            top_row,
            bg=pill_bg,
            highlightbackground=pill_border,
            highlightthickness=1,
            padx=6,
            pady=1,
        )
        pill_frame.pack(side="right")

        pill_lbl = tk.Label(
            pill_frame,
            text=pill_text,
            font=("Segoe UI", 7, "bold"),
            bg=pill_bg,
            fg=pill_fg,
        )
        pill_lbl.pack()

        # Middle row: Timestamp + Subtitle
        mid_row = tk.Frame(card, bg=PANEL_BG)
        mid_row.pack(fill="x", pady=(3, 3))

        status_str = "Threat Detected" if is_danger else ("Verified Safe" if is_trusted else "Clean Input")
        tk.Label(
            mid_row,
            text=f"{status_str} • {timestamp}",
            font=("Segoe UI", 8),
            bg=PANEL_BG,
            fg=TEXT_MUTED,
        ).pack(side="left")

        # Mini Risk Meter Line at bottom of history card
        mini_meter = tk.Canvas(card, height=3, bg="#0d1726", highlightthickness=0, borderwidth=0)
        mini_meter.pack(fill="x", pady=(2, 0))

        def draw_mini_bar(event=None):
            w = card.winfo_width()
            if w <= 1:
                w = 260
            mini_meter.delete("all")
            fill_w = max(3, int((danger_score / 100.0) * w)) if danger_score > 0 else 0
            if fill_w > 0:
                mini_meter.create_rectangle(0, 0, fill_w, 3, fill=bar_color, width=0)

        card.bind("<Configure>", draw_mini_bar)

        def on_click(rec=record):
            self._display_historical_record(rec)

        for w in (card, top_row, name_lbl, pill_frame, pill_lbl, mid_row, mini_meter):
            w.bind("<Button-1>", lambda e, rec=record: on_click(rec))
            w.bind("<Enter>", lambda e, c=card: c.configure(bg="#15243b"))
            w.bind("<Leave>", lambda e, c=card: c.configure(bg=PANEL_BG))
            w.bind("<MouseWheel>", lambda e: self.history_canvas.yview_scroll(int(-1 * (e.delta / 120)), "units"))

    def _display_historical_record(self, record: Dict[str, Any]):
        self.chat_text.configure(state="normal")
        self.chat_text.insert(tk.END, f"\n📂 [Historical Review] Loaded from Database\n", "system_title")
        self.chat_text.configure(state="disabled")
        self._append_scan_result_bubble(record)

    def _filter_history(self):
        query = self.search_var.get()
        self._populate_history_sidebar(query)

    def _confirm_clear_history(self):
        if not self.history_store.records:
            return
        confirm = messagebox.askyesno(
            "Clear History",
            "Are you sure you want to clear all scan history from the dashboard?",
            icon="warning",
        )
        if confirm:
            self.history_store.clear()
            self._refresh_stats()
            self._refresh_ai_model_status()
            self._populate_history_sidebar()
            self.chat_text.configure(state="normal")
            self.chat_text.insert(tk.END, "🗑️ All scan history cleared from dashboard.\n\n", "timestamp")
            self.chat_text.configure(state="disabled")

    def _refresh_stats(self):
        stats = self.history_store.get_stats()
        self.stat_total_lbl.configure(text=str(stats["total"]))
        self.stat_clean_lbl.configure(text=str(stats["clean"]))
        self.stat_threats_lbl.configure(text=str(stats["threats"]))
        self.stat_rate_lbl.configure(text=f"{stats['rate']:.0f}%")


if __name__ == "__main__":
    app = MalwareDetectorApp()
    app.mainloop()
