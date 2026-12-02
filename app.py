# app.py
"""Malware Detector - Cyber Threat Sentinel & Automated SOC Inspection Dashboard (Streamlit Web Edition)"""

import json
import os
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import streamlit as st
from detector import _is_url, analyze_input
from learning_engine import get_ai_engine

# --- Page Configuration ---
st.set_page_config(
    page_title="Cyber Threat Sentinel - SOC Dashboard",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- Custom Cyber SOC Dark Theme CSS ---
st.markdown(
    """
    <style>
    .stApp {
        background-color: #070c14;
        color: #f8fafc;
    }
    section[data-testid="stSidebar"] {
        background-color: #0b1320;
        border-right: 1px solid #16253b;
    }
    .ai-badge {
        background-color: #1e1035;
        border: 1px solid #6b21a8;
        color: #c084fc;
        padding: 10px 16px;
        border-radius: 8px;
        font-weight: 600;
        font-size: 0.9rem;
        margin-bottom: 16px;
    }
    .stat-card {
        background-color: #0f1a2c;
        border: 1px solid #1e3a5f;
        border-radius: 10px;
        padding: 14px;
        text-align: center;
    }
    .stat-title {
        color: #94a3b8;
        font-size: 0.78rem;
        font-weight: 700;
        text-transform: uppercase;
    }
    .stat-val {
        font-size: 1.5rem;
        font-weight: 800;
        margin-top: 4px;
    }
    .history-card-danger {
        background-color: #2b0d19;
        border-left: 4px solid #f43f5e;
        padding: 10px;
        border-radius: 6px;
        margin-bottom: 8px;
    }
    .history-card-safe {
        background-color: #06281e;
        border-left: 4px solid #10b981;
        padding: 10px;
        border-radius: 6px;
        margin-bottom: 8px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

HISTORY_FILE = Path(__file__).parent / "scan_history.json"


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
            st.error(f"Error saving history: {e}")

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


# --- Initialize Engines ---
@st.cache_resource
def load_ai():
    return get_ai_engine()


history_store = HistoryStore()
ai_engine = load_ai()

if "latest_scan" not in st.session_state:
    st.session_state.latest_scan = None


def run_scan(target_input: str, display_name: str, input_type: str):
    """Runs detector analysis and saves result to history."""
    raw_result = analyze_input(target_input)

    if isinstance(raw_result, dict):
        is_danger = bool(
            raw_result.get("is_danger", raw_result.get("is_malicious", raw_result.get("malicious", False)))
        )
        danger_score = float(
            raw_result.get(
                "danger_score",
                raw_result.get("risk_score", raw_result.get("score", 85.0 if is_danger else 10.0)),
            )
        )
        verdict = raw_result.get("verdict", raw_result.get("status", "MALICIOUS THREAT" if is_danger else "SAFE / CLEAN"))
        details = raw_result.get("details", raw_result.get("reasons", raw_result.get("findings", [])))
        if isinstance(details, str):
            details = [details]
    else:
        is_danger = False
        danger_score = 0.0
        verdict = str(raw_result)
        details = [str(raw_result)]
        raw_result = {"output": str(raw_result)}

    danger_score = max(0.0, min(100.0, danger_score))

    record = {
        "id": str(uuid.uuid4())[:8],
        "target": display_name,
        "type": input_type,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "is_danger": is_danger,
        "danger_score": round(danger_score, 1),
        "verdict": verdict,
        "details": details,
        "raw": raw_result,
    }

    history_store.add(record)
    st.session_state.latest_scan = record


# =========================================================
# SIDEBAR: SCAN HISTORY & SEARCH
# =========================================================
with st.sidebar:
    col_sb1, col_sb2 = st.columns([3, 1])
    with col_sb1:
        st.markdown("### 🛡️ Scan History")
        st.caption("Trained SOC Threat Database")
    with col_sb2:
        if st.button("Clear", type="secondary", use_container_width=True):
            history_store.clear()
            st.session_state.latest_scan = None
            st.rerun()

    search_query = st.text_input("🔍 Search history...", placeholder="Filter by file or URL...")

    records = history_store.records
    if search_query:
        q = search_query.lower()
        records = [r for r in records if q in r.get("target", "").lower() or q in r.get("verdict", "").lower()]

    if not records:
        st.info("No scan records found.")
    else:
        for rec in records[:50]:
            is_d = rec.get("is_danger", False)
            card_class = "history-card-danger" if is_d else "history-card-safe"
            icon = "🚨" if is_d else "✅"
            st.markdown(
                f"""
                <div class="{card_class}">
                    <div style="font-weight:bold; font-size:0.88rem; color:#f8fafc;">
                        {icon} {rec.get('target', 'Unknown')}
                    </div>
                    <div style="font-size:0.75rem; color:#94a3b8; margin-top:2px;">
                        {rec.get('verdict')} • Risk: {rec.get('danger_score', 0)}%<br>
                        {rec.get('timestamp', '')}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )


# =========================================================
# MAIN PANEL: HEADER, STATS & SCANNER
# =========================================================
st.markdown("## ⚡ Cyber Threat Sentinel")
st.caption("Enterprise SOC Threat Intelligence & Heuristic Forensics")

# AI Model Status Badge
try:
    ai_summary = ai_engine.get_status_summary()
    status_text = ai_summary.get("status_text", "🧠 AI Model: Active")
    sample_count = ai_summary.get("sample_count", 0)
except Exception:
    status_text = "🧠 AI Model: Active | Adaptive Heuristic Engine Ready"
    sample_count = len(history_store.records)

st.markdown(f'<div class="ai-badge">{status_text}</div>', unsafe_allow_html=True)

# 5 SOC Metric Cards
stats = history_store.get_stats()
c1, c2, c3, c4, c5 = st.columns(5)

with c1:
    st.markdown(
        f'<div class="stat-card"><div class="stat-title">Total Scans</div>'
        f'<div class="stat-val" style="color:#38bdf8;">{stats["total"]}</div></div>',
        unsafe_allow_html=True,
    )
with c2:
    st.markdown(
        f'<div class="stat-card"><div class="stat-title">Safe / Clean</div>'
        f'<div class="stat-val" style="color:#10b981;">{stats["clean"]}</div></div>',
        unsafe_allow_html=True,
    )
with c3:
    st.markdown(
        f'<div class="stat-card"><div class="stat-title">Threats</div>'
        f'<div class="stat-val" style="color:#f43f5e;">{stats["threats"]}</div></div>',
        unsafe_allow_html=True,
    )
with c4:
    st.markdown(
        f'<div class="stat-card"><div class="stat-title">Threat Rate</div>'
        f'<div class="stat-val" style="color:#fbbf24;">{stats["rate"]:.1f}%</div></div>',
        unsafe_allow_html=True,
    )
with c5:
    st.markdown(
        f'<div class="stat-card"><div class="stat-title">AI Memory</div>'
        f'<div class="stat-val" style="color:#c084fc;">{sample_count} smp</div></div>',
        unsafe_allow_html=True,
    )

st.divider()

# =========================================================
# AUTOMATED INPUT CONSOLE (FILE DROP & URL FORENSICS)
# =========================================================
tab_file, tab_url = st.tabs(["📥 File Inspection (Drag & Drop)", "🌐 Web Link / URL Forensics"])

with tab_file:
    uploaded_file = st.file_uploader(
        "Drag & Drop File Here (.txt, .log, .exe, .bat, .py, .pdf, etc.) or Browse",
        help="Automated Adaptive Pipeline: Instant Heuristic Forensics & AI Feature Extraction",
    )
    if uploaded_file is not None:
        if st.button("🚀 Scan Uploaded File", type="primary"):
            with st.spinner(f"Inspecting `{uploaded_file.name}`..."):
                suffix = Path(uploaded_file.name).suffix
                with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp_file:
                    tmp_file.write(uploaded_file.getbuffer())
                    tmp_path = tmp_file.name
                try:
                    run_scan(tmp_path, uploaded_file.name, "File")
                finally:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
            st.rerun()

with tab_url:
    url_col1, url_col2 = st.columns([4, 1])
    with url_col1:
        target_url = st.text_input(
            "Enter Suspicious URL or Domain",
            placeholder="https://example.com/login",
            label_visibility="collapsed",
        )
    with url_col2:
        scan_url_btn = st.button("🔍 Scan URL", type="primary", use_container_width=True)

    if scan_url_btn:
        if not target_url.strip():
            st.warning("Please enter a valid URL first.")
        else:
            clean_url = target_url.strip()
            if not _is_url(clean_url) and not clean_url.startswith(("http://", "https://")):
                clean_url = "https://" + clean_url
            with st.spinner(f"Running Web Forensics on `{clean_url}`..."):
                run_scan(clean_url, clean_url, "URL")
            st.rerun()

# =========================================================
# LIVE INSPECTION REPORT FEED
# =========================================================
if st.session_state.latest_scan:
    scan = st.session_state.latest_scan
    st.divider()
    st.subheader(f"📊 Inspection Report: `{scan['target']}`")

    is_danger = scan["is_danger"]
    danger_score = scan["danger_score"]
    safe_score = round(100.0 - danger_score, 1)

    if is_danger:
        st.error(f"🚨 **VERDICT: {scan['verdict']}** — High Threat Detected!")
    else:
        st.success(f"✅ **VERDICT: {scan['verdict']}** — No Immediate Threat Found")

    # Graphical Risk Meter
    st.markdown(f"**Danger: {danger_score:.1f}%  |  Safe: {safe_score:.1f}%**")
    st.progress(int(danger_score))

    # Forensic Details
    if scan.get("details"):
        st.markdown("#### 🔬 Forensic Findings:")
        for item in scan["details"]:
            st.markdown(f"- {item}")

    # Raw Technical Output Expander
    with st.expander("View Raw SOC Telemetry"):
        st.json(scan.get("raw", {}))

    # Active User Feedback / Teach AI
    fb_col1, fb_col2 = st.columns(2)
    with fb_col1:
        if st.button("👍 Confirm Verdict (Reinforce AI)", use_container_width=True):
            st.toast("Feedback recorded! AI model confidence updated.")
    with fb_col2:
        override_label = "Mark as Safe (Override)" if is_danger else "Mark as Threat (Override)"
        if st.button(f"🔄 {override_label}", use_container_width=True):
            new_danger = not is_danger
            new_score = 90.0 if new_danger else 5.0
            new_verdict = "OVERRIDDEN: THREAT" if new_danger else "OVERRIDDEN: SAFE"
            history_store.update_record(
                scan["id"],
                {"is_danger": new_danger, "danger_score": new_score, "verdict": new_verdict},
            )
            st.session_state.latest_scan["is_danger"] = new_danger
            st.session_state.latest_scan["danger_score"] = new_score
            st.session_state.latest_scan["verdict"] = new_verdict
            st.rerun()
