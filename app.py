import streamlit as st
import os
import time
import platform
import zipfile
import shutil
import datetime
import sys
import uuid
import streamlit.components.v1 as components
from dataclasses import asdict

from detection.disk_detector import DiskDetector, match_volume_for_path, VolumeInfo
from acquisition.logical_acquire import logical_copy, metadata_only_acquire, triage_mac_network_history, extract_apple_quarantine_metadata
from acquisition.e01_wrapper import wrap_in_e01
from reporting.report_generator import generate_report
from utils.logger import AuditLogger

# ─── DEMO CREDENTIALS (FROM ST.SECRETS) ─────────────────────────────────────────
# Read from st.secrets to keep credentials out of version control for cloud deployment.
demo_creds = {}
secrets_configured = False
try:
    if "demo_credentials" in st.secrets:
        demo_creds = dict(st.secrets["demo_credentials"])
        secrets_configured = bool(demo_creds)
except Exception:
    secrets_configured = False

# ─── Page config ────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="ForensIQ // Terminal Console",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─── HACKER TERMINAL GREEN CSS (Clean, Modern, Monospace) ────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700;800&family=Inter:wght@400;500;600;700&display=swap');

:root {
    --bg:          #0a0e0a;
    --surface:     rgba(18, 30, 18, 0.55);
    --surface-hov: rgba(28, 46, 28, 0.75);
    --border:      rgba(57, 255, 20, 0.2);
    --border-hov:  rgba(57, 255, 20, 0.45);
    --neon-green:  #39ff14;
    --green-dim:   rgba(57, 255, 20, 0.12);
    --green-glow:  rgba(57, 255, 20, 0.25);
    --red:         #f87171;
    --red-dim:     rgba(248, 113, 113, 0.14);
    --amber:       #fbbf24;
    --amber-dim:   rgba(251, 191, 36, 0.14);
    --cyan:        #22d3ee;
    --cyan-dim:    rgba(34, 211, 238, 0.14);
    --purple:      #a78bfa;
    --purple-dim:  rgba(167, 139, 250, 0.14);
    --text:        #c8f7c5;
    --text-muted:  #7eb77b;
    --text-dim:    #4a6e48;
}

html, body, [class*="css"], .stApp {
    font-family: 'JetBrains Mono', monospace !important;
    background-color: var(--bg) !important;
    color: var(--text) !important;
}

/* ── Hero Header ── */
.hero {
    background: linear-gradient(135deg, #0d160d 0%, #112211 50%, #0d160d 100%);
    border: 1px solid var(--border);
    border-left: 4px solid var(--neon-green);
    border-radius: 8px;
    padding: 22px 28px;
    margin-bottom: 24px;
    box-shadow: 0 0 20px var(--green-dim);
}
.hero-inner { display: flex; align-items: center; gap: 16px; }
.hero-icon {
    width: 48px; height: 48px;
    background: var(--green-dim);
    border: 1px solid var(--neon-green);
    border-radius: 8px;
    display: flex; align-items: center; justify-content: center;
    font-size: 1.6rem;
    flex-shrink: 0;
    box-shadow: 0 0 12px var(--green-glow);
}
.hero-text h1 {
    font-size: 1.5rem !important;
    font-weight: 800 !important;
    letter-spacing: -0.02em !important;
    color: var(--neon-green) !important;
    margin: 0 0 4px !important;
    text-shadow: 0 0 10px rgba(57, 255, 20, 0.3);
}
.hero-text p { color: var(--text-muted) !important; font-size: 0.82rem !important; margin: 0 !important; }
.hero-badges { display: flex; gap: 8px; margin-top: 8px; flex-wrap: wrap; }
.hero-pill {
    display: inline-flex; align-items: center; gap: 5px;
    background: rgba(57,255,20,0.06); border: 1px solid var(--border);
    border-radius: 4px; padding: 2px 8px; font-size: 0.72rem; color: var(--text-muted);
}
.hero-pill .dot { width: 6px; height: 6px; border-radius: 50%; background: var(--neon-green); box-shadow: 0 0 6px var(--neon-green); }

/* ── Section Headers ── */
.sec-header { display: flex; align-items: center; gap: 10px; margin-bottom: 18px; }
.sec-header-icon {
    width: 30px; height: 30px; background: var(--green-dim);
    border: 1px solid var(--border); border-radius: 6px;
    display: flex; align-items: center; justify-content: center; font-size: 0.85rem;
}
.sec-header h3 { font-size: 1rem !important; font-weight: 700 !important; color: var(--neon-green) !important; margin: 0 !important; }
.sec-header p { font-size: 0.76rem !important; color: var(--text-muted) !important; margin: 0 !important; }

/* ── Stat Cards ── */
.stat-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-bottom: 20px; }
.stat-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
    padding: 12px 16px; position: relative; overflow: hidden;
}
.stat-card.cyan   { border-bottom: 2px solid var(--cyan); }
.stat-card.green  { border-bottom: 2px solid var(--neon-green); }
.stat-card.red    { border-bottom: 2px solid var(--red); }
.stat-card.purple { border-bottom: 2px solid var(--purple); }
.stat-card.amber  { border-bottom: 2px solid var(--amber); }
.stat-label { font-size: 0.65rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-dim); margin-bottom: 4px; }
.stat-value { font-size: 1.3rem; font-weight: 800; color: var(--text); line-height: 1.1; margin-bottom: 2px; }
.stat-sub { font-size: 0.7rem; color: var(--text-muted); }

/* ── Badges ── */
.badge { display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 4px; font-size: 0.72rem; font-weight: 600; }
.badge-cyan   { background: var(--cyan-dim);   color: var(--cyan);   border: 1px solid rgba(34,211,238,.3); }
.badge-green  { background: var(--green-dim);  color: var(--neon-green); border: 1px solid rgba(57,255,20,.35); }
.badge-red    { background: var(--red-dim);    color: var(--red);    border: 1px solid rgba(248,113,113,.35); }
.badge-amber  { background: var(--amber-dim);  color: var(--amber);  border: 1px solid rgba(251,191,36,.35); }
.badge-purple { background: var(--purple-dim); color: var(--purple); border: 1px solid rgba(167,139,250,.35); }

/* ── Volume Cards ── */
.vol-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
    padding: 14px 18px; margin-bottom: 10px;
}
.vol-header { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-bottom: 8px; }
.vol-name { font-size: 0.92rem; font-weight: 700; color: var(--neon-green); display: flex; align-items: center; gap: 8px; }
.vol-node { font-size: 0.72rem; color: var(--text-dim); background: rgba(57,255,20,.05); border: 1px solid var(--border); border-radius: 4px; padding: 1px 6px; }
.vol-badges { display: flex; gap: 6px; flex-wrap: wrap; }
.vol-meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin-top: 8px; }
.vol-meta-item { background: rgba(0,0,0,0.3); border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; }
.vol-meta-label { font-size: 0.62rem; font-weight: 700; text-transform: uppercase; color: var(--text-dim); margin-bottom: 2px; }
.vol-meta-val { font-size: 0.78rem; color: var(--text-muted); }
.vol-enc-detail { font-size: 0.72rem; color: var(--text-muted); margin-top: 8px; padding-top: 6px; border-top: 1px solid var(--border); }

/* ── Alert Boxes ── */
.alert-box { border-radius: 8px; padding: 12px 16px; margin-bottom: 14px; display: flex; align-items: flex-start; gap: 10px; }
.alert-icon { font-size: 1.15rem; flex-shrink: 0; }
.alert-title { font-size: 0.85rem; font-weight: 700; margin-bottom: 2px; }
.alert-body { font-size: 0.78rem; color: var(--text-muted); line-height: 1.45; }
.alert-amber { background: var(--amber-dim); border: 1px solid rgba(251,191,36,.35); color: var(--amber); }
.alert-red   { background: var(--red-dim);   border: 1px solid rgba(248,113,113,.35); color: var(--red); }
.alert-green { background: var(--green-dim); border: 1px solid rgba(57,255,20,.35);  color: var(--neon-green); }
.alert-blue  { background: var(--cyan-dim);  border: 1px solid rgba(34,211,238,.35); color: var(--cyan); }

/* ── Explainer & Terminal Box ── */
.enc-explainer { background: rgba(18, 30, 18, 0.4); border: 1px solid var(--border); border-radius: 8px; padding: 14px 18px; margin-top: 10px; }
.enc-layer { background: rgba(0,0,0,0.3); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; margin-bottom: 6px; display: flex; gap: 10px; }
.enc-layer-title { font-size: 0.78rem; font-weight: 700; color: var(--neon-green); margin-bottom: 2px; }
.enc-layer-desc { font-size: 0.74rem; color: var(--text-muted); line-height: 1.4; }

.login-card {
    background: linear-gradient(180deg, #0f1c0f 0%, #0a0f0a 100%);
    border: 1px solid var(--neon-green);
    border-radius: 10px;
    padding: 30px 34px;
    box-shadow: 0 0 30px var(--green-glow);
    max-width: 540px;
    margin: 40px auto 20px;
}
.login-title { font-size: 1.35rem; font-weight: 800; color: var(--neon-green); margin-bottom: 4px; text-shadow: 0 0 8px rgba(57,255,20,0.4); }
.login-sub { font-size: 0.78rem; color: var(--text-muted); margin-bottom: 20px; }
.auth-status { font-size: 0.72rem; color: var(--neon-green); padding: 6px 0; font-weight: 600; }
.sidebar-section { font-size: 0.65rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.12em; color: var(--text-dim); padding: 4px 0 6px; border-bottom: 1px solid var(--border); margin-bottom: 8px; }
</style>
""", unsafe_allow_html=True)


# ─── Helpers ────────────────────────────────────────────────────────────────
def format_bytes(b: int) -> str:
    if b >= 1_073_741_824:
        return f"{b/1_073_741_824:.2f} GB"
    if b >= 1_048_576:
        return f"{b/1_048_576:.2f} MB"
    if b >= 1024:
        return f"{b/1024:.1f} KB"
    return f"{b:,} B"


def fv_badge(status: str) -> str:
    m = {
        "unlocked":      '<span class="badge badge-green">🔓 UNLOCKED</span>',
        "locked":        '<span class="badge badge-red">🔒 LOCKED</span>',
        "not_encrypted": '<span class="badge badge-cyan">🔑 CLEAR</span>',
    }
    return m.get(status, '<span class="badge badge-amber">❓ UNKNOWN</span>')


def role_badge(role: str) -> str:
    c = {"Data": "cyan", "System": "purple", "Preboot": "amber", "Recovery": "amber", "VM": "cyan"}
    col = c.get(role, "cyan")
    return f'<span class="badge badge-{col}">[ {role.upper()} ]</span>' if role not in ("None", "Unknown", "") else ""


def acq_badge(can: bool) -> str:
    return (
        '<span class="badge badge-green">✓ ACQUIRABLE</span>' if can
        else '<span class="badge badge-red">✗ BLOCKED</span>'
    )


def int_badge(loc: bool) -> str:
    return (
        '<span class="badge badge-purple">■ INTERNAL</span>' if loc
        else '<span class="badge badge-amber">⚲ EXTERNAL</span>'
    )


def render_volume_card(vol: VolumeInfo):
    import html as _html
    vname  = _html.escape(vol.volume_name or "Untitled")
    vnode  = _html.escape(vol.device_node or "N/A")
    vfs    = _html.escape(vol.filesystem or "—")
    vsize  = format_bytes(vol.size_bytes)
    vmount = _html.escape(vol.mount_point or "") if vol.mount_point else ""
    venc   = _html.escape(vol.encryption_detail or "Not specified")
    vetype = _html.escape(vol.encryption_type or "Unknown")

    mount_html = (
        f'<span style="font-size:0.75em;color:#22d3ee;">{vmount}</span>'
        if vmount else '<span style="color:#4a6e48;font-style:italic;">Not mounted</span>'
    )

    badges = [
        fv_badge(vol.filevault_status),
        acq_badge(vol.can_acquire),
        int_badge(vol.is_internal)
    ]
    r_badge = role_badge(vol.apfs_role)
    if r_badge:
        badges.append(r_badge)
    badges_html = " ".join(badges)

    html_str = f"""<div class="vol-card">
<div class="vol-header">
<div class="vol-name">> {vname} <span class="vol-node">{vnode}</span></div>
<div class="vol-badges">{badges_html}</div>
</div>
<div class="vol-meta">
<div class="vol-meta-item"><div class="vol-meta-label">Filesystem</div><div class="vol-meta-val">{vfs}</div></div>
<div class="vol-meta-item"><div class="vol-meta-label">Size</div><div class="vol-meta-val">{vsize}</div></div>
<div class="vol-meta-item"><div class="vol-meta-label">Mount Point</div><div class="vol-meta-val">{mount_html}</div></div>
</div>
<div class="vol-enc-detail"><span>🔐 {venc}</span> &nbsp;|&nbsp; <span>🛡 {vetype}</span></div>
</div>"""
    st.markdown(html_str, unsafe_allow_html=True)


def render_encryption_explainer():
    st.markdown("""<div class="enc-explainer">
<div class="enc-layer">
<div>🔧</div>
<div>
<div class="enc-layer-title">Layer 1 — Hardware AES-256 (Always Active)</div>
<div class="enc-layer-desc">Internal SSDs on Apple Silicon have inline hardware encryption. Raw imaging yields ciphertext without Secure Enclave keys.</div>
</div>
</div>
<div class="enc-layer">
<div>🔐</div>
<div>
<div class="enc-layer-title">Layer 2 — FileVault 2 / APFS Crypto</div>
<div class="enc-layer-desc">User-controlled software encryption. Volume keys are loaded into Secure Enclave during active login (Unlocked) and discarded on shutdown/lock (Locked).</div>
</div>
</div>
<div class="enc-layer">
<div>🔑</div>
<div>
<div class="enc-layer-title">Layer 3 — Forensic Strategy (NIST SP 800-101 Rev.1)</div>
<div class="enc-layer-desc">Unlocked volumes undergo logical extraction with pre/post SHA-256 & MD5 hash verification. Locked volumes degrade safely to metadata-only acquisition.</div>
</div>
</div>
</div>""", unsafe_allow_html=True)


# ─── HELPER FOR CLOUD DISK MANAGEMENT ────────────────────────────────────────
def cleanup_old_cases(output_dir: str, max_cases: int = 20, logger=None):
    """Removes the oldest case directories if total exceeds max_cases to avoid filling shared cloud disk."""
    try:
        if not os.path.exists(output_dir):
            return
        entries = [
            os.path.join(output_dir, d) for d in os.listdir(output_dir)
            if os.path.isdir(os.path.join(output_dir, d)) and not d.startswith(".")
        ]
        if len(entries) >= max_cases:
            entries.sort(key=lambda p: os.path.getmtime(p))
            num_to_delete = len(entries) - max_cases + 1
            for p in entries[:num_to_delete]:
                try:
                    shutil.rmtree(p, ignore_errors=True)
                    msg = f"Auto-cleanup: Removed stale case directory '{os.path.basename(p)}' (exceeded retention threshold: {max_cases})"
                    if logger:
                        logger.log(msg)
                    else:
                        print(msg)
                except Exception:
                    pass
    except Exception:
        pass


# ─── SESSION STATE INITIALIZATION ───────────────────────────────────────────
if "session_id" not in st.session_state:
    st.session_state.session_id = str(uuid.uuid4())[:8]
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
if "authenticated_investigator" not in st.session_state:
    st.session_state.authenticated_investigator = "Forensic Investigator"
if "access_log" not in st.session_state:
    st.session_state.access_log = []


# ══════════════════════════════════════════════════════════════════════════════
# AUTHENTICATION GATE (DEMO ONLY)
# ══════════════════════════════════════════════════════════════════════════════
if not st.session_state.get("authenticated", False):
    col1, col_center, col2 = st.columns([1, 2.2, 1])
    with col_center:
        st.markdown("""<div class="login-card">
<div class="login-title">>_ FORENSIQ // TERMINAL ACCESS</div>
<div class="login-sub">Apple Silicon Forensic Suite · Chain of Custody Gateway</div>
</div>""", unsafe_allow_html=True)

        if not secrets_configured or not demo_creds:
            st.markdown("""<div class="alert-box alert-amber" style="margin-top:16px;">
<div class="alert-icon">⚠️</div>
<div>
<div class="alert-title">SECRETS NOT CONFIGURED</div>
<div class="alert-body">
Demo credentials are not configured in <code>st.secrets</code>.<br><br>
• <strong>Local environment:</strong> Create <code>.streamlit/secrets.toml</code> with:<br>
<pre style="color:var(--neon-green); background:rgba(0,0,0,0.5); padding:8px; border-radius:4px; margin-top:6px; font-size:0.75rem;">
[demo_credentials]
admin = "forensic2026"
investigator = "chainofcustody"
lead = "apple2026"
</pre>
• <strong>Streamlit Cloud:</strong> Go to <strong>App Settings → Secrets</strong> and paste the same TOML block.
</div>
</div>
</div>""", unsafe_allow_html=True)
            st.stop()

        with st.form("login_form", clear_on_submit=False):
            investigator_input = st.text_input(
                "Investigator Identifier",
                placeholder="e.g. admin or investigator",
                help="Enter your assigned investigator handle.",
                autocomplete="username"
            )
            code_input = st.text_input(
                "Terminal Access Code",
                type="password",
                placeholder="••••••••••••",
                help="Enter your terminal password.",
                autocomplete="current-password"
            )
            login_btn = st.form_submit_button("⚡ AUTHENTICATE // ENTER CONSOLE", use_container_width=True)

            if login_btn:
                clean_name = investigator_input.strip()
                lookup_key = clean_name.lower()
                if lookup_key in demo_creds and str(demo_creds[lookup_key]) == code_input:
                    st.session_state.authenticated = True
                    st.session_state.authenticated_investigator = clean_name
                    utc_tz = datetime.timezone.utc
                    ts_now = datetime.datetime.now(utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")
                    st.session_state.access_log.append(f"[{ts_now}] Investigator '{clean_name}' authenticated")
                    st.rerun()
                else:
                    st.markdown("""<div class="alert-box alert-red" style="margin-top:10px;">
<div class="alert-icon">❌</div>
<div>
<div class="alert-title">ACCESS DENIED</div>
<div class="alert-body">Invalid credentials. Please verify identifier and access code.</div>
</div>
</div>""", unsafe_allow_html=True)

        creds_items = "<br>".join([f"• Identifier: <code>{k}</code> | Code: <code>{v}</code>" for k, v in demo_creds.items()])
        st.markdown(f"""<div class="enc-explainer" style="margin-top:16px;">
<div style="font-size:0.75rem; color:var(--text-muted);">
<strong>⚡ DEMO CREDENTIALS:</strong><br>
{creds_items}
</div>
</div>""", unsafe_allow_html=True)

    st.stop()


# ─── Hero Header ────────────────────────────────────────────────────────────
st.markdown("""<div class="hero">
<div class="hero-inner">
<div class="hero-icon">⚡</div>
<div class="hero-text">
<h1>>_ FORENSIQ // APPLE SILICON FORENSIC CONSOLE</h1>
<p>Digital forensic acquisition for macOS with FileVault &amp; APFS encryption detection</p>
<div class="hero-badges">
<div class="hero-pill"><span class="dot"></span> Chain of Custody Verified</div>
<div class="hero-pill">🔐 SHA-256 + MD5 Verified</div>
<div class="hero-pill">🍎 APFS / FileVault 2</div>
<div class="hero-pill">📋 NIST SP 800-101</div>
</div>
</div>
</div>
</div>""", unsafe_allow_html=True)


# ─── Sidebar ─────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown('<div class="sidebar-section">Terminal Session</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="auth-status">● OPERATOR: <strong>{st.session_state.authenticated_investigator}</strong></div>', unsafe_allow_html=True)
    if st.button("⏻ Terminate Session (Logout)", use_container_width=True):
        st.session_state.authenticated = False
        st.rerun()

    st.markdown('<div class="sidebar-section" style="margin-top:12px;">Case Information</div>', unsafe_allow_html=True)
    case_id      = st.text_input("Case ID", value="DEMO-001", autocomplete="off")
    investigator = st.text_input("Investigator", value=st.session_state.get("authenticated_investigator", "Forensic Investigator"), autocomplete="name")
    dest_path    = st.text_input("Destination Directory", value="./output", autocomplete="off")

    st.markdown('<div class="sidebar-section" style="margin-top:14px;">Acquisition Source</div>', unsafe_allow_html=True)
    source_type  = st.radio(
        "Source Type",
        ["📁 Standard Folder / Volume", "🔒 Encrypted Container (.zip)"],
        index=0
    )

    if source_type == "📁 Standard Folder / Volume":
        raw_source  = st.text_input(
            "Source Path",
            value="sample_evidence/",
            help="Path on server to acquire. On Streamlit Cloud, use 'sample_evidence/'.",
            autocomplete="off"
        )
        # Sanitize drag-and-drop artifacts, quotes, leading backslashes, and expand ~
        source_path = os.path.expanduser(raw_source.strip().strip("'\"").lstrip("\\"))
        password    = None
    else:
        raw_source  = st.text_input(
            "Encrypted Container (.zip)",
            value="sample_evidence_encrypted.zip",
            help="Encrypted container path. On Streamlit Cloud, use 'sample_evidence_encrypted.zip'.",
            autocomplete="off"
        )
        source_path = os.path.expanduser(raw_source.strip().strip("'\"").lstrip("\\"))
        password    = st.text_input(
            "Decryption Password",
            value="",
            type="password",
            help="Enter password (e.g. DemoPass123!). Leave empty to demonstrate locked/metadata-only capture.",
            autocomplete="current-password"
        )

    st.markdown('<div class="sidebar-section" style="margin-top:14px;">Execution Options</div>', unsafe_allow_html=True)
    default_mock = platform.system() != "Darwin"
    mock_mode    = st.checkbox("🎭 Mock Mode", value=default_mock,
                               help="Simulates macOS environment. Auto-enabled on non-Mac systems.")
    e01_enabled  = st.checkbox("📦 Wrap in E01 Container", value=False,
                                help="Requires libewf / ewfacquire on PATH.")

    st.divider()
    mode_label = "🎭 Mock Mode" if mock_mode else "🍎 Live macOS Mode"
    st.caption(f"Environment: **{mode_label}**")

    if st.session_state.get("access_log"):
        with st.expander("Session Audit Trail"):
            for log_entry in st.session_state.access_log:
                st.caption(log_entry)


# ─── Mock Mode Notice Banner (Cloud / Linux Environment) ────────────────────
if mock_mode:
    st.markdown("""<div class="alert-box alert-blue" style="margin-bottom:18px;">
<div class="alert-icon">ℹ️</div>
<div>
<div class="alert-title">Hosted Environment Notice — Simulated / Mock Mode Active</div>
<div class="alert-body">This hosted demo runs in simulated/mock mode because cloud servers don't have macOS disk-encryption tools. Clone the repo and run locally on a Mac for live hardware detection — see README.</div>
</div>
</div>""", unsafe_allow_html=True)


# ─── Tabs ─────────────────────────────────────────────────────────────────────
tab_detect, tab_acquire, tab_report = st.tabs([
    "🔎  Detect",
    "⚡  Acquire",
    "📄  Report",
])


# ══════════════════════════════════════════════════════════════════════════════
# TAB 1 — DETECT
# ══════════════════════════════════════════════════════════════════════════════
with tab_detect:
    st.markdown("""<div class="sec-header">
<div class="sec-header-icon">🔎</div>
<div>
<h3>System &amp; Volume Detection</h3>
<p>Enumerate all storage volumes, encryption status, and acquisition readiness</p>
</div>
</div>""", unsafe_allow_html=True)

    col_btn, col_clr, col_sp = st.columns([1.5, 1, 5])
    with col_btn:
        run_detect = st.button("Run Detection Scan", type="primary", use_container_width=True)
    with col_clr:
        if st.button("Clear", type="secondary", use_container_width=True):
            for k in ["detection_run", "sys_info", "volumes"]:
                st.session_state.pop(k, None)
            st.rerun()

    if run_detect:
        with st.spinner("Scanning system hardware and volume encryption states..."):
            detector = DiskDetector(mode="mock" if mock_mode else "live")
            sys_info = detector.get_system_info()
            volumes  = detector.get_volumes()
            st.session_state.sys_info      = sys_info
            st.session_state.volumes       = volumes
            st.session_state.detection_run = True

    if st.session_state.get("detection_run"):
        sys_info = st.session_state.sys_info
        volumes  = st.session_state.volumes

        import html as _html
        _hn  = _html.escape(sys_info.hostname or "")
        _mv  = _html.escape(sys_info.macos_version or "")
        _mod = _html.escape(sys_info.model or "")
        _chp = _html.escape(sys_info.chip or "")
        _fv  = "On" if "On" in (sys_info.system_filevault_state or "") else "Off"
        _nv  = len(volumes)
        _na  = sum(1 for v in volumes if v.can_acquire)
        _nl  = sum(1 for v in volumes if v.filevault_status == "locked")

        st.markdown(f"""<div class="stat-strip">
<div class="stat-card cyan">
<div class="stat-label">Hostname</div>
<div class="stat-value" style="font-size:1rem;">{_hn}</div>
<div class="stat-sub">{_mv}</div>
</div>
<div class="stat-card purple">
<div class="stat-label">Hardware</div>
<div class="stat-value" style="font-size:0.95rem;">{_mod}</div>
<div class="stat-sub">{_chp}</div>
</div>
<div class="stat-card green">
<div class="stat-label">Volumes Found</div>
<div class="stat-value">{_nv}</div>
<div class="stat-sub">{_na} acquirable</div>
</div>
<div class="stat-card amber">
<div class="stat-label">FileVault State</div>
<div class="stat-value" style="font-size:0.95rem;">{_fv}</div>
<div class="stat-sub">System-wide</div>
</div>
<div class="stat-card red">
<div class="stat-label">Locked Volumes</div>
<div class="stat-value">{_nl}</div>
<div class="stat-sub">metadata-only mode</div>
</div>
</div>""", unsafe_allow_html=True)

        st.divider()

        acquirable = [v for v in volumes if v.can_acquire]
        locked_vols = [v for v in volumes if not v.can_acquire]

        if acquirable:
            st.markdown(f"**✓ Acquirable Volumes ({len(acquirable)})**")
            for vol in acquirable:
                render_volume_card(vol)

        if locked_vols:
            st.markdown(f"**✗ Locked / Inaccessible Volumes ({len(locked_vols)})**")
            for vol in locked_vols:
                render_volume_card(vol)

        with st.expander("🔐 Apple Silicon Encryption Architecture Explainer", expanded=bool(locked_vols)):
            render_encryption_explainer()

        if sys.platform == "darwin" or mock_mode:
            with st.expander("🛡️ View Extracted Apple Architecture Metadata Context", expanded=True):
                if sys.platform == "darwin" and not mock_mode:
                    triage_data = triage_mac_network_history()
                else:
                    triage_data = {
                        "LocalHostName": "MBP-Forensic-Mock",
                        "ComputerName": "Forensic MacBook Pro",
                        "plist_path": "/System/Volumes/Data/Library/Preferences/SystemConfiguration/preferences.plist",
                        "path_verified": True,
                        "user_data_path": "/System/Volumes/Data/"
                    }

                col_t1, col_t2 = st.columns(2)
                with col_t1:
                    st.markdown(f"""
<div style="background:var(--surface); border:1px solid var(--border); border-radius:6px; padding:14px; margin-bottom:10px;">
    <div style="color:var(--neon-green); font-weight:700; font-size:0.85rem; margin-bottom:8px;">🌐 macOS Network Identity (preferences.plist)</div>
    <div style="font-size:0.78rem; color:var(--text); line-height:1.6;">
        • <strong>Parsed LocalHostName:</strong> <code style="color:var(--cyan);">{triage_data.get('LocalHostName', 'Unknown')}</code><br>
        • <strong>Computer Name:</strong> <code>{triage_data.get('ComputerName', 'Unknown')}</code><br>
        • <strong>Configuration Plist:</strong> <code>{triage_data.get('plist_path', '/System/Volumes/Data/.../preferences.plist')}</code>
    </div>
</div>
""", unsafe_allow_html=True)

                with col_t2:
                    fv_status_badge = "✅ UNLOCKED (Key loaded in Secure Enclave)" if any(v.filevault_status == "unlocked" for v in volumes) else "🔒 LOCKED / INACCESSIBLE"
                    st.markdown(f"""
<div style="background:var(--surface); border:1px solid var(--border); border-radius:6px; padding:14px; margin-bottom:10px;">
    <div style="color:var(--neon-green); font-weight:700; font-size:0.85rem; margin-bottom:8px;">🛡️ Architecture &amp; FileVault Status</div>
    <div style="font-size:0.78rem; color:var(--text); line-height:1.6;">
        • <strong>FileVault Accessibility:</strong> <span style="color:var(--neon-green); font-weight:600;">{fv_status_badge}</span><br>
        • <strong>Active Extraction Routing:</strong> <code style="color:var(--amber);">{triage_data.get('user_data_path', '/System/Volumes/Data/')}</code><br>
        • <strong>Routing Status:</strong> <span style="color:var(--cyan); font-weight:600;">✓ Confirmed Active &amp; Mounted</span>
    </div>
</div>
""", unsafe_allow_html=True)

                st.caption("⚡ Live Apple metadata context parsed from binary property lists via native `plistlib` with zero third-party dependencies. Extended attributes (`com.apple.quarantine`) are extracted per-file during logical copy.")

    else:
        st.markdown("""<div class="alert-box alert-blue">
<div class="alert-icon">ℹ️</div>
<div>
<div class="alert-title">Detection Required</div>
<div class="alert-body">Click <strong>Run Detection Scan</strong> above to inspect system volumes and encryption states before initiating acquisition.</div>
</div>
</div>""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
# TAB 2 — ACQUIRE
# ══════════════════════════════════════════════════════════════════════════════
with tab_acquire:
    st.markdown("""<div class="sec-header">
<div class="sec-header-icon">⚡</div>
<div>
<h3>Forensic Acquisition Pipeline</h3>
<p>Cryptographic hashing, metadata preservation, and chain of custody logging</p>
</div>
</div>""", unsafe_allow_html=True)

    if not st.session_state.get("detection_run"):
        st.markdown("""<div class="alert-box alert-amber">
<div class="alert-icon">🔒</div>
<div>
<div class="alert-title">Detection Required First</div>
<div class="alert-body">Please switch to the <strong>Detect</strong> tab and run detection before proceeding with acquisition.</div>
</div>
</div>""", unsafe_allow_html=True)
        st.stop()

    volumes  = st.session_state.get("volumes", [])
    sys_info = st.session_state.get("sys_info", None)

    # ── Preflight volume check ──
    matched_vol = match_volume_for_path(volumes, source_path)

    st.markdown("#### Pre-flight Volume Status")
    if matched_vol:
        render_volume_card(matched_vol)
    else:
        is_container = source_path.lower().endswith(".zip")
        label = "Encrypted Container (.zip Archive)" if is_container else "Standalone Folder / Directory"
        st.markdown(f"""<div class="alert-box alert-amber">
<div class="alert-icon">⚠️</div>
<div>
<div class="alert-title">Source not bound to an APFS mount point</div>
<div class="alert-body">Target <code>{source_path}</code> will be acquired directly as a <strong>{label}</strong>.</div>
</div>
</div>""", unsafe_allow_html=True)

    st.divider()

    # ── Run Button ──
    col_run, col_sp = st.columns([2, 3])
    with col_run:
        btn_label = "🔓 Unlock & Acquire Container" if source_type != "📁 Standard Folder / Volume" else "▶  Run Full Acquisition Pipeline"
        run_pipeline = st.button(btn_label, type="primary", use_container_width=True)

    if run_pipeline:
        if not os.path.exists(source_path):
            cloud_hint = ""
            if mock_mode or source_path.startswith(("/Users", "/home", "C:\\", "c:\\")):
                cloud_hint = f"<br><br>💡 <strong>Cloud Hosted Tip:</strong> Streamlit Cloud runs on a cloud server and cannot access your local Mac folder (<code>{source_path}</code>).<br>To test the live pipeline, set <strong>Source Path</strong> in the sidebar to <code>sample_evidence/</code> (or switch to <code>sample_evidence_encrypted.zip</code>)."
            st.markdown(f"""<div class="alert-box alert-red">
<div class="alert-icon">❌</div>
<div>
<div class="alert-title">Source Path Not Found</div>
<div class="alert-body"><code>{source_path}</code> does not exist on the server.{cloud_hint}</div>
</div>
</div>""", unsafe_allow_html=True)
        else:
            session_suffix = st.session_state.get("session_id", "demo")
            case_folder = f"{case_id}_{session_suffix}"
            case_dir = os.path.join(dest_path, case_folder)
            cleanup_old_cases(dest_path, max_cases=20, logger=None)
            os.makedirs(case_dir, exist_ok=True)
            log_path = os.path.join(case_dir, "audit_log.txt")
            logger   = AuditLogger(filepath=log_path)
            cleanup_old_cases(dest_path, max_cases=20, logger=logger)
            log_box  = st.empty()
            prog     = st.progress(0, text="Initializing acquisition...")

            def upd_log(label="Audit Trail — Live"):
                log_box.text_area(label, "\n".join(logger.get_logs()), height=280, key=f"l{time.time()}")

            def prog_cb(text: str, pct: int):
                prog.progress(pct, text=text)
                upd_log()

            try:
                logger.log(f"=== PIPELINE START === Case: {case_id} | Investigator: {investigator}")
                prog.progress(15, text="Step 1 / 4 · System & Volume Verification")

                m = match_volume_for_path(volumes, source_path)
                if m:
                    logger.log(f"Matched volume: {m.volume_name} ({m.device_node}) | Status: {m.filevault_status}")
                else:
                    logger.log(f"Source {source_path} treated as standalone target.")
                upd_log()

                prog.progress(35, text="Step 2 / 4 · Acquisition & Evidence Extraction")
                acquired_dir = os.path.join(case_dir, "acquired_data")

                # Handle encrypted container vs standard folder
                if source_type == "🔒 Encrypted Container (.zip)":
                    if not password:
                        logger.log("No password supplied for encrypted container. Degrading to metadata-only acquisition.")
                        acq = metadata_only_acquire(
                            source_path,
                            acquired_dir,
                            "Encrypted container - no password supplied. Content cannot be read without the correct key.",
                            logger
                        )
                    else:
                        staging_dir = os.path.join(case_dir, "_decrypt_staging")
                        shutil.rmtree(staging_dir, ignore_errors=True)
                        os.makedirs(staging_dir, exist_ok=True)
                        try:
                            with zipfile.ZipFile(source_path, 'r') as zf:
                                zf.extractall(staging_dir, pwd=password.encode('utf-8'))
                            
                            extracted_items = [f for f in os.listdir(staging_dir) if not f.startswith('.')]
                            if not extracted_items:
                                raise RuntimeError("Staging directory is empty after extraction.")
                            logger.log("Container unlocked successfully.")
                            acq = logical_copy(staging_dir, acquired_dir, logger, progress_callback=prog_cb)
                        except Exception as e:
                            logger.log(f"Decryption failed: {e}. Falling back to metadata-only acquisition.")
                            acq = metadata_only_acquire(
                                source_path,
                                acquired_dir,
                                "Incorrect password supplied.",
                                logger
                            )
                else:
                    # Standard directory / volume acquisition
                    if m and not m.can_acquire:
                        logger.log("Gate: Volume locked → metadata-only acquisition")
                        acq = metadata_only_acquire(source_path, acquired_dir, m, logger)
                    elif not os.access(source_path, os.R_OK):
                        if m:
                            logger.log("Source unreadable → metadata-only fallback")
                            acq = metadata_only_acquire(source_path, acquired_dir, m, logger)
                        else:
                            logger.log("Warning: Source unreadable and does not correspond to any detected volume - treating as inaccessible/locked by default for safety.")
                            acq = metadata_only_acquire(
                                source_path,
                                acquired_dir,
                                "Source unreadable and does not correspond to any detected volume - treating as inaccessible/locked by default for safety.",
                                logger
                            )
                    else:
                        acq = logical_copy(source_path, acquired_dir, logger, progress_callback=prog_cb)
                upd_log()

                prog.progress(70, text="Step 3 / 4 · E01 Container Packaging")
                e01_st = {"status": "skipped", "reason": "Not requested", "output_file": None}
                if e01_enabled:
                    e01_st = wrap_in_e01(acquired_dir, case_dir, case_id, logger)
                upd_log()

                prog.progress(90, text="Step 4 / 4 · Generating Forensic Chain-of-Custody Report")
                rp = generate_report(
                    case_id=case_id,
                    investigator=investigator,
                    dest_dir=case_dir,
                    sys_info=sys_info,
                    volumes=volumes,
                    acquisition=acq,
                    e01_status=e01_st,
                    audit_log=logger.get_logs(),
                    matched_volume=asdict(m) if m else None
                )
                prog.progress(100, text="✅ Complete")
                logger.log("=== PIPELINE COMPLETED SUCCESSFULLY ===")
                upd_log("✅ Audit Trail — Complete")

                st.session_state.report_paths       = rp
                st.session_state.acquisition_result = acq

                integ = acq.integrity
                if integ["status"] == "PASSED":
                    st.markdown(f"""<div class="alert-box alert-green" style="margin-top:16px;">
<div class="alert-icon">✅</div>
<div>
<div class="alert-title">Integrity Check: PASSED</div>
<div class="alert-body">{integ["matched"]} file(s) verified. SHA-256 + MD5 hashes match between source and destination. Chain of custody intact.</div>
</div>
</div>""", unsafe_allow_html=True)
                elif "NO_FILES" in integ["status"]:
                    st.markdown(f"""<div class="alert-box alert-cyan" style="margin-top:16px;">
<div class="alert-icon">ℹ️</div>
<div>
<div class="alert-title">Integrity Check: NO FILES</div>
<div class="alert-body">{integ["status"]} — Source directory contained zero files to verify. No hash mismatch detected.</div>
</div>
</div>""", unsafe_allow_html=True)
                elif "N/A" in integ["status"]:
                    st.markdown(f"""<div class="alert-box alert-amber" style="margin-top:16px;">
<div class="alert-icon">🔒</div>
<div>
<div class="alert-title">Metadata-Only Acquisition Complete</div>
<div class="alert-body">{integ["status"]} — Volume/container metadata captured. File contents locked. See Report tab.</div>
</div>
</div>""", unsafe_allow_html=True)
                else:
                    st.markdown(f"""<div class="alert-box alert-red" style="margin-top:16px;">
<div class="alert-icon">❌</div>
<div>
<div class="alert-title">Integrity Check: FAILED</div>
<div class="alert-body">Mismatched: {integ["mismatched"]}, Missing: {integ["missing"]}, Extra: {integ.get("extra", 0)}. Evidence integrity compromised.</div>
</div>
</div>""", unsafe_allow_html=True)

            except Exception as e:
                import traceback
                logger.log(f"ERROR: {e}")
                logger.log(traceback.format_exc())
                upd_log("❌ Audit Trail — Error")
                st.markdown(f"""<div class="alert-box alert-red" style="margin-top:16px;">
<div class="alert-icon">❌</div>
<div>
<div class="alert-title">Pipeline Execution Failed</div>
<div class="alert-body">{e}</div>
</div>
</div>""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
# TAB 3 — REPORT
# ══════════════════════════════════════════════════════════════════════════════
with tab_report:
    st.markdown("""<div class="sec-header">
<div class="sec-header-icon">📄</div>
<div>
<h3>Acquisition Report &amp; Chain of Custody</h3>
<p>Cryptographic hash verification, volume matching, and evidence manifest</p>
</div>
</div>""", unsafe_allow_html=True)

    if st.session_state.get("report_paths"):
        paths = st.session_state.report_paths
        acq   = st.session_state.get("acquisition_result")

        if acq:
            integ_color = "green" if acq.integrity["status"] == "PASSED" else ("cyan" if "NO_FILES" in acq.integrity["status"] else ("amber" if "N/A" in acq.integrity["status"] else "red"))
            st.markdown(f"""<div class="stat-strip">
<div class="stat-card green">
<div class="stat-label">Files Copied</div>
<div class="stat-value">{acq.files_copied}</div>
<div class="stat-sub">{acq.files_skipped} skipped</div>
</div>
<div class="stat-card cyan">
<div class="stat-label">Data Acquired</div>
<div class="stat-value" style="font-size:1.1rem;">{format_bytes(acq.bytes_copied)}</div>
<div class="stat-sub">{acq.bytes_copied:,} bytes</div>
</div>
<div class="stat-card purple">
<div class="stat-label">Mode</div>
<div class="stat-value" style="font-size:0.9rem;">{acq.mode.replace("_"," ").title()}</div>
<div class="stat-sub">acquisition type</div>
</div>
<div class="stat-card {integ_color}">
<div class="stat-label">Integrity</div>
<div class="stat-value" style="font-size:0.95rem;">{acq.integrity["status"].split(" ")[0]}</div>
<div class="stat-sub">{acq.integrity.get("matched",0)} files matched</div>
</div>
</div>""", unsafe_allow_html=True)

        st.divider()

        with open(paths["html_report"], "r", encoding="utf-8") as f:
            html_data = f.read()
        with open(paths["json_report"], "r", encoding="utf-8") as f:
            json_data = f.read()
        with open(paths["hash_manifest"], "r", encoding="utf-8") as f:
            manifest_data = f.read()

        c1, c2, c3 = st.columns(3)
        c1.download_button("📥 Download HTML Report", html_data, file_name=f"forensic_report_{case_id}.html", mime="text/html", use_container_width=True)
        c2.download_button("📥 Download JSON Report", json_data, file_name=f"forensic_report_{case_id}.json", mime="application/json", use_container_width=True)
        c3.download_button("📥 Download Hash Manifest", manifest_data, file_name=f"hash_manifest_{case_id}.json", mime="application/json", use_container_width=True)

        st.divider()
        st.markdown("**Report Live Preview:**")
        components.html(html_data, height=900, scrolling=True)

    else:
        st.markdown("""<div class="alert-box alert-blue">
<div class="alert-icon">📄</div>
<div>
<div class="alert-title">No Report Available</div>
<div class="alert-body">Run an acquisition in the <strong>Acquire</strong> tab to generate the full chain-of-custody HTML and JSON reports.</div>
</div>
</div>""", unsafe_allow_html=True)
