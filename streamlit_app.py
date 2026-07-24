"""
Agentic SOC Assistant — Streamlit Chat Interface
Communicates with the FastAPI backend at http://localhost:8000
"""

import streamlit as st
import requests
import json
import uuid
import pandas as pd
from datetime import datetime
from fpdf import FPDF

# ── Configuration ──────────────────────────────────────────────────
API_BASE = "http://localhost:8000/api/v1"

st.set_page_config(
    page_title="Agentic SOC Assistant",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ─────────────────────────────────────────────────────
st.markdown("""
<style>
    /* Dark-SOC theming */
    .stApp { background-color: #0f172a; }
    
    /* Badge pills */
    .tool-badge {
        display: inline-block;
        background: rgba(16, 185, 129, 0.15);
        color: #10b981;
        padding: 2px 10px;
        border-radius: 12px;
        font-size: 0.75rem;
        font-family: 'JetBrains Mono', monospace;
        margin-right: 6px;
    }
    .mitre-badge {
        display: inline-block;
        background: rgba(239, 68, 68, 0.12);
        color: #fca5a5;
        border: 1px solid rgba(239, 68, 68, 0.3);
        padding: 3px 10px;
        border-radius: 6px;
        font-size: 0.78rem;
        margin: 3px 4px 3px 0;
    }
    .mitre-id {
        font-weight: 700;
        color: #ef4444;
        font-family: 'JetBrains Mono', monospace;
    }
    .status-rejected {
        border-left: 4px solid #ef4444;
        padding-left: 12px;
    }
    .status-success {
        border-left: 4px solid #10b981;
        padding-left: 12px;
    }
    /* Suggestion chip cards */
    .suggestion-chip {
        background: #1e293b;
        border: 1px solid #334155;
        border-radius: 10px;
        padding: 14px;
        cursor: pointer;
        transition: all 0.2s;
        color: #94a3b8;
        font-size: 0.9rem;
    }
    .suggestion-chip:hover {
        border-color: #3b82f6;
        color: #f8fafc;
        background: #334155;
    }
</style>
""", unsafe_allow_html=True)


# ── Session State Init ─────────────────────────────────────────────
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
if "token" not in st.session_state:
    st.session_state.token = None
if "username" not in st.session_state:
    st.session_state.username = None
if "conversation_id" not in st.session_state:
    st.session_state.conversation_id = f"conv_{uuid.uuid4().hex[:12]}"
if "messages" not in st.session_state:
    st.session_state.messages = []
if "last_response" not in st.session_state:
    st.session_state.last_response = None


# ── Helper Functions ───────────────────────────────────────────────
def api_headers():
    return {
        "Authorization": f"Bearer {st.session_state.token}",
        "Content-Type": "application/json",
    }


def do_login(username: str, password: str) -> bool:
    """Authenticate against the FastAPI backend."""
    try:
        resp = requests.post(
            f"{API_BASE}/auth/login",
            json={"username": username, "password": password},
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            st.session_state.token = data["access_token"]
            st.session_state.username = username
            st.session_state.authenticated = True
            return True
        return False
    except requests.exceptions.ConnectionError:
        st.error("Cannot connect to FastAPI backend. Make sure `uvicorn app.main:app` is running on port 8000.")
        return False


def do_register(username: str, password: str) -> bool:
    try:
        resp = requests.post(
            f"{API_BASE}/auth/register",
            json={"username": username, "password": password},
            timeout=10,
        )
        if resp.status_code == 200:
            return do_login(username, password)
        else:
            detail = resp.json().get("detail", {})
            msg = detail.get("message", str(detail)) if isinstance(detail, dict) else str(detail)
            st.error(f"Registration failed: {msg}")
            return False
    except requests.exceptions.ConnectionError:
        st.error("Cannot connect to FastAPI backend.")
        return False


def send_query(query: str) -> dict | None:
    """Send a chat query to the backend and return the response dict."""
    try:
        resp = requests.post(
            f"{API_BASE}/chat",
            json={
                "query": query,
                "conversation_id": st.session_state.conversation_id,
            },
            headers=api_headers(),
            timeout=90,
        )
        if resp.status_code == 401:
            st.session_state.authenticated = False
            st.warning("Session expired. Please log in again.")
            st.rerun()
        return resp.json()
    except requests.exceptions.ConnectionError:
        st.error("Lost connection to the API backend.")
        return None


def render_response(resp: dict):
    """Render a structured bot response inside the chat."""
    status = resp.get("status", "success")
    css_class = "status-rejected" if status == "rejected" else "status-success"

    # Summary
    summary = resp.get("summary", "")

    st.markdown(
        f'<div class="{css_class}">'
        f'<p>{summary}</p>'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Limitations
    limitations = resp.get("limitations", [])
    if limitations:
        with st.expander("⚠️ Limitations", expanded=False):
            for lim in limitations:
                st.warning(lim)

    # MITRE mapping
    mitre = resp.get("mitre_mapping")
    if mitre and mitre.get("ttps"):
        with st.expander("🛡️ MITRE ATT&CK Techniques", expanded=True):
            tags_html = ""
            for ttp in mitre["ttps"]:
                tags_html += (
                    f'<span class="mitre-badge">'
                    f'<span class="mitre-id">{ttp.get("id","")}</span> '
                    f'{ttp.get("name","")}'
                    f'</span>'
                )
            st.markdown(tags_html, unsafe_allow_html=True)

    # Data table
    data = resp.get("data")
    if data and isinstance(data, list) and len(data) > 0:
        df = pd.DataFrame(data)
        # Drop internal columns
        for col in ["_table"]:
            if col in df.columns:
                df = df.drop(columns=[col])
        st.dataframe(df, use_container_width=True, hide_index=True)

        # Store for export
        st.session_state.last_response = resp


def export_data(fmt: str):
    """Export the last response data as JSON or CSV download."""
    resp = st.session_state.last_response
    if not resp or not resp.get("data"):
        st.warning("No data to export.")
        return

    if fmt == "json":
        report = {
            "exported_at": datetime.now().isoformat(),
            "query_summary": resp.get("summary", ""),
            "intent": resp.get("intent", ""),
            "tools_used": resp.get("tools_used", []),
            "mitre_mapping": resp.get("mitre_mapping"),
            "data": resp.get("data", []),
        }
        st.download_button(
            "⬇ Download JSON",
            data=json.dumps(report, indent=2, default=str),
            file_name=f"soc_report_{datetime.now():%Y%m%d_%H%M%S}.json",
            mime="application/json",
        )
    elif fmt == "csv":
        df = pd.DataFrame(resp["data"])
        csv_bytes = df.to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇ Download CSV",
            data=csv_bytes,
            file_name=f"soc_report_{datetime.now():%Y%m%d_%H%M%S}.csv",
            mime="text/csv",
        )
    elif fmt == "pdf":
        pdf = FPDF()
        pdf.add_page()
        
        pdf.set_font("helvetica", style="B", size=16)
        pdf.cell(0, 10, "SOC Assistant Report", new_x="LMARGIN", new_y="NEXT", align="C")
        
        pdf.set_font("helvetica", size=10)
        pdf.cell(0, 10, f"Exported At: {datetime.now().isoformat()}", new_x="LMARGIN", new_y="NEXT")
        pdf.cell(0, 10, f"Intent: {resp.get('intent', '')}", new_x="LMARGIN", new_y="NEXT")
        
        pdf.set_font("helvetica", style="B", size=12)
        pdf.cell(0, 10, "Summary:", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("helvetica", size=10)
        
        safe_summary = resp.get("summary", "").encode("latin-1", "replace").decode("latin-1")
        pdf.write(6, safe_summary)
        pdf.ln(10)
        
        pdf.set_font("helvetica", style="B", size=12)
        pdf.cell(0, 10, "Data Export:", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("courier", size=8)
        
        data = resp.get("data", [])
        if data:
            safe_data = json.dumps(data, indent=2, default=str).encode("latin-1", "replace").decode("latin-1")
            pdf.write(4, safe_data)
            
        pdf_bytes = bytes(pdf.output())
        st.download_button(
            "⬇ Download PDF",
            data=pdf_bytes,
            file_name=f"soc_report_{datetime.now():%Y%m%d_%H%M%S}.pdf",
            mime="application/pdf",
        )


# ══════════════════════════════════════════════════════════════════
#  LOGIN / REGISTER SCREEN
# ══════════════════════════════════════════════════════════════════
if not st.session_state.authenticated:
    st.markdown("# 🛡️ Agentic SOC Assistant")
    st.caption("Sign in to your SOC dashboard")

    tab_login, tab_register = st.tabs(["Sign In", "Register"])

    with tab_login:
        with st.form("login_form"):
            user = st.text_input("Username", placeholder="admin")
            pwd = st.text_input("Password", type="password", placeholder="••••••••")
            submit = st.form_submit_button("Sign In", use_container_width=True)
            if submit:
                if do_login(user, pwd):
                    st.rerun()
                else:
                    st.error("Invalid username or password.")

    with tab_register:
        with st.form("register_form"):
            reg_user = st.text_input("Username", placeholder="new_user", key="reg_u")
            reg_pwd = st.text_input("Password (min 8 chars)", type="password", key="reg_p")
            reg_submit = st.form_submit_button("Register & Sign In", use_container_width=True)
            if reg_submit:
                if len(reg_pwd) < 8:
                    st.error("Password must be at least 8 characters.")
                elif do_register(reg_user, reg_pwd):
                    st.rerun()

    st.stop()


# ══════════════════════════════════════════════════════════════════
#  SIDEBAR
# ══════════════════════════════════════════════════════════════════
with st.sidebar:
    st.markdown(f"### 🛡️ SOC Assistant")
    st.caption(f"Signed in as **{st.session_state.username}**")
    st.divider()

    # Export buttons
    st.markdown("**Export last result**")
    col1, col2, col3 = st.columns(3)
    with col1:
        if st.button("📄 JSON", use_container_width=True):
            export_data("json")
    with col2:
        if st.button("📊 CSV", use_container_width=True):
            export_data("csv")
    with col3:
        if st.button("📑 PDF", use_container_width=True):
            export_data("pdf")

    st.divider()

    # New conversation
    if st.button("🔄 New Conversation", use_container_width=True):
        st.session_state.conversation_id = f"conv_{uuid.uuid4().hex[:12]}"
        st.session_state.messages = []
        st.session_state.last_response = None
        st.rerun()

    # Query history
    st.markdown("**Recent Queries**")
    for msg in reversed(st.session_state.messages):
        if msg["role"] == "user":
            st.caption(f"• {msg['content'][:60]}")

    st.divider()
    if st.button("🚪 Logout", use_container_width=True):
        for key in ["authenticated", "token", "username", "messages", "last_response"]:
            st.session_state[key] = None if key != "messages" else []
        st.session_state.authenticated = False
        st.rerun()


# ══════════════════════════════════════════════════════════════════
#  MAIN CHAT AREA
# ══════════════════════════════════════════════════════════════════
st.markdown("## 🛡️ SOC Investigation Chat")

# Show previous messages
for msg in st.session_state.messages:
    with st.chat_message(msg["role"], avatar="🧑‍💻" if msg["role"] == "user" else "🛡️"):
        if msg["role"] == "user":
            st.markdown(msg["content"])
        else:
            render_response(msg["response"])

# Welcome suggestions (only when no messages)
if not st.session_state.messages:
    st.markdown("#### How can I help you investigate today?")
    suggestions = [
        "Show me the top 5 attackers from all logs",
        "Get protocol summary",
        "Show MITRE techniques for SSH attacks",
        "Search binaries for suspicious domains",
    ]
    cols = st.columns(2)
    for i, suggestion in enumerate(suggestions):
        with cols[i % 2]:
            if st.button(suggestion, key=f"sug_{i}", use_container_width=True):
                st.session_state.messages.append({"role": "user", "content": suggestion})
                with st.spinner("🔍 Analyzing..."):
                    resp = send_query(suggestion)
                if resp:
                    st.session_state.messages.append({"role": "assistant", "content": "", "response": resp})
                st.rerun()

# Chat input
if prompt := st.chat_input("Ask the SOC Assistant..."):
    # Add user message
    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user", avatar="🧑‍💻"):
        st.markdown(prompt)

    # Get response
    with st.chat_message("assistant", avatar="🛡️"):
        with st.spinner("🔍 Analyzing..."):
            resp = send_query(prompt)
        if resp:
            st.session_state.messages.append({"role": "assistant", "content": "", "response": resp})
            render_response(resp)
        else:
            st.error("Failed to get a response from the backend.")
