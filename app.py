
import streamlit as st
import sqlite3
import json
import os
from datetime import datetime

from modules.phishing_detector import PhishingDetector
from modules.ip_checker import IPChecker
from modules.hash_analyzer import FileHashAnalyzer
from modules.log_analyzer import SecurityLogAnalyzer


# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="CyberGuard | Security Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ---------------- DATABASE SETUP ----------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_DIR = os.path.join(BASE_DIR, "database")
DB_PATH = os.path.join(DB_DIR, "cyberguard.db")

os.makedirs(DB_DIR, exist_ok=True)


def get_connection():
    return sqlite3.connect(DB_PATH)


def initialize_database():

    conn = get_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            module TEXT NOT NULL,
            title TEXT NOT NULL,
            details TEXT NOT NULL,
            scan_time TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def save_history(module, title, details):

    conn = get_connection()

    scan_time = datetime.now().strftime("%d-%m-%Y %I:%M:%S %p")

    conn.execute(
        """
        INSERT INTO scan_history
        (module, title, details, scan_time)
        VALUES (?, ?, ?, ?)
        """,
        (module, title, json.dumps(details), scan_time)
    )

    # Keep only latest 3 records for this module
    conn.execute(
        """
        DELETE FROM scan_history
        WHERE module = ?
        AND id NOT IN (
            SELECT id
            FROM scan_history
            WHERE module = ?
            ORDER BY id DESC
            LIMIT 3
        )
        """,
        (module, module)
    )

    conn.commit()
    conn.close()


def get_history(module):

    conn = get_connection()

    rows = conn.execute(
        """
        SELECT id, title, details, scan_time
        FROM scan_history
        WHERE module = ?
        ORDER BY id DESC
        LIMIT 3
        """,
        (module,)
    ).fetchall()

    conn.close()

    return rows


# ---------------- DELETE HISTORY ----------------

def delete_history(record_id):

    conn = get_connection()

    conn.execute(
        "DELETE FROM scan_history WHERE id = ?",
        (record_id,)
    )

    conn.commit()
    conn.close()


def clear_module_history(module):

    conn = get_connection()

    conn.execute(
        "DELETE FROM scan_history WHERE module = ?",
        (module,)
    )

    conn.commit()
    conn.close()


# ---------------- SHOW HISTORY ----------------

def show_history(module):

    st.subheader("🕘 Last 3 Scan History")

    history = get_history(module)

    if not history:

        st.info("No scan history available yet.")
        return

    for index, row in enumerate(history, start=1):

        record_id, title, details, scan_time = row

        details = json.loads(details)

        col1, col2 = st.columns([5, 1])

        with col1:

            st.markdown(f"**#{index} | {title}**")
            st.caption(scan_time)

        with col2:

            if st.button(
                "🗑️ Delete",
                key=f"delete_{module}_{record_id}"
            ):

                st.session_state[
                    f"confirm_delete_{module}_{record_id}"
                ] = True

        # Individual delete confirmation

        if st.session_state.get(
            f"confirm_delete_{module}_{record_id}",
            False
        ):

            st.warning(f"Delete history record: {title}?")

            yes_col, no_col = st.columns(2)

            with yes_col:

                if st.button(
                    "Yes, Delete",
                    key=f"yes_delete_{module}_{record_id}"
                ):

                    delete_history(record_id)

                    st.session_state[
                        f"confirm_delete_{module}_{record_id}"
                    ] = False

                    st.rerun()

            with no_col:

                if st.button(
                    "Cancel",
                    key=f"cancel_delete_{module}_{record_id}"
                ):

                    st.session_state[
                        f"confirm_delete_{module}_{record_id}"
                    ] = False

                    st.rerun()

        with st.expander("View Scan Details"):

            for key, value in details.items():

                st.write(f"**{key}:** {value}")

        st.divider()

    # Clear all history button

    if st.button(
        f"🗑️ Clear All {module} History",
        key=f"clear_{module}"
    ):

        st.session_state[
            f"confirm_clear_{module}"
        ] = True

    if st.session_state.get(
        f"confirm_clear_{module}", False
    ):

        st.warning(
            f"Are you sure you want to delete all {module} history?"
        )

        col1, col2 = st.columns(2)

        with col1:

            if st.button(
                "Yes, Delete All",
                key=f"confirm_yes_{module}"
            ):

                clear_module_history(module)

                st.session_state[
                    f"confirm_clear_{module}"
                ] = False

                st.rerun()

        with col2:

            if st.button(
                "Cancel",
                key=f"confirm_no_{module}"
            ):

                st.session_state[
                    f"confirm_clear_{module}"
                ] = False

                st.rerun()


initialize_database()


# ---------------- LIGHT THEME CSS ----------------

st.markdown("""
<style>

.stApp {
    background-color: #f4f7fb;
    color: #172033;
}

[data-testid="stAppViewContainer"] {
    background-color: #f4f7fb;
}

[data-testid="stHeader"] {
    background-color: #f4f7fb;
}

[data-testid="stSidebar"] {
    background-color: #ffffff;
    border-right: 1px solid #dce3ed;
}

[data-testid="stSidebar"] * {
    color: #172033;
}

[data-testid="stSidebar"] h1 {
    color: #1d4ed8 !important;
}

.main-title {
    font-size: 36px;
    font-weight: 800;
    color: #1d4ed8;
    margin-bottom: 0px;
}

.subtitle {
    color: #64748b;
    font-size: 15px;
    margin-bottom: 25px;
}

.section-title {
    color: #172033;
    font-size: 23px;
    font-weight: 700;
    margin-top: 15px;
    margin-bottom: 15px;
}

.metric-card {
    background: #ffffff;
    border: 1px solid #dce3ed;
    padding: 22px;
    border-radius: 14px;
    min-height: 115px;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
}

.metric-label {
    color: #64748b;
    font-size: 14px;
}

.metric-value {
    color: #2563eb;
    font-size: 29px;
    font-weight: 800;
    margin-top: 8px;
}

.info-card {
    background: #ffffff;
    border: 1px solid #dce3ed;
    padding: 22px;
    border-radius: 13px;
    margin-bottom: 14px;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
}

.info-card h4 {
    color: #1d4ed8;
    margin-top: 0px;
}

.info-card p {
    color: #334155;
    font-size: 14px;
}

h1, h2, h3, h4, h5 {
    color: #172033;
}

p, label, li {
    color: #334155;
}

.stButton > button {
    background: linear-gradient(90deg, #2563eb, #0891b2);
    color: #ffffff !important;
    border: none;
    border-radius: 9px;
    padding: 10px 22px;
    font-weight: 700;
    min-height: 42px;
}

.stButton > button:hover {
    background: #1d4ed8;
    color: #ffffff !important;
    border: none;
}

.stTextInput input,
.stTextArea textarea {
    background-color: #ffffff !important;
    color: #172033 !important;
    border: 1px solid #cbd5e1 !important;
    border-radius: 8px;
}

.stTextInput input::placeholder,
.stTextArea textarea::placeholder {
    color: #94a3b8 !important;
}

.stSelectbox div[data-baseweb="select"] {
    background-color: #ffffff;
    color: #172033;
}

[data-testid="stFileUploader"] {
    background: #ffffff;
    border: 1px dashed #3b82f6;
    border-radius: 12px;
    padding: 15px;
}

[data-testid="stFileUploader"] * {
    color: #334155;
}

.stCode,
[data-testid="stCode"] {
    background: #eaf0f8 !important;
    border: 1px solid #d4deeb;
    border-radius: 8px;
}

[data-testid="stCode"] code {
    color: #172033 !important;
}

[data-testid="stExpander"] {
    background: #ffffff;
    border: 1px solid #dce3ed;
    border-radius: 10px;
}

[data-testid="stMetric"] {
    background: #ffffff;
    border: 1px solid #dce3ed;
    border-radius: 12px;
    padding: 15px;
}

[data-testid="stAlert"] {
    border-radius: 10px;
}

hr {
    border-color: #dce3ed;
}

.footer-text {
    color: #64748b;
    text-align: center;
    font-size: 13px;
}

</style>
""", unsafe_allow_html=True)


# ---------------- INITIALIZE MODULES ----------------

phishing_detector = PhishingDetector()
ip_checker = IPChecker()
hash_analyzer = FileHashAnalyzer()
log_analyzer = SecurityLogAnalyzer()


# ---------------- SIDEBAR ----------------

with st.sidebar:

    st.markdown(
        "<h1>🛡️ CyberGuard</h1>",
        unsafe_allow_html=True
    )

    st.caption("CYBERSECURITY INTELLIGENCE CENTER")

    st.divider()

    st.markdown("### MAIN MENU")

    menu = st.radio(
        "Navigation",
        [
            "Dashboard",
            "Phishing URL Scanner",
            "IP Address Checker",
            "File Hash Analyzer",
            "Log Analyzer"
        ],
        label_visibility="collapsed"
    )

    st.divider()

    st.markdown("### SYSTEM STATUS")

    st.success("Application Running")

    st.caption("CyberGuard v1.0")
    st.caption("Cybersecurity Learning Project")


# ---------------- HEADER ----------------

st.markdown(
    "<div class='main-title'>🛡️ CyberGuard</div>",
    unsafe_allow_html=True
)

st.markdown(
    "<div class='subtitle'>Your Personal Cybersecurity Analysis Center</div>",
    unsafe_allow_html=True
)


# ---------------- DASHBOARD ----------------

if menu == "Dashboard":

    st.markdown(
        "<div class='section-title'>Security Overview</div>",
        unsafe_allow_html=True
    )

    col1, col2, col3, col4 = st.columns(4)

    metrics = [
        (col1, "SECURITY MODULES", "04"),
        (col2, "URL SCANNER", "Active"),
        (col3, "IP ANALYZER", "Active"),
        (col4, "LOG ANALYZER", "Active")
    ]

    for col, label, value in metrics:

        with col:

            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">{label}</div>
                <div class="metric-value">{value}</div>
            </div>
            """, unsafe_allow_html=True)

    st.markdown(
        "<div class='section-title'>Available Security Tools</div>",
        unsafe_allow_html=True
    )

    c1, c2 = st.columns(2)

    with c1:

        st.markdown("""
        <div class="info-card">
            <h4>🔍 Phishing URL Scanner</h4>
            <p>Analyze URLs and identify suspicious phishing indicators.</p>
        </div>

        <div class="info-card">
            <h4>📁 File Hash Analyzer</h4>
            <p>Generate MD5, SHA-1, SHA-256 and SHA-512 file hashes.</p>
        </div>
        """, unsafe_allow_html=True)

    with c2:

        st.markdown("""
        <div class="info-card">
            <h4>🌐 IP Address Checker</h4>
            <p>Validate IP addresses and identify their network properties.</p>
        </div>

        <div class="info-card">
            <h4>📋 Security Log Analyzer</h4>
            <p>Analyze authentication logs and detect repeated login failures.</p>
        </div>
        """, unsafe_allow_html=True)

    st.info(
        "Select any security tool from the sidebar to start an analysis."
    )


# ---------------- PHISHING SCANNER ----------------

elif menu == "Phishing URL Scanner":

    st.header("🔍 Phishing URL Scanner")

    st.write("Analyze a URL for suspicious phishing indicators.")

    url = st.text_input(
        "Enter Website URL",
        placeholder="https://example.com"
    )

    if st.button("🔎 Analyze URL"):

        if url.strip():

            result = phishing_detector.analyze_url(url)

            if not result["valid"]:

                st.session_state.pop("phishing_result", None)

                st.error(result["indicators"][0])

            else:

                st.session_state["phishing_result"] = result

                save_history(
                    "Phishing URL Scanner",
                    result["domain"],
                    {
                        "URL": result["url"],
                        "Domain": result["domain"],
                        "Risk Score": result["risk_score"],
                        "Risk Level": result["risk_level"]
                    }
                )

        else:

            st.warning("Please enter a URL.")

    result = st.session_state.get("phishing_result")

    if result:

        st.subheader("Analysis Results")

        c1, c2 = st.columns(2)

        c1.metric("Risk Score", f'{result["risk_score"]}/100')
        c2.metric("Risk Level", result["risk_level"])

        st.write("**Domain:**", result["domain"])
        st.write("**URL:**", result["url"])

        st.subheader("Detected Indicators")

        if result["indicators"]:

            for item in result["indicators"]:
                st.warning(item)

        else:

            st.success("No obvious suspicious indicators found.")

        st.caption(
            "Heuristic results do not guarantee that a URL is safe."
        )

    st.divider()

    show_history("Phishing URL Scanner")


# ---------------- IP CHECKER ----------------

elif menu == "IP Address Checker":

    st.header("🌐 IP Address Checker")

    st.write("Validate an IPv4 or IPv6 address.")

    ip = st.text_input(
        "Enter IP Address",
        placeholder="8.8.8.8"
    )

    if st.button("🌐 Analyze IP"):

        if ip.strip():

            result = ip_checker.analyze_ip(ip)

            if not result["valid"]:

                st.session_state.pop("ip_result", None)

                st.error(result["message"])

            else:

                st.session_state["ip_result"] = result

                save_history(
                    "IP Address Checker",
                    result["ip_address"],
                    {
                        "IP Address": result["ip_address"],
                        "IP Version": result["ip_version"],
                        "IP Type": result["ip_type"],
                        "Private IP": result["is_private"],
                        "Global IP": result["is_global"],
                        "Loopback IP": result["is_loopback"],
                        "Reserved IP": result["is_reserved"]
                    }
                )

        else:

            st.warning("Please enter an IP address.")

    result = st.session_state.get("ip_result")

    if result:

        st.subheader("IP Analysis Results")

        c1, c2, c3 = st.columns(3)

        c1.metric("IP Version", result["ip_version"])
        c2.metric("IP Type", result["ip_type"])
        c3.metric("Valid IP", "Yes")

        st.write("**IP Address:**", result["ip_address"])

        st.subheader("IP Properties")

        properties = [
            ("Private IP", result["is_private"]),
            ("Global IP", result["is_global"]),
            ("Loopback IP", result["is_loopback"]),
            ("Reserved IP", result["is_reserved"])
        ]

        for label, value in properties:

            if value:
                st.success(f"{label}: Yes")
            else:
                st.info(f"{label}: No")

    st.divider()

    show_history("IP Address Checker")


# ---------------- FILE HASH ANALYZER ----------------

elif menu == "File Hash Analyzer":

    st.header("📁 File Hash Analyzer")

    st.write(
        "Upload a file to calculate its cryptographic hashes."
    )

    uploaded_file = st.file_uploader(
        "Choose a file",
        type=None,
        key="hash_upload"
    )

    if uploaded_file:

        st.write("Selected File:", uploaded_file.name)

        if st.button("🔐 Analyze File", key="analyze_hash"):

            result = hash_analyzer.analyze_file(uploaded_file)

            if result["valid"]:

                st.session_state["hash_result"] = result

                save_history(
                    "File Hash Analyzer",
                    uploaded_file.name,
                    {
                        "File Name": uploaded_file.name,
                        "File Size": result["file_size"],
                        "MD5": result["md5"],
                        "SHA-1": result["sha1"],
                        "SHA-256": result["sha256"],
                        "SHA-512": result["sha512"]
                    }
                )

            else:

                st.session_state.pop("hash_result", None)

                st.error(result["message"])

    result = st.session_state.get("hash_result")

    if result:

        st.subheader("File Information")

        c1, c2 = st.columns(2)

        c1.metric("File Size", f'{result["file_size"]} bytes')
        c2.metric("Analysis Status", "Completed")

        st.subheader("Generated Hashes")

        hashes = [
            ("MD5", result["md5"]),
            ("SHA-1", result["sha1"]),
            ("SHA-256", result["sha256"]),
            ("SHA-512", result["sha512"])
        ]

        for label, value in hashes:

            st.markdown(f"**{label}**")
            st.code(value)

        st.success("File hash analysis completed.")

        st.caption(
            "A hash identifies file content but does not prove malware status."
        )

    st.divider()

    show_history("File Hash Analyzer")


# ---------------- LOG ANALYZER ----------------

elif menu == "Log Analyzer":

    st.header("📋 Security Log Analyzer")

    st.write(
        "Upload a TXT or LOG file to analyze login activities."
    )

    uploaded_log = st.file_uploader(
        "Upload Security Log",
        type=["txt", "log"],
        key="log_upload"
    )

    if uploaded_log:

        if st.button("📋 Analyze Logs", key="analyze_logs"):

            log_text = uploaded_log.getvalue().decode(
                "utf-8",
                errors="replace"
            )

            result = log_analyzer.analyze_logs(log_text)

            if result["valid"]:

                st.session_state["log_result"] = result

                save_history(
                    "Log Analyzer",
                    uploaded_log.name,
                    {
                        "File Name": uploaded_log.name,
                        "Total Logs": result["total_logs"],
                        "Failed Logins": result["failed_logins"],
                        "Successful Logins": result["successful_logins"],
                        "Repeated Failed IPs": result["repeated_failed_ips"],
                        "Risk Level": result["risk_level"]
                    }
                )

            else:

                st.session_state.pop("log_result", None)

                st.error(result["message"])

    result = st.session_state.get("log_result")

    if result:

        st.subheader("Log Analysis Results")

        c1, c2, c3 = st.columns(3)

        c1.metric("Total Logs", result["total_logs"])
        c2.metric("Failed Logins", result["failed_logins"])
        c3.metric("Successful Logins", result["successful_logins"])

        risk = result["risk_level"]

        st.subheader("Security Risk Assessment")

        if risk == "High":

            st.error(f"High Risk: {risk}")

        elif risk == "Medium":

            st.warning(f"Medium Risk: {risk}")

        else:

            st.success(f"Low Risk: {risk}")

        st.subheader("Repeated Failed Login IPs")

        if result["repeated_failed_ips"]:

            for ip, count in result["repeated_failed_ips"].items():

                st.warning(
                    f"{ip} | Failed Attempts: {count}"
                )

        else:

            st.info("No repeated failed-login IPs detected.")

        st.subheader("Suspicious Log Entries")

        if result["suspicious_entries"]:

            for index, entry in enumerate(
                result["suspicious_entries"]
            ):

                with st.expander(
                    f'{entry["type"]} #{index + 1}'
                ):

                    st.code(entry["log"])

        else:

            st.success("No failed login entries detected.")

        st.caption(
            "Rule-based analysis. An alert does not confirm an attack."
        )

    st.divider()

    show_history("Log Analyzer")


# ---------------- FOOTER ----------------

st.divider()

st.markdown(
    "<div class='footer-text'>CyberGuard | Cybersecurity Learning Project | Version 1.0</div>",
    unsafe_allow_html=True
)
