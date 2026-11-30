import dash
from dash import dcc, html, Input, Output, dash_table, State, callback_context
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import numpy as np
import hashlib
import random
import json
from datetime import datetime

# ====================== DATA ======================
np.random.seed(42)
random.seed(42)
n = 520

techniques = ["T1059.001", "T1003.001", "T1021.001", "T1486", "T1566.001", "T1055", "T1078", "T1047", "T1218.011", "T1036.005", "T1547.001", "T1053.005", "T1082", "T1016", "T1041"]
titles = ["PowerShell Execution", "LSASS Memory Access", "RDP Lateral Movement", "Ransomware Encryption Behavior", "Spearphishing Attachment", "Process Injection", "Valid Accounts Abuse", "WMI Remote Execution", "Rundll32 Proxy Execution", "Masquerading", "Registry Run Key Persistence", "Scheduled Task Creation", "System Information Discovery", "Network Share Discovery", "Exfiltration Over C2"]
tactics = ["Execution", "Credential Access", "Lateral Movement", "Impact", "Initial Access", "Defense Evasion", "Persistence", "Execution", "Defense Evasion", "Defense Evasion", "Persistence", "Execution", "Discovery", "Discovery", "Exfiltration"]

mitre_desc = {
    "T1059.001": "PowerShell — Adversaries abuse PowerShell for execution of commands and scripts.",
    "T1003.001": "LSASS Memory — Credential dumping from the LSASS process.",
    "T1021.001": "Remote Desktop Protocol — Lateral movement via RDP.",
    "T1486": "Data Encrypted for Impact — Ransomware encryption of data.",
    "T1566.001": "Spearphishing Attachment — Malicious attachment delivered via email.",
    "T1055": "Process Injection — Injecting code into legitimate processes.",
    "T1078": "Valid Accounts — Abuse of legitimate credentials.",
    "T1047": "Windows Management Instrumentation — Remote execution via WMI.",
    "T1218.011": "Rundll32 — Proxy execution through rundll32.exe.",
    "T1036.005": "Masquerading — Disguising malicious files or processes.",
    "T1547.001": "Registry Run Keys — Persistence via registry autorun.",
    "T1053.005": "Scheduled Task — Persistence or execution via scheduled tasks.",
    "T1082": "System Information Discovery — Gathering host information.",
    "T1016": "System Network Configuration Discovery — Network reconnaissance.",
    "T1041": "Exfiltration Over C2 Channel — Data theft over command and control."
}

nist_map = {
    "T1059.001": ["SI-4", "CM-7", "AC-6"],
    "T1003.001": ["AC-6", "IA-5", "SI-4"],
    "T1021.001": ["AC-17", "IA-2", "SC-7"],
    "T1486": ["CP-9", "SI-4", "IR-4"],
    "T1566.001": ["SI-3", "AT-2", "IR-4"],
    "T1055": ["SI-4", "CM-7"],
    "T1078": ["AC-2", "IA-2", "AC-6"],
    "T1047": ["AC-17", "CM-7"],
    "T1547.001": ["CM-6", "SI-4"],
    "T1053.005": ["CM-6", "SI-4"],
    "T1041": ["SC-7", "SI-4", "AU-6"],
    "T1082": ["SI-4"],
    "T1016": ["SI-4"],
}

nist_impl = {
    "SI-4": "System Monitoring — Deploy EDR sensors, enable process and script block logging, and configure alerting on anomalous execution.",
    "CM-7": "Least Functionality — Disable or restrict PowerShell, WMI, and other dual-use tools where possible; use application control.",
    "AC-6": "Least Privilege — Limit administrative rights and LSASS access; use Credential Guard and privileged access workstations.",
    "IA-5": "Authenticator Management — Enforce strong password policies, MFA, and regular credential rotation.",
    "AC-17": "Remote Access — Restrict RDP and WMI to approved jump hosts; require MFA and monitor remote sessions.",
    "IA-2": "Identification and Authentication — Enforce MFA for all remote and privileged access.",
    "SC-7": "Boundary Protection — Control outbound traffic, block known C2, and inspect encrypted channels where feasible.",
    "CP-9": "System Backup — Maintain offline/immutable backups and test restoration regularly.",
    "IR-4": "Incident Handling — Follow documented containment, eradication, and recovery procedures with clear ownership.",
    "SI-3": "Malicious Code Protection — Keep prevention policies updated and quarantine suspicious attachments.",
    "AT-2": "Security Awareness Training — Train users to recognize phishing and report suspicious activity.",
    "AC-2": "Account Management — Disable unused accounts promptly and review privileged account activity.",
    "CM-6": "Configuration Settings — Harden autorun locations and scheduled tasks; monitor for unauthorized changes.",
    "AU-6": "Audit Review — Regularly review logs for exfiltration indicators and anomalous network activity.",
}

d3fend_map = {
    "T1059.001": ["D3-PSA (Process Spawn Analysis)", "D3-EAL (Execution Isolation)"],
    "T1003.001": ["D3-CHN (Credential Hardening)", "D3-MFA (Multi-factor Authentication)"],
    "T1021.001": ["D3-NTA (Network Traffic Analysis)", "D3-LAM (Local Account Monitoring)"],
    "T1486": ["D3-FIM (File Integrity Monitoring)", "D3-BAK (Backup)"],
    "T1566.001": ["D3-EF (Email Filtering)", "D3-UAC (User Account Control)"],
    "T1055": ["D3-PA (Process Analysis)", "D3-EAL"],
    "T1078": ["D3-MFA", "D3-LAM", "D3-ANAA (Account Usage Monitoring)"],
    "T1047": ["D3-NTA", "D3-PA"],
    "T1547.001": ["D3-RRA (Registry Analysis)", "D3-FIM"],
    "T1053.005": ["D3-SDA (Scheduled Task Analysis)", "D3-PA"],
    "T1041": ["D3-NTA", "D3-DNSTA (DNS Traffic Analysis)"],
}

groups = {
    "Scattered Spider": "Identity-centric group known for social engineering, help-desk vishing, and MFA bypass techniques. Motivated by financial gain. Targets technology, telecommunications, and hospitality. Uses SIM swapping and social engineering of IT help desks.",
    "LockBit Affiliate": "Ransomware affiliate ecosystem using living-off-the-land binaries and rapid encryption routines. Financially motivated. Targets manufacturing, healthcare, and government. Operates as RaaS with affiliates.",
    "APT29 (Cozy Bear)": "Highly sophisticated state-aligned actor (Russia) with strong operational security and long-dwell techniques. Espionage motive. Targets government, diplomatic, and think tanks. Uses spearphishing and supply-chain attacks.",
    "FIN7": "Financially motivated group historically focused on payment card data and credential harvesting. Targets retail, hospitality, and financial services. Uses spearphishing and custom malware.",
    "Unknown / Unattributed": "Activity that has not been confidently linked to a known adversary cluster. Requires further enrichment and hunting."
}

users = [f"corp\\user{i:02d}" for i in range(1, 24)] + ["corp\\admin", "corp\\svc_backup", "corp\\helpdesk", "local\\administrator"]
vulns = ["CVE-2024-21412 (Critical SmartScreen Bypass)", "CVE-2023-36884 (Office RCE)", "CVE-2024-38063 (Windows TCP/IP RCE)", "CVE-2023-23397 (Outlook Privilege Escalation)", "None", "None", "None", "None"]

vuln_details = {
    "CVE-2024-21412 (Critical SmartScreen Bypass)": {
        "cvss": "8.1",
        "expert": "High",
        "desc": "Windows SmartScreen security feature bypass vulnerability allowing attackers to circumvent Mark-of-the-Web protections.",
        "impact": "Enables execution of malicious files without SmartScreen warnings. Jeopardizes endpoint integrity and user trust.",
        "patch": "Available — Apply February 2024 cumulative updates.",
        "remediation_patch": "Deploy the relevant Windows security update immediately. Verify SmartScreen is enabled via GPO.",
        "remediation_no_patch": "Enable SmartScreen via Group Policy. Block known malicious file types at the gateway. Monitor for anomalous downloads."
    },
    "CVE-2023-36884 (Office RCE)": {
        "cvss": "8.8",
        "expert": "Critical",
        "desc": "Microsoft Office and Windows Search remote code execution vulnerability via specially crafted documents.",
        "impact": "Allows arbitrary code execution in the context of the user. High risk of initial access and further compromise.",
        "patch": "Available — July 2023 security updates.",
        "remediation_patch": "Apply the security update. Enable Protected View for Office documents.",
        "remediation_no_patch": "Disable macros. Use Attack Surface Reduction rules. Quarantine suspicious Office documents."
    },
    "CVE-2024-38063 (Windows TCP/IP RCE)": {
        "cvss": "9.8",
        "expert": "Critical",
        "desc": "Windows TCP/IP remote code execution vulnerability in the IPv6 stack.",
        "impact": "Unauthenticated remote code execution. Critical for internet-facing systems.",
        "patch": "Available — August 2024 updates.",
        "remediation_patch": "Apply the cumulative update. Disable IPv6 if not required.",
        "remediation_no_patch": "Block inbound IPv6 traffic at the firewall. Monitor for exploitation attempts."
    },
    "CVE-2023-23397 (Outlook Privilege Escalation)": {
        "cvss": "9.8",
        "expert": "Critical",
        "desc": "Microsoft Outlook elevation of privilege vulnerability via specially crafted messages that force NTLM authentication to attacker-controlled servers.",
        "impact": "Leaks NTLM hashes. Enables pass-the-hash and lateral movement.",
        "patch": "Available — March 2023 updates.",
        "remediation_patch": "Apply the Outlook security update. Block outbound SMB.",
        "remediation_no_patch": "Disable Outlook preview pane. Block NTLM outbound. Monitor for unusual authentication."
    }
}

def safe_hash():
    return hashlib.sha256(str(random.randint(10**12, 10**18)).encode()).hexdigest()

# Enhanced status lifecycle for realistic IR progression
statuses = ["Open", "Investigating", "Escalated", "IR In Progress", "Resolved", "False Positive", "Closed"]
status_probs = [0.12, 0.18, 0.14, 0.10, 0.28, 0.10, 0.08]

df = pd.DataFrame({
    "Timestamp": pd.date_range(end=pd.Timestamp.now(), periods=n, freq="12min"),
    "AlertTitle": np.random.choice(titles, n),
    "MitreTechnique": np.random.choice(techniques, n),
    "MitreTactic": np.random.choice(tactics, n),
    "Severity": np.random.choice(["Critical", "High", "Medium", "Low"], n, p=[0.07, 0.21, 0.43, 0.29]),
    "Host": np.random.choice([f"WKSTN-{i:03d}" for i in range(1, 36)], n),
    "User": np.random.choice(users, n),
    "Status": np.random.choice(statuses, n, p=status_probs),
    "Process": np.random.choice(["powershell.exe", "cmd.exe", "rundll32.exe", "svchost.exe", "explorer.exe", "wscript.exe", "mshta.exe", "regsvr32.exe"], n),
    "ParentProcess": np.random.choice(["explorer.exe", "services.exe", "winlogon.exe", "svchost.exe", "cmd.exe", "powershell.exe"], n),
    "SrcIP": [f"10.{random.randint(1,40)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(n)],
    "DstIP": [f"172.16.{random.randint(1,30)}.{random.randint(1,254)}" for _ in range(n)],
    "Hash": [safe_hash() if random.random() > 0.38 else "N/A" for _ in range(n)],
    "IOC": np.random.choice(["Malicious SHA256", "Suspicious Domain", "Known C2 IP", "Phishing URL", "None"], n, p=[0.2, 0.18, 0.14, 0.13, 0.35]),
    "IOA": np.random.choice(["Abnormal PowerShell", "Credential Dumping Pattern", "Lateral Movement Sequence", "Ransomware Behavior", "Process Injection", "None"], n),
    "AdversaryGroup": np.random.choice(list(groups.keys()), n, p=[0.11, 0.17, 0.07, 0.13, 0.52]),
    "Vulnerability": np.random.choice(vulns, n),
    "FilePath": [f"C:\\Users\\{random.choice(users).split('\\\\')[-1]}\\AppData\\Local\\Temp\\payload{random.randint(100,999)}.exe" if random.random() > 0.55 else "N/A" for _ in range(n)],
})

# Derive realistic IR fields based on Status
def derive_ir_fields(row):
    status = row["Status"]
    if status in ["Open", "Investigating", "False Positive"]:
        return pd.Series({
            "EscalationLevel": "None",
            "IRPhase": "None",
            "IncidentID": "N/A",
            "ResolutionSummary": "N/A",
            "TimeToResolveHours": None
        })
    elif status == "Escalated":
        return pd.Series({
            "EscalationLevel": "Tier 2",
            "IRPhase": "Identification",
            "IncidentID": f"INC-{random.randint(1000,9999)}",
            "ResolutionSummary": "Escalated to Tier 2 for deeper analysis",
            "TimeToResolveHours": None
        })
    elif status == "IR In Progress":
        phase = random.choice(["Containment", "Eradication", "Recovery"])
        return pd.Series({
            "EscalationLevel": "IR Team",
            "IRPhase": phase,
            "IncidentID": f"INC-{random.randint(1000,9999)}",
            "ResolutionSummary": f"Active IR — currently in {phase}",
            "TimeToResolveHours": None
        })
    else:  # Resolved or Closed
        hours = random.randint(2, 72)
        return pd.Series({
            "EscalationLevel": random.choice(["Tier 2", "IR Team", "None"]),
            "IRPhase": "Lessons Learned" if status == "Closed" else "Recovery",
            "IncidentID": f"INC-{random.randint(1000,9999)}" if random.random() > 0.4 else "N/A",
            "ResolutionSummary": random.choice([
                "Contained and eradicated. Credentials reset. Host reimaged.",
                "False positive confirmed after investigation. Closed.",
                "Ransomware precursors blocked. Backups verified. User retrained.",
                "Lateral movement stopped. Privileged accounts locked and reset.",
                "Phishing payload quarantined. Domain blocked. No further activity."
            ]),
            "TimeToResolveHours": hours
        })

ir_data = df.apply(derive_ir_fields, axis=1)
df = pd.concat([df, ir_data], axis=1)

df["GroupInfo"] = df["AdversaryGroup"].map(groups)
df["TechniqueDesc"] = df["MitreTechnique"].map(mitre_desc)
df["NISTControls"] = df["MitreTechnique"].map(lambda t: ", ".join(nist_map.get(t, ["N/A"])))

NEON = "#00d4ff"
RED = "#ff4d6d"
GOLD = "#ffb703"
DARK = "#0d1117"
CARD = "#161b22"
TEXT = "#e6edf3"
SIDEBAR = "#010409"
BORDER = "#30363d"
HOVER = dict(bgcolor="#0d1117", font_size=13, font_family="sans-serif", font_color="#e6edf3", bordercolor="#30363d")

app = dash.Dash(__name__, suppress_callback_exceptions=True)
app.title = "SOC-X · OffensiveCyber"

nav_items = [
    ("Triage Queue", "/"), ("Playbook", "/playbook"), ("IR Plan", "/irplan"), ("Cyber Kill Chain", "/killchain"),
    ("MITRE Navigator", "/navigator"), ("NIST Mapping", "/nist"), ("D3FEND", "/d3fend"), ("Hosts", "/hosts"),
    ("Users", "/users"), ("Processes", "/processes"), ("Adversaries", "/adversaries"), ("Vulnerabilities", "/vulns"),
    ("Detections", "/detections"), ("MITRE Explorer", "/mitre"), ("Threat Intel", "/intel"), ("Process Tree", "/proctree"),
]

sidebar = html.Div([
    html.Div("SOC-X", style={"color": NEON, "letterSpacing": "5px", "fontWeight": "700", "textAlign": "center", "fontSize": "22px", "marginBottom": "2px"}),
    html.Div("OFFENSIVECYBER", style={"color": "#8b949e", "textAlign": "center", "fontSize": "13px", "marginBottom": "28px", "letterSpacing": "1.2px", "fontWeight": "500"}),
    html.Div(id="nav-links")
], style={"position": "fixed", "top": 0, "left": 0, "bottom": 0, "width": "200px", "background": SIDEBAR, "padding": "18px 0", "borderRight": f"1px solid {BORDER}", "overflowY": "auto"})

def styled_table(data, columns, page_size=8, id=None):
    kwargs = dict(
        data=data.to_dict("records") if isinstance(data, pd.DataFrame) else data,
        columns=[{"name": c, "id": c} for c in columns],
        page_size=page_size,
        style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}", "padding": "7px", "fontSize": "12px", "textAlign": "left"},
        style_header={"backgroundColor": "#0d1117", "color": NEON, "fontWeight": "600", "border": f"1px solid {BORDER}"},
        style_data_conditional=[{"if": {"filter_query": "{Severity} = Critical"}, "color": RED, "fontWeight": "600"}],
        filter_action="native", sort_action="native", style_table={"overflowX": "auto"},
    )
    if id is not None:
        kwargs["id"] = id
    return dash_table.DataTable(**kwargs)

def get_filtered(drill, severity=None, status=None, group=None, technique=None, host=None):
    filtered = df.copy()
    if severity and severity != "All": filtered = filtered[filtered["Severity"] == severity]
    if status and status != "All": filtered = filtered[filtered["Status"] == status]
    if group and group != "All": filtered = filtered[filtered["AdversaryGroup"] == group]
    if technique and technique != "All": filtered = filtered[filtered["MitreTechnique"] == technique]
    if host and host != "All": filtered = filtered[filtered["Host"] == host]
    if drill and isinstance(drill, dict) and drill.get("field") and drill.get("value"):
        filtered = filtered[filtered[drill["field"]] == drill["value"]]
    return filtered

def remediation_for(technique):
    mapping = {
        "T1059.001": "1. Isolate the host if confirmed malicious.\n2. Terminate the PowerShell process.\n3. Enable Constrained Language Mode and block unsigned scripts.\n4. Review script block logs and reset any compromised credentials.\n5. Document the full command line and parent process.",
        "T1003.001": "1. Isolate the host immediately.\n2. Terminate any process accessing LSASS.\n3. Enable Credential Guard and restrict LSASS access.\n4. Force password reset for affected accounts and review recent logons.\n5. Collect memory if deeper analysis is required.",
        "T1021.001": "1. Isolate the host.\n2. Terminate the RDP session.\n3. Restrict RDP to approved jump hosts and enforce MFA.\n4. Review recent remote sessions and reset credentials if needed.\n5. Monitor for further lateral movement.",
        "T1486": "1. Isolate the host immediately.\n2. Terminate encryption processes.\n3. Restore from known-good offline backups.\n4. Hunt for encryption precursors and related indicators.\n5. Document scope and impacted data.",
        "T1566.001": "1. Quarantine the attachment and block the sender/domain.\n2. Determine if the payload was executed.\n3. Reset credentials if the user opened the attachment.\n4. Search for the same hash or domain across the environment.\n5. Document the email headers and attachment hash.",
        "T1055": "1. Isolate the host if high risk.\n2. Terminate the injected process.\n3. Collect a memory dump if needed.\n4. Review the parent process and injection technique.\n5. Block related indicators.",
        "T1078": "1. Disable or reset the account.\n2. Review recent logons and privilege usage.\n3. Enforce MFA on the account.\n4. Check for related activity on other hosts.\n5. Document the account and timeline.",
        "T1047": "1. Restrict WMI remote access.\n2. Terminate related processes.\n3. Review recent WMI activity.\n4. Isolate if lateral movement is confirmed.\n5. Document the WMI consumer or class used.",
        "T1547.001": "1. Remove unauthorized Run keys.\n2. Terminate any related processes.\n3. Validate the key does not reappear.\n4. Review other persistence mechanisms on the host.\n5. Document the registry path and value.",
        "T1041": "1. Block the C2 domain/IP.\n2. Isolate the host.\n3. Inspect outbound traffic and related processes.\n4. Collect network artifacts if needed.\n5. Document the destination and volume of data.",
    }
    return mapping.get(technique, "1. Isolate the host if high risk.\n2. Terminate the associated process.\n3. Block related hashes, domains, and IPs.\n4. Review parent process and user context.\n5. Document observations, classification, and actions taken.")

def make_process_tree_figure(filtered_df):
    if filtered_df.empty:
        return go.Figure()
    edges, nodes = [], set()
    for _, r in filtered_df.head(12).iterrows():
        parent, child = r["ParentProcess"], r["Process"]
        nodes.add(parent); nodes.add(child)
        edges.append((parent, child))
    node_list = list(nodes)
    pos = {node: (i % 4, i // 4) for i, node in enumerate(node_list)}
    edge_x, edge_y = [], []
    for p, c in edges:
        if p in pos and c in pos:
            x0, y0 = pos[p]; x1, y1 = pos[c]
            edge_x += [x0, x1, None]; edge_y += [y0, y1, None]
    fig = go.Figure()
    fig.add_trace(go.Scatter(x=edge_x, y=edge_y, mode="lines", line=dict(width=1.5, color="#00d4ff"), hoverinfo="none"))
    fig.add_trace(go.Scatter(x=[pos[n][0] for n in node_list], y=[pos[n][1] for n in node_list], mode="markers+text", text=node_list, textposition="top center", marker=dict(size=18, color="#ff4d6d"), hoverinfo="text"))
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, showlegend=False, margin=dict(l=20, r=20, t=20, b=20), xaxis=dict(visible=False), yaxis=dict(visible=False), height=320)
    return fig

# ====================== PAGES ======================
def triage_page():
    return html.Div([
        html.H1("DETECTION TRIAGE", style={"color": TEXT, "fontWeight": "500", "fontSize": "22px"}),
        html.P("Contextual view of detections, assets, users, and vulnerabilities. Click any field to drill down.", style={"color": "#8b949e"}),
        html.Div(id="kpi-row", style={"marginBottom": "16px"}),
        html.Div([
            html.Div([
                dcc.Dropdown(id="severity-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Severity"].unique())], value="All", style={"marginBottom": "6px"}),
                dcc.Dropdown(id="status-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Status"].unique())], value="All", style={"marginBottom": "6px"}),
                dcc.Dropdown(id="group-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["AdversaryGroup"].unique())], value="All", style={"marginBottom": "6px"}),
                dcc.Dropdown(id="technique-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["MitreTechnique"].unique())], value="All", style={"marginBottom": "6px"}),
                dcc.Dropdown(id="host-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Host"].unique())], value="All", style={"marginBottom": "6px"}),
                html.Button("CLEAR ALL FILTERS", id="clear-all-btn", n_clicks=0, style={"marginTop": "8px", "padding": "6px 12px", "background": CARD, "color": TEXT, "border": f"1px solid {BORDER}", "borderRadius": "4px"}),
            ], style={"width": "22%", "display": "inline-block", "verticalAlign": "top"}),
            html.Div([
                dcc.Graph(id="severity-pie"),
                dcc.Graph(id="group-bar"),
            ], style={"width": "38%", "display": "inline-block", "verticalAlign": "top"}),
            html.Div([
                dcc.Graph(id="volume-line"),
                dcc.Graph(id="tactic-line"),
            ], style={"width": "38%", "display": "inline-block", "verticalAlign": "top"}),
        ]),
        html.Div(id="filter-status", style={"margin": "12px 0", "color": "#8b949e"}),
        dash_table.DataTable(
            id="alerts-table",
            columns=[{"name": c, "id": c} for c in ["Timestamp", "AlertTitle", "Severity", "MitreTechnique", "Host", "User", "Hash", "Process", "SrcIP", "AdversaryGroup", "Status"]],
            page_size=10,
            style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}", "padding": "7px", "fontSize": "12px", "textAlign": "left"},
            style_header={"backgroundColor": "#0d1117", "color": NEON, "fontWeight": "600", "border": f"1px solid {BORDER}"},
            style_data_conditional=[{"if": {"filter_query": "{Severity} = Critical"}, "color": RED, "fontWeight": "600"}],
            filter_action="native", sort_action="native", style_table={"overflowX": "auto"},
        ),
        html.Button("CLEAR SELECTION", id="clear-selection-btn", n_clicks=0, style={"marginTop": "8px", "padding": "6px 12px", "background": CARD, "color": TEXT, "border": f"1px solid {BORDER}", "borderRadius": "4px"}),
        html.Div(id="detail-panels", style={"marginTop": "16px"}),
    ])

def playbook_page():
    return html.Div([
        html.H1("DETECTION TRIAGE PLAYBOOK", style={"color": TEXT}),
        html.P("Comprehensive operational reference for demonstrating endpoint detection and response workflows, investigation methodology, classification, remediation, and high-quality documentation suitable for knowledge transfer and AI training annotation.", style={"color": "#8b949e"}),
        html.Div([
            html.H3("1. Detection Intake and Initial Prioritization", style={"color": NEON}),
            html.P("Upon receipt of a detection, the analyst first confirms the severity rating, detection title, associated MITRE ATT&CK technique and tactic, affected host identifier, user context, and precise timestamp. Critical and High severity items receive immediate attention. The analyst verifies that the detection has not already been dispositioned and notes any linked indicators such as file hashes, IP addresses, domains, or command-line arguments. Early identification of coordinated activity across multiple detections improves prioritization accuracy."),
            html.H3("2. Process and Execution Context Review", style={"color": NEON}),
            html.P("The analyst examines the process name, parent process, full file path, and any available command-line or script content. The goal is to determine the origin of the activity—whether it was user-initiated, launched by a service, scheduled task, or remote execution mechanism. Unexpected parent-child relationships, living-off-the-land binaries, or encoded commands warrant elevated scrutiny. Process tree analysis helps distinguish legitimate administrative activity from malicious execution."),
            html.H3("3. User and Host Behavioral Context", style={"color": NEON}),
            html.P("The analyst evaluates whether the observed activity aligns with the user’s normal role and the host’s expected function. Recent logon activity, privilege level, and historical behavior on the same host or by the same account are considered. Anomalies such as a standard user launching credential-access tools or an unusual process tree on a server are documented as supporting evidence."),
            html.H3("4. Environmental Scoping", style={"color": NEON}),
            html.P("The analyst searches for the same technique, hash, user account, or network indicator across the broader environment. Early identification of multi-host activity, lateral movement patterns, or reuse of the same payload accelerates containment decisions. Scoping results are recorded with host lists and time windows."),
            html.H3("5. Threat Intelligence Enrichment", style={"color": NEON}),
            html.P("Any available adversary group attribution, campaign context, or indicator reputation is reviewed. Technique prevalence and known follow-on behaviors associated with the attributed group inform the expected scope and urgency. Confidence levels and intelligence sources are noted so that subsequent reviewers understand the basis for prioritization."),
            html.H3("6. Classification Decision", style={"color": NEON}),
            html.P("Based on the collected evidence, the detection is classified as True Positive, False Positive, or Benign. The classification must be supported by specific observations rather than assumption. For true positives, the analyst records the malicious behavior observed. For false positives, the analyst documents why the activity is expected or authorized in the environment."),
            html.H3("7. Technique-Aware Remediation and Containment", style={"color": NEON}),
            html.P("Containment actions are proportional to confirmed risk. Common actions include host isolation, process termination, indicator blocking in prevention policies, credential reset or account disablement, and prioritization of relevant vulnerability patching. Technique-specific guidance (for example, enabling Constrained Language Mode for PowerShell abuse or Credential Guard for LSASS access) is applied when available. All actions and their outcomes are logged."),
            html.H3("8. Status Management and Workflow Progression", style={"color": NEON}),
            html.P("Detection status progresses in a clear sequence: Open → Investigating → Resolved or False Positive. Each status change is accompanied by a concise note that explains the rationale and any actions taken. This maintains an auditable trail and supports handoff between analysts."),
            html.H3("9. Documentation Standards for Knowledge Transfer and AI Annotation", style={"color": NEON}),
            html.P("High-quality notes are essential. Each investigation record should stand alone and include: what was observed (process, hash, user, host, technique, time), why the activity is or is not considered malicious, supporting evidence and intelligence context, actions taken and their results, and any residual risk or recommended next steps. Precise, unambiguous language improves peer review, incident reporting, and the creation of training data for AI systems."),
            html.H3("10. Escalation Criteria and Handoff", style={"color": NEON}),
            html.P("Escalation occurs when activity appears coordinated across multiple hosts, involves high-value or sensitive systems, demonstrates persistence or lateral movement, or when analyst confidence is low but potential impact is high. The escalation package includes a concise summary of findings, current scope, actions already taken, and the specific decision or expertise required from the next tier."),
            html.H3("11. Post-Closure Review and Continuous Improvement", style={"color": NEON}),
            html.P("After closure, the analyst notes any opportunities to improve detection logic, add exclusions for legitimate activity, or update environmental baselines. Both true-positive and false-positive examples, when well annotated, contribute to better future detections and higher-quality training data."),
        ], style={"background": CARD, "padding": "20px", "border": f"1px solid {BORDER}", "borderRadius": "6px"})
    ])

def irplan_page():
    return html.Div([
        html.H1("INCIDENT RESPONSE PLAN", style={"color": TEXT}),
        html.P("Detailed incident response framework aligned to NIST SP 800-61r2 and tailored for endpoint detection and response operations.", style={"color": "#8b949e"}),
        html.Div([
            html.H3("Phase 1 — Preparation", style={"color": NEON}),
            html.P("Preparation establishes the foundation for effective response. Organizations maintain comprehensive endpoint sensor coverage, current prevention policies, and documented playbooks for common techniques. Analysts are trained on the EDR console, process tree analysis, and documentation standards. Roles and responsibilities are defined, including primary and secondary responders, escalation contacts, and communication channels. Tools for host isolation, indicator blocking, and forensic collection are pre-positioned and tested. Regular tabletop exercises validate that the team can execute containment and documentation procedures under time pressure."),
            html.H3("Phase 2 — Detection and Analysis", style={"color": NEON}),
            html.P("Detection begins when an alert is generated or an anomaly is reported. Analysts triage by severity and MITRE technique, then enrich the alert with process context, user activity, hash reputation, and any available threat intelligence. The initial analysis determines whether the activity is malicious, benign, or requires further investigation. Scope is established by searching for related detections, the same hash or user, or similar techniques across the environment. All evidence is documented contemporaneously so that the investigation record remains accurate and complete."),
            html.H3("Phase 3 — Containment", style={"color": NEON}),
            html.P("Containment limits further damage while analysis continues. Short-term containment may include isolating the affected host from the network, disabling a compromised user account, or blocking malicious indicators in prevention policies. Longer-term containment addresses root causes such as unpatched vulnerabilities, overly permissive remote access, or missing application control. Containment decisions balance operational impact against residual risk and are documented with clear rationale."),
            html.H3("Phase 4 — Eradication", style={"color": NEON}),
            html.P("Eradication removes the adversary’s presence. Analysts terminate malicious processes, delete or quarantine malicious files, remove unauthorized persistence mechanisms (registry keys, scheduled tasks, services), and reset credentials that may have been compromised. Validation steps confirm that the same indicators no longer appear and that no secondary payloads remain. Memory or disk artifacts are collected when deeper forensic analysis is required."),
            html.H3("Phase 5 — Recovery", style={"color": NEON}),
            html.P("Recovery restores affected systems to a known-good state. When necessary, systems are rebuilt from clean images or restored from verified offline backups. After restoration, enhanced monitoring is applied to detect any recurrence. Normal operations resume only after validation that the threat has been fully removed and that monitoring coverage remains intact."),
            html.H3("Phase 6 — Post-Incident Activity", style={"color": NEON}),
            html.P("After the incident is closed, a lessons-learned review examines the timeline, root cause, effectiveness of detection and response actions, and opportunities for improvement. Detection content may be updated, exclusions refined, and playbooks revised. High-quality annotated examples of both true positives and false positives are retained for knowledge sharing and for use in AI training or evaluation datasets. The final incident report includes a clear narrative, evidence references, actions taken, and residual risk."),
            html.H3("Documentation and Communication Standards", style={"color": GOLD}),
            html.P("Every investigation note and incident report must be precise and self-contained. Required elements include: observed behavior with supporting technical details (host, process, technique, hash, user, timestamp), classification rationale, actions taken and outcomes, scope of impact, and recommended next steps or residual risk. Language is factual and free of ambiguity so that peer reviewers, leadership, or downstream AI systems can accurately interpret the record."),
        ], style={"background": CARD, "padding": "20px", "border": f"1px solid {BORDER}", "borderRadius": "6px"})
    ])

def killchain_page():
    return html.Div([
        html.H1("CYBER KILL CHAIN", style={"color": TEXT}),
        html.P("Detailed mapping of endpoint detections to the Lockheed Martin Cyber Kill Chain, with operational implications for triage and response.", style={"color": "#8b949e"}),
        html.Div([
            html.H3("Stage 1 — Reconnaissance", style={"color": NEON}),
            html.P("Adversaries gather information about the target environment, often from external sources. Endpoint telemetry rarely captures pure reconnaissance. Analysts may see related activity only after the adversary has moved to delivery or exploitation. Awareness of this stage helps set expectations that early-stage activity may not generate endpoint alerts."),
            html.H3("Stage 2 — Weaponization", style={"color": NEON}),
            html.P("The adversary creates or customizes a malicious payload. This stage typically occurs outside the victim environment. Endpoint detections usually begin at delivery or exploitation. Understanding weaponization helps analysts recognize when a payload has been tailored for the organization."),
            html.H3("Stage 3 — Delivery", style={"color": NEON}),
            html.P("The weaponized payload is transmitted to the target. Common endpoint-visible techniques include spearphishing attachments (T1566.001) and malicious downloads. Analysts prioritize these detections because successful delivery is a prerequisite for later stages. Immediate actions include quarantining the attachment, blocking the sender or domain, and determining whether the payload was executed."),
            html.H3("Stage 4 — Exploitation", style={"color": NEON}),
            html.P("The delivered payload is executed, often by exploiting a vulnerability or by social engineering the user. Process execution alerts (for example, unexpected PowerShell or script host activity) frequently appear here. Analysts examine the process tree to confirm exploitation and to identify the initial access vector."),
            html.H3("Stage 5 — Installation", style={"color": NEON}),
            html.P("The adversary establishes persistence so that access survives reboots or user logoffs. Common techniques include registry run keys (T1547.001) and scheduled tasks (T1053.005). Detection of installation-stage activity indicates that the adversary intends to maintain a foothold. Containment should include removal of the persistence mechanism and validation that it does not reappear."),
            html.H3("Stage 6 — Command and Control", style={"color": NEON}),
            html.P("The compromised host communicates with adversary infrastructure. Network indicators and exfiltration-related techniques (T1041) often surface here. Analysts block known C2 domains and IP addresses and inspect outbound traffic from the affected host. Successful disruption of command and control limits the adversary’s ability to issue further instructions."),
            html.H3("Stage 7 — Actions on Objectives", style={"color": NEON}),
            html.P("The adversary pursues their ultimate goal: credential theft (T1003), lateral movement (T1021), data encryption (T1486), or data exfiltration. These later-stage techniques represent the highest business impact and receive the highest priority. Response focuses on rapid containment, credential reset, and restoration from clean backups when encryption has occurred."),
            html.H3("Operational Application During Triage", style={"color": GOLD}),
            html.P("Analysts use kill-chain stage awareness to prioritize work. Detections that map to Installation, Command and Control, or Actions on Objectives generally warrant faster response than pure delivery or early exploitation alerts, assuming equal severity. Documenting the assessed kill-chain stage in investigation notes improves clarity for peer review and for subsequent AI training annotation."),
        ], style={"background": CARD, "padding": "20px", "border": f"1px solid {BORDER}", "borderRadius": "6px"})
    ])

def navigator_page():
    return html.Div([
        html.H1("MITRE ATT&CK NAVIGATOR", style={"color": TEXT}),
        html.P("Observed techniques layer for export to the official Navigator.", style={"color": "#8b949e"}),
        html.Button("Download Navigator JSON", id="download-nav-btn", n_clicks=0, style={"padding": "8px 16px", "background": NEON, "color": DARK, "border": "none", "borderRadius": "4px"}),
        dcc.Download(id="download-nav-json"),
        html.Div(id="nav-preview", style={"marginTop": "16px", "background": CARD, "padding": "12px", "borderRadius": "6px"})
    ])

def nist_page():
    summary = df.groupby("MitreTechnique").size().reset_index(name="Count")
    summary["NIST"] = summary["MitreTechnique"].map(lambda t: ", ".join(nist_map.get(t, ["N/A"])))
    return html.Div([
        html.H1("NIST MAPPING", style={"color": TEXT}),
        dash_table.DataTable(id="nist-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="nist-detail")
    ])

def d3fend_page():
    summary = df.groupby("MitreTechnique").size().reset_index(name="Count")
    summary["D3FEND"] = summary["MitreTechnique"].map(lambda t: ", ".join(d3fend_map.get(t, ["N/A"])))
    return html.Div([
        html.H1("D3FEND COUNTERMEASURES", style={"color": TEXT}),
        dash_table.DataTable(id="d3fend-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="d3fend-detail")
    ])

def hosts_page():
    summary = df.groupby("Host").agg(Alerts=("AlertTitle", "count"), Critical=("Severity", lambda x: (x.isin(["Critical", "High"])).sum())).reset_index()
    return html.Div([
        html.H1("HOSTS", style={"color": TEXT}),
        dash_table.DataTable(id="hosts-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="hosts-detail")
    ])

def users_page():
    summary = df.groupby("User").size().reset_index(name="Alerts")
    return html.Div([
        html.H1("USERS", style={"color": TEXT}),
        dash_table.DataTable(id="users-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="users-detail")
    ])

def adversaries_page():
    summary = df.groupby("AdversaryGroup").size().reset_index(name="Alerts")
    return html.Div([
        html.H1("ADVERSARIES", style={"color": TEXT}),
        dash_table.DataTable(id="adv-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="adv-detail")
    ])

def vulns_page():
    summary = df[df["Vulnerability"] != "None"].groupby("Vulnerability").size().reset_index(name="Count")
    return html.Div([
        html.H1("VULNERABILITIES", style={"color": TEXT}),
        dash_table.DataTable(id="vulns-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="vulns-detail")
    ])

def processes_page():
    summary = df.groupby(["Host", "Process"]).size().reset_index(name="Count")
    return html.Div([
        html.H1("PROCESSES", style={"color": TEXT}),
        dash_table.DataTable(id="processes-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="processes-detail")
    ])

def detections_page():
    return html.Div([
        html.H1("DETECTIONS", style={"color": TEXT}),
        dash_table.DataTable(id="detections-table", data=df.head(50).to_dict("records"), columns=[{"name": c, "id": c} for c in ["Timestamp", "Host", "AlertTitle", "MitreTechnique", "Severity"]], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="detections-detail")
    ])

def mitre_page():
    summary = df.groupby(["MitreTechnique", "MitreTactic"]).size().reset_index(name="Count")
    summary["Description"] = summary["MitreTechnique"].map(mitre_desc)
    summary["NIST"] = summary["MitreTechnique"].map(lambda t: ", ".join(nist_map.get(t, ["N/A"])))
    return html.Div([
        html.H1("MITRE EXPLORER", style={"color": TEXT}),
        dash_table.DataTable(id="mitre-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="mitre-detail")
    ])

def intel_page():
    ioc = df["IOC"].value_counts().reset_index(); ioc.columns = ["IOC", "Count"]
    ioa = df["IOA"].value_counts().reset_index(); ioa.columns = ["IOA", "Count"]
    return html.Div([
        html.H1("THREAT INTEL", style={"color": TEXT}),
        html.H3("IOCs", style={"color": NEON}),
        dash_table.DataTable(id="ioc-table", data=ioc.to_dict("records"), columns=[{"name": c, "id": c} for c in ioc.columns], page_size=8, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="ioc-detail"),
        html.H3("IOAs", style={"color": NEON, "marginTop": "16px"}),
        dash_table.DataTable(id="ioa-table", data=ioa.to_dict("records"), columns=[{"name": c, "id": c} for c in ioa.columns], page_size=8, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="ioa-detail"),
        html.H3("External Enrichment (Simulated)", style={"color": GOLD, "marginTop": "20px"}),
        html.Div([
            html.P("VirusTotal: 12/72 detections on associated hashes. Community score: Malicious."),
            html.P("AbuseIPDB: 87% confidence of abuse on related C2 IPs. Reports from multiple sources."),
            html.P("AlienVault OTX: Pulses matching the observed domains and hashes."),
            html.P("SOC Radar: Elevated risk score for the associated adversary infrastructure."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px"})
    ])

def proctree_page():
    return html.Div([html.H1("PROCESS TREE", style={"color": TEXT}), html.Div(id="proctree-content"), dcc.Graph(id="proctree-graph")])

app.layout = html.Div([
    dcc.Location(id="url"),
    dcc.Store(id="drill-store", data={}),
    sidebar,
    html.Div(id="page-content", children=triage_page(), style={"marginLeft": "220px", "padding": "16px 24px"})
], style={"background": DARK, "color": TEXT, "minHeight": "100vh", "fontFamily": "-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"})

# ====================== CALLBACKS ======================
@app.callback(Output("page-content", "children"), Input("url", "pathname"))
def route(pathname):
    return {
        "/playbook": playbook_page(), "/irplan": irplan_page(), "/killchain": killchain_page(),
        "/navigator": navigator_page(), "/nist": nist_page(), "/d3fend": d3fend_page(),
        "/hosts": hosts_page(), "/users": users_page(), "/adversaries": adversaries_page(),
        "/vulns": vulns_page(), "/processes": processes_page(), "/detections": detections_page(),
        "/mitre": mitre_page(), "/intel": intel_page(), "/proctree": proctree_page(),
    }.get(pathname, triage_page())

@app.callback(Output("download-nav-json", "data"), Input("download-nav-btn", "n_clicks"), prevent_initial_call=True)
def download_navigator(n):
    if n:
        return dict(content=json.dumps({"name": "SOC-X Observed Techniques", "domain": "enterprise-attack", "techniques": []}, indent=2), filename="soc-x-navigator-layer.json")

@app.callback(
    Output("drill-store", "data"),
    [Input("alerts-table", "active_cell"), Input("clear-all-btn", "n_clicks"), Input("clear-selection-btn", "n_clicks")],
    [State("alerts-table", "data"), State("drill-store", "data")],
    prevent_initial_call=True
)
def handle_drill(active_cell, clear_all, clear_sel, table_data, current):
    ctx = callback_context
    if not ctx.triggered:
        return current or {}
    trigger = ctx.triggered[0]["prop_id"].split(".")[0]
    if trigger in ["clear-all-btn", "clear-selection-btn"]:
        return {}
    if active_cell and table_data:
        col = active_cell["column_id"]
        val = table_data[active_cell["row"]].get(col)
        if col in ["Host", "User", "Hash", "Process", "MitreTechnique", "SrcIP", "AdversaryGroup"] and val and str(val) not in ["N/A", "None"]:
            return {"field": col, "value": val}
    return current or {}

@app.callback(
    [Output("kpi-row", "children"), Output("severity-pie", "figure"), Output("group-bar", "figure"),
     Output("volume-line", "figure"), Output("tactic-line", "figure"), Output("alerts-table", "data"),
     Output("filter-status", "children"), Output("detail-panels", "children")],
    [Input("severity-filter", "value"), Input("status-filter", "value"), Input("group-filter", "value"),
     Input("technique-filter", "value"), Input("host-filter", "value"), Input("drill-store", "data")],
    prevent_initial_call=True
)
def update_dashboard(severity, status, group, technique, host, drill):
    filtered = get_filtered(drill, severity, status, group, technique, host)
    status_text = "All detections"
    if drill and isinstance(drill, dict) and drill.get("field"):
        status_text = f"{drill['field']}: {str(drill['value'])[:36]}"

    total = len(filtered)
    crit = len(filtered[filtered["Severity"].isin(["Critical", "High"])])
    open_c = len(filtered[filtered["Status"].isin(["Open", "Investigating"])])
    unique_hosts = filtered["Host"].nunique()
    unique_users = filtered["User"].nunique()

    kpis = html.Div([
        html.Div([html.Div("TOTAL"), html.H1(total, style={"color": TEXT, "margin": 0})], style={"display": "inline-block", "width": "18%", "background": CARD, "padding": "12px", "margin": "0 1%", "textAlign": "center", "border": f"1px solid {BORDER}", "borderRadius": "6px"}),
        html.Div([html.Div("CRIT/HIGH"), html.H1(crit, style={"color": RED, "margin": 0})], style={"display": "inline-block", "width": "18%", "background": CARD, "padding": "12px", "margin": "0 1%", "textAlign": "center", "border": f"1px solid {BORDER}", "borderRadius": "6px"}),
        html.Div([html.Div("OPEN"), html.H1(open_c, style={"color": GOLD, "margin": 0})], style={"display": "inline-block", "width": "18%", "background": CARD, "padding": "12px", "margin": "0 1%", "textAlign": "center", "border": f"1px solid {BORDER}", "borderRadius": "6px"}),
        html.Div([html.Div("ASSETS"), html.H1(unique_hosts, style={"color": NEON, "margin": 0})], style={"display": "inline-block", "width": "18%", "background": CARD, "padding": "12px", "margin": "0 1%", "textAlign": "center", "border": f"1px solid {BORDER}", "borderRadius": "6px"}),
        html.Div([html.Div("USERS"), html.H1(unique_users, style={"color": TEXT, "margin": 0})], style={"display": "inline-block", "width": "18%", "background": CARD, "padding": "12px", "margin": "0 1%", "textAlign": "center", "border": f"1px solid {BORDER}", "borderRadius": "6px"}),
    ])

    pie = px.pie(filtered, names="Severity", hole=0.55) if not filtered.empty else go.Figure()
    pie.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, hoverlabel=HOVER)
    gbar = px.bar(filtered["AdversaryGroup"].value_counts().reset_index(), x="AdversaryGroup", y="count") if not filtered.empty else go.Figure()
    gbar.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, hoverlabel=HOVER)
    if not filtered.empty:
        vol = filtered.set_index("Timestamp").resample("6h").size().reset_index(name="count")
        vline = px.line(vol, x="Timestamp", y="count", title="Alert Volume Over Time", markers=True)
        vline.update_traces(line=dict(width=2.5, color="#00d4ff"))
        vline.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, hoverlabel=HOVER, margin=dict(t=40, b=20), height=280)
    else:
        vline = go.Figure()

    if not filtered.empty:
        top_tactics = filtered["MitreTactic"].value_counts().head(5).index.tolist()
        tactic_df = filtered[filtered["MitreTactic"].isin(top_tactics)]
        tactic_trend = tactic_df.groupby([pd.Grouper(key="Timestamp", freq="4h"), "MitreTactic"]).size().reset_index(name="count")
        tline = px.line(tactic_trend, x="Timestamp", y="count", color="MitreTactic", title="Top Tactics Over Time", markers=True)
        tline.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1), margin=dict(t=50, b=20), hovermode="x unified", hoverlabel=HOVER, height=300)
        tline.update_traces(line=dict(width=2))
    else:
        tline = go.Figure()

    panels = []
    if drill and isinstance(drill, dict) and drill.get("value") and not filtered.empty:
        tech = filtered["MitreTechnique"].iloc[0] if "MitreTechnique" in filtered.columns else None
        rem = remediation_for(tech) if tech else remediation_for("")
        process_lines = [html.Div(f"{r['ParentProcess']}  →  {r['Process']}     {r['Host']}     {r['User']}", style={"fontFamily": "monospace", "fontSize": "12px", "padding": "3px 0"}) for _, r in filtered.head(8).iterrows()]
        tree_fig = make_process_tree_figure(filtered)
        panels = [
            html.Div([
                html.Div([
                    html.H3(f"{drill['field'].upper()}: {drill['value']}", style={"color": NEON, "marginTop": "0"}),
                    html.P(f"{len(filtered)} detections · {filtered['Host'].nunique()} hosts · {filtered['User'].nunique()} users", style={"color": "#8b949e"}),
                    html.H4("Process Tree", style={"color": RED, "marginBottom": "6px"}),
                    dcc.Graph(figure=tree_fig, style={"height": "320px"}),
                    html.Div(process_lines, style={"background": "#0d1117", "padding": "12px", "borderRadius": "4px", "border": f"1px solid {BORDER}", "marginTop": "8px"}),
                    html.H4("Technique Playbook", style={"color": GOLD, "marginTop": "12px"}),
                    html.Pre(rem, style={"whiteSpace": "pre-wrap", "fontFamily": "inherit", "fontSize": "12px", "lineHeight": "1.5", "margin": "0", "background": "#0d1117", "padding": "12px", "borderRadius": "4px"}),
                ], style={"width": "65%", "display": "inline-block", "verticalAlign": "top"}),
                html.Div([
                    html.H4("Details", style={"color": GOLD}),
                    html.P(f"Host: {filtered['Host'].iloc[0]}"),
                    html.P(f"User: {filtered['User'].iloc[0]}"),
                    html.P(f"Process: {filtered['Process'].iloc[0]}"),
                    html.P(f"Parent: {filtered['ParentProcess'].iloc[0]}"),
                    html.P(f"Technique: {filtered['MitreTechnique'].iloc[0]}"),
                    html.P(f"Adversary: {filtered['AdversaryGroup'].iloc[0]}"),
                    html.Hr(style={"borderColor": BORDER, "margin": "12px 0"}),
                    html.H4("IR Lifecycle", style={"color": NEON, "marginBottom": "6px"}),
                    html.P(f"Status: {filtered['Status'].iloc[0]}", style={"color": GOLD}),
                    html.P(f"Escalation: {filtered['EscalationLevel'].iloc[0]}"),
                    html.P(f"IR Phase: {filtered['IRPhase'].iloc[0]}"),
                    html.P(f"Incident ID: {filtered['IncidentID'].iloc[0]}"),
                    html.P(f"Time to Resolve: {filtered['TimeToResolveHours'].iloc[0] or 'N/A'} hrs"),
                    html.H5("Resolution Summary", style={"color": GOLD, "marginTop": "8px"}),
                    html.P(filtered["ResolutionSummary"].iloc[0], style={"fontSize": "12px", "background": "#0d1117", "padding": "8px", "borderRadius": "4px", "whiteSpace": "pre-wrap"}),
                ], style={"width": "32%", "display": "inline-block", "verticalAlign": "top", "paddingLeft": "16px", "borderLeft": f"1px solid {BORDER}"}),
            ])
        ]
    detail = html.Div(panels, style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px"}) if panels else html.P("Click a field in the queue to see process tree, details, and technique playbook.", style={"color": "#8b949e"})
    return kpis, pie, gbar, vline, tline, filtered.to_dict("records"), status_text, detail

@app.callback(Output("nist-detail", "children"), Input("nist-table", "active_cell"), State("nist-table", "data"), prevent_initial_call=True)
def nist_click(cell, data):
    if not cell or not data: return ""
    tech = data[cell["row"]]["MitreTechnique"]
    impacted = df[df["MitreTechnique"] == tech]
    return html.Div([html.H4(f"Impacted by {tech}", style={"color": NEON}), styled_table(impacted, ["Timestamp", "Host", "User", "AlertTitle", "Severity"], page_size=5)])

@app.callback(Output("d3fend-detail", "children"), Input("d3fend-table", "active_cell"), State("d3fend-table", "data"), prevent_initial_call=True)
def d3fend_click(cell, data):
    if not cell or not data: return ""
    tech = data[cell["row"]]["MitreTechnique"]
    impacted = df[df["MitreTechnique"] == tech]
    return html.Div([html.H4(f"Impacted by {tech}", style={"color": NEON}), styled_table(impacted, ["Timestamp", "Host", "User", "AlertTitle", "Severity"], page_size=5)])

@app.callback(Output("processes-detail", "children"), Input("processes-table", "active_cell"), State("processes-table", "data"), prevent_initial_call=True)
def processes_click(cell, data):
    if not cell or not data: return ""
    row = data[cell["row"]]
    host = row.get("Host")
    proc = row.get("Process")
    impacted = df[(df["Host"] == host) & (df["Process"] == proc)]
    return html.Div([html.H4(f"{proc} on {host}", style={"color": NEON}), styled_table(impacted, ["Timestamp", "User", "ParentProcess", "AlertTitle", "Severity"], page_size=5)])

@app.callback(Output("detections-detail", "children"), Input("detections-table", "active_cell"), State("detections-table", "data"), prevent_initial_call=True)
def detections_click(cell, data):
    if not cell or not data: return ""
    row = data[cell["row"]]
    host = row.get("Host")
    tech = row.get("MitreTechnique")
    filtered = df[(df["Host"] == host) & (df["MitreTechnique"] == tech)]
    tree_fig = make_process_tree_figure(filtered)
    rem = remediation_for(tech)
    process_lines = [html.Div(f"{r['ParentProcess']} → {r['Process']} | {r['User']}", style={"fontFamily": "monospace", "fontSize": "12px"}) for _, r in filtered.head(6).iterrows()]
    return html.Div([
        html.H4(f"Detection on {host}", style={"color": NEON}),
        dcc.Graph(figure=tree_fig),
        html.Div(process_lines, style={"background": "#0d1117", "padding": "10px", "marginTop": "8px", "borderRadius": "4px"}),
        html.H4("Technique Playbook", style={"color": GOLD}),
        html.Pre(rem, style={"whiteSpace": "pre-wrap", "fontSize": "12px", "background": "#0d1117", "padding": "10px", "borderRadius": "4px"})
    ])

@app.callback(Output("adv-detail", "children"), Input("adv-table", "active_cell"), State("adv-table", "data"), prevent_initial_call=True)
def adv_click(cell, data):
    if not cell or not data: return ""
    group = data[cell["row"]]["AdversaryGroup"]
    gdf = df[df["AdversaryGroup"] == group]
    return html.Div([
        html.H4(group, style={"color": NEON}),
        html.P(groups.get(group, "")),
        html.H5("Impacted Hosts & Users", style={"color": GOLD}),
        styled_table(gdf, ["Timestamp", "Host", "User", "AlertTitle", "MitreTechnique"], page_size=5),
        html.H5("Adversary Profile", style={"color": GOLD, "marginTop": "12px"}),
        html.P(groups.get(group, "No detailed profile available."))
    ])

@app.callback(Output("vulns-detail", "children"), Input("vulns-table", "active_cell"), State("vulns-table", "data"), prevent_initial_call=True)
def vuln_click(cell, data):
    if not cell or not data: return ""
    vuln = data[cell["row"]]["Vulnerability"]
    details = vuln_details.get(vuln, {})
    impacted = df[df["Vulnerability"] == vuln]
    return html.Div([
        html.H4(vuln, style={"color": NEON}),
        html.P(f"CVSS: {details.get('cvss', 'N/A')}  |  Expert Score: {details.get('expert', 'N/A')}", style={"color": GOLD}),
        html.P(details.get("desc", "")),
        html.P(f"Impact: {details.get('impact', '')}"),
        html.P(f"Patch Status: {details.get('patch', '')}"),
        html.H5("Remediation if Patch Available", style={"color": GOLD}),
        html.P(details.get("remediation_patch", "")),
        html.H5("Remediation if Patch Not Available", style={"color": GOLD}),
        html.P(details.get("remediation_no_patch", "")),
        html.H5("Impacted Assets", style={"color": GOLD}),
        styled_table(impacted, ["Timestamp", "Host", "User", "AlertTitle"], page_size=5)
    ])

@app.callback(Output("hosts-detail", "children"), Input("hosts-table", "active_cell"), State("hosts-table", "data"), prevent_initial_call=True)
def host_click(cell, data):
    if not cell or not data: return ""
    host = data[cell["row"]]["Host"]
    host_df = df[df["Host"] == host]
    return html.Div([html.H4(host, style={"color": NEON}), html.P(f"Users: {', '.join(host_df['User'].unique()[:6])}"), html.P(f"Vulns: {', '.join(host_df[host_df['Vulnerability']!='None']['Vulnerability'].unique()) or 'None'}"), styled_table(host_df, ["Timestamp", "AlertTitle", "Severity", "User", "MitreTechnique"], page_size=5)])

@app.callback(Output("users-detail", "children"), Input("users-table", "active_cell"), State("users-table", "data"), prevent_initial_call=True)
def user_click(cell, data):
    if not cell or not data: return ""
    user = data[cell["row"]]["User"]
    return html.Div([html.H4(user, style={"color": NEON}), styled_table(df[df["User"] == user], ["Timestamp", "Host", "AlertTitle"], page_size=5)])

@app.callback(Output("mitre-detail", "children"), Input("mitre-table", "active_cell"), State("mitre-table", "data"), prevent_initial_call=True)
def mitre_click(cell, data):
    if not cell or not data: return ""
    tech = data[cell["row"]]["MitreTechnique"]
    return html.Div([html.H4(tech, style={"color": NEON}), html.P(mitre_desc.get(tech, "")), html.P(remediation_for(tech)), styled_table(df[df["MitreTechnique"] == tech], ["Timestamp", "Host", "AlertTitle"], page_size=5)])

@app.callback(Output("ioc-detail", "children"), Input("ioc-table", "active_cell"), State("ioc-table", "data"), prevent_initial_call=True)
def ioc_click(cell, data):
    if not cell or not data: return ""
    ioc = data[cell["row"]]["IOC"]
    return html.Div([html.H4(ioc, style={"color": NEON}), styled_table(df[df["IOC"] == ioc], ["Timestamp", "Host", "AlertTitle"], page_size=5)])

@app.callback(Output("ioa-detail", "children"), Input("ioa-table", "active_cell"), State("ioa-table", "data"), prevent_initial_call=True)
def ioa_click(cell, data):
    if not cell or not data: return ""
    ioa = data[cell["row"]]["IOA"]
    return html.Div([html.H4(ioa, style={"color": NEON}), styled_table(df[df["IOA"] == ioa], ["Timestamp", "Host", "AlertTitle"], page_size=5)])

@app.callback(Output("proctree-content", "children"), Input("drill-store", "data"))
def update_proctree(drill):
    filtered = get_filtered(drill)
    if filtered.empty or not drill or not drill.get("value"):
        return html.P("Drill first on Triage Queue.", style={"color": "#8b949e"})
    lines = [html.Div(f"{r['ParentProcess']} → {r['Process']} | {r['Host']} | {r['AlertTitle']}", style={"fontFamily": "monospace"}) for _, r in filtered.head(10).iterrows()]
    return html.Div([html.H3(str(drill["value"]), style={"color": NEON}), html.Div(lines, style={"background": CARD, "padding": "12px"})])

@app.callback(Output("proctree-graph", "figure"), Input("drill-store", "data"))
def update_proctree_graph(drill):
    return make_process_tree_figure(get_filtered(drill))

@app.callback(
    Output("nav-links", "children"),
    Input("url", "pathname")
)
def update_nav(pathname):
    links = []
    for name, path in nav_items:
        is_active = (pathname == path) or (pathname == "/" and path == "/")
        links.append(
            dcc.Link(
                name,
                href=path,
                style={
                    "display": "block",
                    "padding": "9px 14px",
                    "color": NEON if is_active else TEXT,
                    "textDecoration": "none",
                    "fontSize": "13px",
                    "background": "#161b22" if is_active else "transparent",
                    "borderLeft": f"3px solid {NEON}" if is_active else "3px solid transparent",
                    "fontWeight": "600" if is_active else "400",
                }
            )
        )
    return links

if __name__ == "__main__":
    app.run(debug=True, port=8050)

server = app.server
