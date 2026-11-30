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
    *[dcc.Link(name, href=path, style={"display": "block", "padding": "9px 14px", "color": TEXT, "textDecoration": "none", "fontSize": "13px"}) for name, path in nav_items]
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
                html.Button("CLEAR ALL FILTERS", id="clear-all-btn", n_clicks=0, style={"background": CARD, "color": NEON, "border": f"1px solid {NEON}", "padding": "8px", "width": "100%", "cursor": "pointer", "fontSize": "12px", "marginTop": "4px"}),
                html.Div(id="filter-status", style={"marginTop": "10px", "color": NEON, "fontSize": "12px"})
            ], style={"width": "18%", "display": "inline-block", "verticalAlign": "top", "paddingRight": "10px"}),
            html.Div([dcc.Graph(id="severity-pie", style={"height": "280px"})], style={"width": "40%", "display": "inline-block"}),
            html.Div([dcc.Graph(id="group-bar", style={"height": "280px"})], style={"width": "40%", "display": "inline-block"}),
        ], style={"marginBottom": "8px"}),
        html.Div([dcc.Graph(id="volume-line", style={"height": "300px"})], style={"marginBottom": "12px"}),
        html.Div([dcc.Graph(id="tactic-line", style={"height": "380px"})]),
        html.H4("DETECTION QUEUE", style={"color": TEXT, "marginTop": "16px"}),
        html.Button("CLEAR SELECTION", id="clear-selection-btn", n_clicks=0, style={"background": CARD, "color": GOLD, "border": f"1px solid {GOLD}", "padding": "6px 12px", "cursor": "pointer", "fontSize": "12px", "marginBottom": "8px"}),
        dash_table.DataTable(id="alerts-table", columns=[{"name": c, "id": c} for c in ["Timestamp", "AlertTitle", "Severity", "MitreTechnique", "Host", "User", "Hash", "Process", "SrcIP", "AdversaryGroup", "Status"]], page_size=6, style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}", "padding": "7px", "fontSize": "12px"}, style_header={"backgroundColor": "#0d1117", "color": NEON, "fontWeight": "600"}),
        html.Div(id="detail-panels", style={"marginTop": "18px"}),
    ])

def playbook_page():
    return html.Div([
        html.H1("DETECTION TRIAGE PLAYBOOK (SOP)", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Action-oriented standard operating procedure for endpoint detection triage. Technique-specific steps are applied automatically in the triage detail panel.", style={"color": "#8b949e", "marginBottom": "16px"}),
        html.Div([
            html.H3("1. Intake & Immediate Prioritization (First 5 minutes)", style={"color": NEON}),
            html.P("Confirm severity, technique, host, user, and timestamp. Critical/High items move to the front of the queue. Note parent process and any hash or IP. Assign the detection to an analyst and open a ticket if required by policy."),
            html.H3("2. Process Tree & Execution Context", style={"color": NEON}),
            html.P("Review the parent→child relationship. Unexpected parents (e.g., services.exe spawning powershell.exe) elevate priority. Capture the full command line if available. Check for living-off-the-land binaries."),
            html.H3("3. User & Host Behavioral Analysis", style={"color": NEON}),
            html.P("Does the activity match the user’s role and normal working hours? Is the host a high-value asset or jump server? Check recent logons and privilege usage for the account."),
            html.H3("4. Environmental Scoping", style={"color": NEON}),
            html.P("Search the entire environment for the same technique, hash, user, domain, or IP. Identify the blast radius. Document every additional host or user discovered."),
            html.H3("5. Threat Intelligence Enrichment", style={"color": NEON}),
            html.P("Review adversary group attribution. Check VirusTotal / AbuseIPDB style reputation for hashes and IPs. Note any industry targeting or known TTPs that match the observed activity."),
            html.H3("6. Classification & Immediate Containment", style={"color": NEON}),
            html.P("Classify as True Positive, False Positive, or Benign. For True Positive: isolate the host if high risk, terminate malicious processes, and block indicators. Document every action with timestamps."),
            html.H3("7. Technique-Specific Remediation", style={"color": NEON}),
            html.P("Apply the technique-aware remediation steps shown in the triage detail panel. These steps are tailored to the MITRE technique observed."),
            html.H3("8. Documentation & Handoff", style={"color": NEON}),
            html.P("Record classification, actions taken, and residual risk. Update the ticket. Prepare an annotated example for knowledge transfer or AI training if the detection is high-quality."),
        ], style={"background": CARD, "padding": "24px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "lineHeight": "1.75"})
    ])

def irplan_page():
    return html.Div([
        html.H1("INCIDENT RESPONSE PLAN (NIST SP 800-61r2)", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Detailed operational guidance aligned to the NIST incident response lifecycle. Use this as the authoritative reference during active incidents.", style={"color": "#8b949e", "marginBottom": "16px"}),
        html.Div([
            html.H3("Phase 1 — Preparation", style={"color": NEON}),
            html.P("Ensure EDR sensors are healthy and coverage is complete. Maintain current playbooks, communication trees, and escalation paths. Conduct tabletop exercises. Verify offline backups and privileged access management. Pre-stage forensic tooling and jump hosts."),
            html.H3("Phase 2 — Detection and Analysis", style={"color": NEON}),
            html.P("Triage alerts using the Detection Triage Playbook. Enrich with process trees, user context, and threat intelligence. Establish the full scope by pivoting on hosts, users, hashes, and techniques. Document the timeline and initial classification."),
            html.H3("Phase 3 — Containment", style={"color": NEON}),
            html.P("Isolate affected hosts via EDR network containment. Block malicious hashes, domains, and IPs at the perimeter and on endpoints. Disable compromised accounts. Implement temporary network segmentation if lateral movement is confirmed."),
            html.H3("Phase 4 — Eradication", style={"color": NEON}),
            html.P("Remove persistence mechanisms (registry run keys, scheduled tasks, services). Reset credentials for all affected accounts and service accounts. Hunt for and remove any remaining malicious files or processes. Verify the environment is clean."),
            html.H3("Phase 5 — Recovery", style={"color": NEON}),
            html.P("Restore systems from known-good offline or immutable backups. Validate integrity before returning systems to production. Monitor closely for re-infection. Communicate status to stakeholders."),
            html.H3("Phase 6 — Post-Incident Activity", style={"color": NEON}),
            html.P("Conduct a lessons-learned session. Update playbooks and detection content based on findings. Produce annotated examples suitable for AI training and knowledge transfer. Measure and report on response metrics."),
        ], style={"background": CARD, "padding": "24px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "lineHeight": "1.75"})
    ])

def killchain_page():
    return html.Div([
        html.H1("CYBER KILL CHAIN — ENDPOINT PERSPECTIVE", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Operational mapping of endpoint detections to the Lockheed Martin Cyber Kill Chain. Use this to understand adversary progression and prioritize response.", style={"color": "#8b949e", "marginBottom": "16px"}),
        html.Div([
            html.H3("Stage 1 — Reconnaissance", style={"color": NEON}),
            html.P("External scanning and OSINT. Limited direct endpoint visibility. Monitor for anomalous inbound probes that may precede targeted activity."),
            html.H3("Stage 2 — Weaponization", style={"color": NEON}),
            html.P("Creation of malicious documents or payloads. Not typically visible on the endpoint until delivery."),
            html.H3("Stage 3 — Delivery", style={"color": NEON}),
            html.P("Spearphishing attachments (T1566.001) and malicious downloads. Quarantine the attachment, determine whether it was executed, and search for the same hash across the environment."),
            html.H3("Stage 4 — Exploitation", style={"color": NEON}),
            html.P("Execution of the payload. Review process trees and parent-child relationships. PowerShell, rundll32, and WMI abuse are common at this stage."),
            html.H3("Stage 5 — Installation", style={"color": NEON}),
            html.P("Persistence via registry run keys (T1547.001), scheduled tasks (T1053.005), or services. Remove unauthorized persistence and validate it does not reappear."),
            html.H3("Stage 6 — Command and Control", style={"color": NEON}),
            html.P("Outbound C2 communication (T1041). Block the domain/IP, inspect related processes, and collect network artifacts."),
            html.H3("Stage 7 — Actions on Objectives", style={"color": NEON}),
            html.P("Credential theft (T1003.001), lateral movement (T1021.001), ransomware (T1486), or data exfiltration. Highest priority. Isolate hosts and force credential resets immediately."),
        ], style={"background": CARD, "padding": "24px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "lineHeight": "1.75"})
    ])

def navigator_page():
    matrix = df.groupby(["MitreTactic", "MitreTechnique"]).size().reset_index(name="Count")
    fig = px.density_heatmap(matrix, x="MitreTechnique", y="MitreTactic", z="Count", color_continuous_scale="Blues", title="MITRE ATT&CK Navigator-Style Heatmap")
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, xaxis_tickangle=-45, height=480, hoverlabel=HOVER)
    return html.Div([html.H1("MITRE ATT&CK NAVIGATOR", style={"color": TEXT}), dcc.Graph(figure=fig), html.Button("Download Navigator Layer JSON", id="download-nav-btn", n_clicks=0, style={"background": CARD, "color": NEON, "border": f"1px solid {NEON}", "padding": "10px 16px", "cursor": "pointer", "marginTop": "10px"}), dcc.Download(id="download-nav-json")])

def nist_page():
    rows = []
    for tech, controls in nist_map.items():
        for c in controls:
            rows.append({"Technique": tech, "Control": c, "Implementation Guidance": nist_impl.get(c, "Implement and monitor per organizational policy.")})
    mapping_df = pd.DataFrame(rows)
    return html.Div([
        html.H1("NIST CONTROLS — IMPLEMENTATION DETAILS", style={"color": TEXT}),
        dash_table.DataTable(id="nist-table", data=mapping_df.to_dict("records"), columns=[{"name": c, "id": c} for c in mapping_df.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="nist-detail", style={"marginTop": "16px"})
    ])

def d3fend_page():
    rows = []
    for tech, counters in d3fend_map.items():
        for c in counters:
            rows.append({"Technique": tech, "D3FEND Countermeasure": c, "Description": mitre_desc.get(tech, "")})
    d3_df = pd.DataFrame(rows)
    return html.Div([
        html.H1("MITRE D3FEND MAPPINGS", style={"color": TEXT}),
        dash_table.DataTable(id="d3fend-table", data=d3_df.to_dict("records"), columns=[{"name": c, "id": c} for c in d3_df.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="d3fend-detail", style={"marginTop": "16px"})
    ])

def hosts_page():
    summary = df.groupby("Host").agg(Alerts=("AlertTitle", "count"), Critical=("Severity", lambda x: (x == "Critical").sum()), Users=("User", "nunique"), Vulns=("Vulnerability", lambda x: (x != "None").sum())).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("HOSTS", style={"color": TEXT}), dash_table.DataTable(id="hosts-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=12, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}), html.Div(id="hosts-detail")])

def users_page():
    summary = df.groupby("User").agg(Alerts=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("USERS", style={"color": TEXT}), dash_table.DataTable(id="users-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=12, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}), html.Div(id="users-detail")])

def adversaries_page():
    summary = df.groupby("AdversaryGroup").agg(Alerts=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("ADVERSARIES", style={"color": TEXT}), dash_table.DataTable(id="adv-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=8, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}), html.Div(id="adv-detail")])

def vulns_page():
    vdf = df[df["Vulnerability"] != "None"]
    summary = vdf.groupby("Vulnerability").agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index()
    return html.Div([html.H1("VULNERABILITIES", style={"color": TEXT}), dash_table.DataTable(id="vulns-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}), html.Div(id="vulns-detail")])

def processes_page():
    return html.Div([
        html.H1("PROCESSES", style={"color": TEXT}),
        dash_table.DataTable(id="processes-table", data=df.to_dict("records"), columns=[{"name": c, "id": c} for c in ["Timestamp", "Host", "User", "Process", "ParentProcess", "AlertTitle", "Severity"]], page_size=12, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="processes-detail", style={"marginTop": "16px"})
    ])

def detections_page():
    return html.Div([
        html.H1("DETECTIONS", style={"color": TEXT}),
        dash_table.DataTable(id="detections-table", data=df.to_dict("records"), columns=[{"name": c, "id": c} for c in ["Timestamp", "AlertTitle", "Severity", "MitreTechnique", "Host", "User", "Hash", "Process", "AdversaryGroup", "Status"]], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="detections-detail", style={"marginTop": "16px"})
    ])

def mitre_page():
    summary = df.groupby(["MitreTechnique", "MitreTactic", "AlertTitle"]).size().reset_index(name="Count").sort_values("Count", ascending=False)
    summary["Description"] = summary["MitreTechnique"].map(mitre_desc)
    summary["NIST"] = summary["MitreTechnique"].map(lambda t: ", ".join(nist_map.get(t, ["N/A"])))
    return html.Div([html.H1("MITRE EXPLORER", style={"color": TEXT}), dash_table.DataTable(id="mitre-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in ["MitreTechnique", "MitreTactic", "AlertTitle", "Count", "Description", "NIST"]], page_size=10, style_cell={"backgroundColor": CARD, "color": TEXT}, style_header={"backgroundColor": "#0d1117", "color": NEON}), html.Div(id="mitre-detail")])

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
    vline = px.line(filtered.set_index("Timestamp").resample("1h").size().reset_index(name="count"), x="Timestamp", y="count", title="Alert Volume Over Time") if not filtered.empty else go.Figure()
    vline.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, hoverlabel=HOVER)

    if not filtered.empty:
        top_tactics = filtered["MitreTactic"].value_counts().head(5).index.tolist()
        tactic_df = filtered[filtered["MitreTactic"].isin(top_tactics)]
        tactic_trend = tactic_df.groupby([pd.Grouper(key="Timestamp", freq="4h"), "MitreTactic"]).size().reset_index(name="count")
        tline = px.line(tactic_trend, x="Timestamp", y="count", color="MitreTactic", title="Top Tactics Over Time", markers=True)
        tline.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1), margin=dict(t=60, b=20), hovermode="x unified", hoverlabel=HOVER)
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
    tech = data[cell["row"]]["Technique"]
    impacted = df[df["MitreTechnique"] == tech]
    return html.Div([html.H4(f"Impacted by {tech}", style={"color": NEON}), styled_table(impacted, ["Timestamp", "Host", "User", "AlertTitle", "Severity"], page_size=5)])

@app.callback(Output("d3fend-detail", "children"), Input("d3fend-table", "active_cell"), State("d3fend-table", "data"), prevent_initial_call=True)
def d3fend_click(cell, data):
    if not cell or not data: return ""
    tech = data[cell["row"]]["Technique"]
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
    users_list = gdf["User"].unique().tolist()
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

if __name__ == "__main__":
    app.run(debug=True, port=8050)

server = app.server
