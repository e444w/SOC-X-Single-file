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
    "Scattered Spider": "Identity-centric group known for social engineering, help-desk vishing, and MFA bypass techniques.",
    "LockBit Affiliate": "Ransomware affiliate ecosystem using living-off-the-land binaries and rapid encryption routines.",
    "APT29 (Cozy Bear)": "Highly sophisticated state-aligned actor with strong operational security and long-dwell techniques.",
    "FIN7": "Financially motivated group historically focused on payment card data and credential harvesting.",
    "Unknown / Unattributed": "Activity that has not been confidently linked to a known adversary cluster."
}

users = [f"corp\\user{i:02d}" for i in range(1, 24)] + ["corp\\admin", "corp\\svc_backup", "corp\\helpdesk", "local\\administrator"]
vulns = ["CVE-2024-21412 (Critical SmartScreen Bypass)", "CVE-2023-36884 (Office RCE)", "CVE-2024-38063 (Windows TCP/IP RCE)", "CVE-2023-23397 (Outlook Privilege Escalation)", "None", "None", "None", "None"]

def safe_hash():
    return hashlib.sha256(str(random.randint(10**12, 10**18)).encode()).hexdigest()

df = pd.DataFrame({
    "Timestamp": pd.date_range(end=pd.Timestamp.now(), periods=n, freq="12min"),
    "AlertTitle": np.random.choice(titles, n),
    "MitreTechnique": np.random.choice(techniques, n),
    "MitreTactic": np.random.choice(tactics, n),
    "Severity": np.random.choice(["Critical", "High", "Medium", "Low"], n, p=[0.07, 0.21, 0.43, 0.29]),
    "Host": np.random.choice([f"WKSTN-{i:03d}" for i in range(1, 36)], n),
    "User": np.random.choice(users, n),
    "Status": np.random.choice(["Open", "Investigating", "Resolved", "False Positive"], n, p=[0.16, 0.27, 0.41, 0.16]),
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

app = dash.Dash(__name__, suppress_callback_exceptions=True)
app.title = "SOC-X · OffensiveCyber"

nav_items = [
    ("Triage Queue", "/"),
    ("Playbook", "/playbook"),
    ("IR Plan", "/irplan"),
    ("Cyber Kill Chain", "/killchain"),
    ("MITRE Navigator", "/navigator"),
    ("NIST Mapping", "/nist"),
    ("D3FEND", "/d3fend"),
    ("Hosts", "/hosts"),
    ("Users", "/users"),
    ("Processes", "/processes"),
    ("Adversaries", "/adversaries"),
    ("Vulnerabilities", "/vulns"),
    ("Detections", "/detections"),
    ("MITRE Explorer", "/mitre"),
    ("Threat Intel", "/intel"),
    ("Process Tree", "/proctree"),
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
        filter_action="native",
        sort_action="native",
        style_table={"overflowX": "auto"},
    )
    if id is not None:
        kwargs["id"] = id
    return dash_table.DataTable(**kwargs)

def get_filtered(drill, severity=None, status=None, group=None, technique=None, host=None):
    filtered = df.copy()
    if severity and severity != "All":
        filtered = filtered[filtered["Severity"] == severity]
    if status and status != "All":
        filtered = filtered[filtered["Status"] == status]
    if group and group != "All":
        filtered = filtered[filtered["AdversaryGroup"] == group]
    if technique and technique != "All":
        filtered = filtered[filtered["MitreTechnique"] == technique]
    if host and host != "All":
        filtered = filtered[filtered["Host"] == host]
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

def generate_navigator_layer():
    counts = df["MitreTechnique"].value_counts().to_dict()
    techniques_list = []
    for tech, count in counts.items():
        techniques_list.append({
            "techniqueID": tech,
            "score": min(count, 100),
            "color": "#ff4d6d" if count > 20 else "#00d4ff",
            "comment": mitre_desc.get(tech, ""),
            "enabled": True
        })
    layer = {
        "name": "SOC-X Observed Techniques",
        "versions": {"attack": "14", "navigator": "4.9", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Generated from SOC-X (OffensiveCyber) on {datetime.now().strftime('%Y-%m-%d')}",
        "filters": {"platforms": ["Windows"]},
        "sorting": 0,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "techniques": techniques_list,
        "gradient": {"colors": ["#ffffff", "#00d4ff", "#ff4d6d"], "minValue": 0, "maxValue": 100},
        "legendItems": [],
        "metadata": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#161b22",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False
    }
    return json.dumps(layer, indent=2)

# ====================== PAGES ======================
def triage_page():
    return html.Div([
        html.H1("DETECTION TRIAGE", style={"color": TEXT, "fontWeight": "500", "fontSize": "22px"}),
        html.P("Click any Host, User, Hash, Process, Technique, SrcIP, or Adversary Group to drill down.", style={"color": "#8b949e"}),
        html.Div(id="kpi-row", style={"marginBottom": "12px"}),
        html.Div([
            html.Div([
                dcc.Dropdown(id="severity-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Severity"].unique())], value="All", placeholder="Severity", style={"marginBottom": "6px"}),
                dcc.Dropdown(id="status-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Status"].unique())], value="All", placeholder="Status", style={"marginBottom": "6px"}),
                dcc.Dropdown(id="group-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["AdversaryGroup"].unique())], value="All", placeholder="Adversary Group", style={"marginBottom": "6px"}),
                dcc.Dropdown(id="technique-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["MitreTechnique"].unique())], value="All", placeholder="Technique", style={"marginBottom": "6px"}),
                dcc.Dropdown(id="host-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Host"].unique())], value="All", placeholder="Host", style={"marginBottom": "6px"}),
                html.Button("CLEAR ALL FILTERS", id="clear-all-btn", n_clicks=0, style={"background": CARD, "color": NEON, "border": f"1px solid {NEON}", "padding": "8px", "width": "100%", "cursor": "pointer", "fontSize": "12px", "marginTop": "4px"}),
                html.Div(id="filter-status", style={"marginTop": "10px", "color": NEON, "fontSize": "12px"})
            ], style={"width": "22%", "display": "inline-block", "verticalAlign": "top", "paddingRight": "10px"}),
            dcc.Graph(id="severity-pie", style={"width": "39%", "display": "inline-block"}),
            dcc.Graph(id="group-bar", style={"width": "39%", "display": "inline-block"}),
        ], style={"marginBottom": "8px"}),
        html.Div([
            dcc.Graph(id="volume-line", style={"width": "50%", "display": "inline-block"}),
            dcc.Graph(id="tactic-line", style={"width": "50%", "display": "inline-block"}),
        ]),
        html.H4("DETECTION QUEUE", style={"color": TEXT, "marginTop": "8px"}),
        dash_table.DataTable(
            id="alerts-table",
            columns=[{"name": c, "id": c} for c in ["Timestamp", "AlertTitle", "Severity", "MitreTechnique", "Host", "User", "Hash", "Process", "SrcIP", "AdversaryGroup", "Status"]],
            page_size=6,
            style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}", "padding": "7px", "fontSize": "12px"},
            style_header={"backgroundColor": "#0d1117", "color": NEON, "fontWeight": "600"},
        ),
        html.Div(id="detail-panels", style={"marginTop": "18px"}),
    ])

def playbook_page():
    return html.Div([
        html.H1("DETECTION TRIAGE PLAYBOOK", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Comprehensive operational reference for demonstrating endpoint detection and response workflows, investigation methodology, classification, remediation, and high-quality documentation suitable for knowledge transfer and AI training annotation.", style={"color": "#8b949e", "marginBottom": "16px"}),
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
        ], style={"background": CARD, "padding": "24px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "lineHeight": "1.7"})
    ])

def irplan_page():
    return html.Div([
        html.H1("INCIDENT RESPONSE PLAN", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Detailed incident response framework aligned to NIST SP 800-61r2 and tailored for endpoint detection and response operations.", style={"color": "#8b949e", "marginBottom": "16px"}),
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
            html.H3("Documentation and Communication Standards", style={"color": NEON}),
            html.P("Every investigation note and incident report must be precise and self-contained. Required elements include: observed behavior with supporting technical details (host, process, technique, hash, user, timestamp), classification rationale, actions taken and outcomes, scope of impact, and recommended next steps or residual risk. Language is factual and free of ambiguity so that peer reviewers, leadership, or downstream AI systems can accurately interpret the record."),
        ], style={"background": CARD, "padding": "24px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "lineHeight": "1.7"})
    ])

def killchain_page():
    return html.Div([
        html.H1("CYBER KILL CHAIN", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Detailed mapping of endpoint detections to the Lockheed Martin Cyber Kill Chain, with operational implications for triage and response.", style={"color": "#8b949e", "marginBottom": "16px"}),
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
            html.H3("Operational Application During Triage", style={"color": NEON}),
            html.P("Analysts use kill-chain stage awareness to prioritize work. Detections that map to Installation, Command and Control, or Actions on Objectives generally warrant faster response than pure delivery or early exploitation alerts, assuming equal severity. Documenting the assessed kill-chain stage in investigation notes improves clarity for peer review and for subsequent AI training annotation."),
        ], style={"background": CARD, "padding": "24px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "lineHeight": "1.7"})
    ])

def navigator_page():
    matrix = df.groupby(["MitreTactic", "MitreTechnique"]).size().reset_index(name="Count")
    fig = px.density_heatmap(matrix, x="MitreTechnique", y="MitreTactic", z="Count", color_continuous_scale="Blues", title="MITRE ATT&CK Navigator-Style Heatmap")
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, xaxis_tickangle=-45, height=480)
    return html.Div([
        html.H1("MITRE ATT&CK NAVIGATOR", style={"color": TEXT}),
        html.P("Export a layer JSON to import into the official ATT&CK Navigator.", style={"color": "#8b949e"}),
        dcc.Graph(figure=fig),
        html.Button("Download Navigator Layer JSON", id="download-nav-btn", n_clicks=0, style={"background": CARD, "color": NEON, "border": f"1px solid {NEON}", "padding": "10px 16px", "cursor": "pointer", "marginTop": "10px"}),
        dcc.Download(id="download-nav-json")
    ])

def nist_page():
    rows = []
    for tech, controls in nist_map.items():
        for c in controls:
            rows.append({"Technique": tech, "Control": c, "Implementation Guidance": nist_impl.get(c, "Implement and monitor per organizational policy.")})
    mapping_df = pd.DataFrame(rows)
    return html.Div([
        html.H1("NIST CONTROLS — IMPLEMENTATION DETAILS", style={"color": TEXT}),
        html.P("Illustrative mapping with practical implementation guidance for observed techniques.", style={"color": "#8b949e"}),
        styled_table(mapping_df, ["Technique", "Control", "Implementation Guidance"], page_size=12)
    ])

def d3fend_page():
    rows = []
    for tech, counters in d3fend_map.items():
        for c in counters:
            rows.append({"Technique": tech, "D3FEND Countermeasure": c, "Description": mitre_desc.get(tech, "")})
    d3_df = pd.DataFrame(rows)
    return html.Div([
        html.H1("MITRE D3FEND MAPPINGS", style={"color": TEXT}),
        html.P("Defensive countermeasures aligned to observed ATT&CK techniques.", style={"color": "#8b949e"}),
        styled_table(d3_df, ["Technique", "D3FEND Countermeasure", "Description"], page_size=12)
    ])

def hosts_page():
    summary = df.groupby("Host").agg(Alerts=("AlertTitle","count"), Critical=("Severity", lambda x: (x=="Critical").sum())).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("HOSTS", style={"color": TEXT}), dash_table.DataTable(id="hosts-table", data=summary.to_dict("records"), columns=[{"name":c,"id":c} for c in summary.columns], page_size=12, style_cell={"backgroundColor":CARD,"color":TEXT}, style_header={"backgroundColor":"#0d1117","color":NEON}), html.Div(id="hosts-detail")])

def users_page():
    summary = df.groupby("User").agg(Alerts=("AlertTitle","count"), Hosts=("Host","nunique")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("USERS", style={"color": TEXT}), dash_table.DataTable(id="users-table", data=summary.to_dict("records"), columns=[{"name":c,"id":c} for c in summary.columns], page_size=12, style_cell={"backgroundColor":CARD,"color":TEXT}, style_header={"backgroundColor":"#0d1117","color":NEON}), html.Div(id="users-detail")])

def adversaries_page():
    summary = df.groupby("AdversaryGroup").agg(Alerts=("AlertTitle","count"), Hosts=("Host","nunique")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("ADVERSARIES", style={"color": TEXT}), dash_table.DataTable(id="adv-table", data=summary.to_dict("records"), columns=[{"name":c,"id":c} for c in summary.columns], page_size=8, style_cell={"backgroundColor":CARD,"color":TEXT}, style_header={"backgroundColor":"#0d1117","color":NEON}), html.Div(id="adv-detail")])

def vulns_page():
    vdf = df[df["Vulnerability"]!="None"]
    summary = vdf.groupby("Vulnerability").agg(Count=("AlertTitle","count"), Hosts=("Host","nunique")).reset_index()
    return html.Div([html.H1("VULNERABILITIES", style={"color": TEXT}), dash_table.DataTable(id="vulns-table", data=summary.to_dict("records"), columns=[{"name":c,"id":c} for c in summary.columns], page_size=10, style_cell={"backgroundColor":CARD,"color":TEXT}, style_header={"backgroundColor":"#0d1117","color":NEON}), html.Div(id="vulns-detail")])

def processes_page():
    return html.Div([html.H1("PROCESSES", style={"color": TEXT}), styled_table(df, ["Timestamp","Host","User","Process","ParentProcess","AlertTitle","Severity"])])

def detections_page():
    return html.Div([html.H1("DETECTIONS", style={"color": TEXT}), styled_table(df, ["Timestamp","AlertTitle","Severity","MitreTechnique","Host","User","Hash","AdversaryGroup","Status"], page_size=12)])

def mitre_page():
    summary = df.groupby(["MitreTechnique","MitreTactic","AlertTitle"]).size().reset_index(name="Count").sort_values("Count", ascending=False)
    summary["Description"] = summary["MitreTechnique"].map(mitre_desc)
    summary["NIST"] = summary["MitreTechnique"].map(lambda t: ", ".join(nist_map.get(t, ["N/A"])))
    return html.Div([html.H1("MITRE EXPLORER", style={"color": TEXT}), dash_table.DataTable(id="mitre-table", data=summary.to_dict("records"), columns=[{"name":c,"id":c} for c in ["MitreTechnique","MitreTactic","AlertTitle","Count","Description","NIST"]], page_size=10, style_cell={"backgroundColor":CARD,"color":TEXT}, style_header={"backgroundColor":"#0d1117","color":NEON}), html.Div(id="mitre-detail")])

def intel_page():
    ioc = df["IOC"].value_counts().reset_index(); ioc.columns = ["IOC","Count"]
    ioa = df["IOA"].value_counts().reset_index(); ioa.columns = ["IOA","Count"]
    return html.Div([html.H1("THREAT INTEL", style={"color": TEXT}), html.H3("IOCs", style={"color":NEON}), dash_table.DataTable(id="ioc-table", data=ioc.to_dict("records"), columns=[{"name":c,"id":c} for c in ioc.columns], page_size=8, style_cell={"backgroundColor":CARD,"color":TEXT}, style_header={"backgroundColor":"#0d1117","color":NEON}), html.Div(id="ioc-detail"), html.H3("IOAs", style={"color":NEON,"marginTop":"16px"}), dash_table.DataTable(id="ioa-table", data=ioa.to_dict("records"), columns=[{"name":c,"id":c} for c in ioa.columns], page_size=8, style_cell={"backgroundColor":CARD,"color":TEXT}, style_header={"backgroundColor":"#0d1117","color":NEON}), html.Div(id="ioa-detail")])

def proctree_page():
    return html.Div([html.H1("PROCESS TREE", style={"color": TEXT}), html.Div(id="proctree-content")])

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
        return dict(content=generate_navigator_layer(), filename="soc-x-navigator-layer.json")

@app.callback(Output("drill-store", "data"), [Input("alerts-table", "active_cell"), Input("clear-all-btn", "n_clicks")], [State("alerts-table", "data"), State("drill-store", "data")], prevent_initial_call=True)
def handle_drill(active_cell, clear_clicks, table_data, current):
    ctx = callback_context
    if not ctx.triggered: return current or {}
    if ctx.triggered[0]["prop_id"].split(".")[0] == "clear-all-btn": return {}
    if active_cell and table_data:
        col = active_cell["column_id"]
        val = table_data[active_cell["row"]].get(col)
        if col in ["Host","User","Hash","Process","MitreTechnique","SrcIP","AdversaryGroup"] and val and str(val) not in ["N/A","None"]:
            return {"field": col, "value": val}
    return current or {}

@app.callback(
    [Output("kpi-row","children"), Output("severity-pie","figure"), Output("group-bar","figure"),
     Output("volume-line","figure"), Output("tactic-line","figure"), Output("alerts-table","data"),
     Output("filter-status","children"), Output("detail-panels","children")],
    [Input("severity-filter","value"), Input("status-filter","value"), Input("group-filter","value"),
     Input("technique-filter","value"), Input("host-filter","value"), Input("drill-store","data")],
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

    kpis = html.Div([
        html.Div([html.Div("TOTAL"), html.H1(total, style={"color":TEXT,"margin":0})], style={"display":"inline-block","width":"22%","background":CARD,"padding":"12px","margin":"0 1%","textAlign":"center","border":f"1px solid {BORDER}","borderRadius":"6px"}),
        html.Div([html.Div("CRIT/HIGH"), html.H1(crit, style={"color":RED,"margin":0})], style={"display":"inline-block","width":"22%","background":CARD,"padding":"12px","margin":"0 1%","textAlign":"center","border":f"1px solid {BORDER}","borderRadius":"6px"}),
        html.Div([html.Div("OPEN"), html.H1(open_c, style={"color":GOLD,"margin":0})], style={"display":"inline-block","width":"22%","background":CARD,"padding":"12px","margin":"0 1%","textAlign":"center","border":f"1px solid {BORDER}","borderRadius":"6px"}),
    ])

    pie = px.pie(filtered, names="Severity", hole=0.55) if not filtered.empty else go.Figure()
    pie.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT)
    gbar = px.bar(filtered["AdversaryGroup"].value_counts().reset_index(), x="AdversaryGroup", y="count") if not filtered.empty else go.Figure()
    gbar.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT)
    vline = px.line(filtered.set_index("Timestamp").resample("1h").size().reset_index(name="count"), x="Timestamp", y="count") if not filtered.empty else go.Figure()
    vline.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT)

    # Improved Tactic Trend — Top 5 tactics over time
    if not filtered.empty:
        top_tactics = filtered["MitreTactic"].value_counts().head(5).index.tolist()
        tactic_df = filtered[filtered["MitreTactic"].isin(top_tactics)]
        tactic_trend = tactic_df.groupby([pd.Grouper(key="Timestamp", freq="4h"), "MitreTactic"]).size().reset_index(name="count")
        tline = px.line(tactic_trend, x="Timestamp", y="count", color="MitreTactic",
                        title="Top Tactics Over Time", markers=True)
        tline.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color=TEXT,
            title_font_color=TEXT,
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
            margin=dict(t=50, b=20),
            hovermode="x unified"
        )
    else:
        tline = go.Figure()

    panels = []
    if drill and isinstance(drill, dict) and drill.get("value") and not filtered.empty:
        tech = filtered["MitreTechnique"].iloc[0] if "MitreTechnique" in filtered.columns else None
        rem = remediation_for(tech) if tech else remediation_for("")
        process_lines = [html.Div(f"{r['ParentProcess']}  →  {r['Process']}     {r['Host']}     {r['User']}     {r['AlertTitle']}", style={"fontFamily": "monospace", "fontSize": "12px", "padding": "3px 0"}) for _, r in filtered.head(8).iterrows()]
        panels = [
            html.H3(f"{drill['field'].upper()}: {drill['value']}", style={"color": NEON, "marginTop": "0"}),
            html.P(f"{len(filtered)} detections · {filtered['Host'].nunique()} hosts", style={"color": "#8b949e"}),
            html.H4("Process Tree", style={"color": RED, "marginBottom": "6px"}),
            html.Div(process_lines, style={"background": "#0d1117", "padding": "12px", "borderRadius": "4px", "border": f"1px solid {BORDER}", "marginBottom": "14px"}),
            html.H4("Recommended Remediation Steps", style={"color": GOLD, "marginBottom": "6px"}),
            html.Pre(rem, style={"whiteSpace": "pre-wrap", "fontFamily": "inherit", "fontSize": "13px", "lineHeight": "1.6", "margin": "0"})
        ]
    detail = html.Div(panels, style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px"}) if panels else html.P("Click a field in the queue to see the process tree and remediation steps.", style={"color": "#8b949e"})
    return kpis, pie, gbar, vline, tline, filtered.to_dict("records"), status_text, detail

@app.callback(Output("proctree-content","children"), Input("drill-store","data"))
def update_proctree(drill):
    filtered = get_filtered(drill)
    if filtered.empty or not drill or not drill.get("value"): return html.P("Drill first on Triage Queue.", style={"color":"#8b949e"})
    lines = [html.Div(f"{r['ParentProcess']} → {r['Process']} | {r['Host']} | {r['AlertTitle']}", style={"fontFamily":"monospace"}) for _, r in filtered.head(10).iterrows()]
    return html.Div([html.H3(str(drill["value"]), style={"color":NEON}), html.Div(lines, style={"background":CARD,"padding":"12px"})])

@app.callback(Output("hosts-detail","children"), Input("hosts-table","active_cell"), State("hosts-table","data"), prevent_initial_call=True)
def host_click(cell, data):
    if not cell or not data: return ""
    host = data[cell["row"]]["Host"]
    return html.Div([html.H4(host, style={"color":NEON}), styled_table(df[df["Host"]==host], ["Timestamp","AlertTitle","Severity","User"], page_size=5)])

@app.callback(Output("users-detail","children"), Input("users-table","active_cell"), State("users-table","data"), prevent_initial_call=True)
def user_click(cell, data):
    if not cell or not data: return ""
    user = data[cell["row"]]["User"]
    return html.Div([html.H4(user, style={"color":NEON}), styled_table(df[df["User"]==user], ["Timestamp","Host","AlertTitle"], page_size=5)])

@app.callback(Output("adv-detail","children"), Input("adv-table","active_cell"), State("adv-table","data"), prevent_initial_call=True)
def adv_click(cell, data):
    if not cell or not data: return ""
    group = data[cell["row"]]["AdversaryGroup"]
    return html.Div([html.H4(group, style={"color":NEON}), html.P(groups.get(group,"")), styled_table(df[df["AdversaryGroup"]==group], ["Timestamp","Host","AlertTitle"], page_size=5)])

@app.callback(Output("vulns-detail","children"), Input("vulns-table","active_cell"), State("vulns-table","data"), prevent_initial_call=True)
def vuln_click(cell, data):
    if not cell or not data: return ""
    vuln = data[cell["row"]]["Vulnerability"]
    return html.Div([html.H4(vuln, style={"color":NEON}), styled_table(df[df["Vulnerability"]==vuln], ["Timestamp","Host","AlertTitle"], page_size=5)])

@app.callback(Output("mitre-detail","children"), Input("mitre-table","active_cell"), State("mitre-table","data"), prevent_initial_call=True)
def mitre_click(cell, data):
    if not cell or not data: return ""
    tech = data[cell["row"]]["MitreTechnique"]
    return html.Div([html.H4(tech, style={"color":NEON}), html.P(mitre_desc.get(tech,"")), html.P("NIST: " + ", ".join(nist_map.get(tech,["N/A"]))), html.P(remediation_for(tech)), styled_table(df[df["MitreTechnique"]==tech], ["Timestamp","Host","AlertTitle"], page_size=5)])

@app.callback(Output("ioc-detail","children"), Input("ioc-table","active_cell"), State("ioc-table","data"), prevent_initial_call=True)
def ioc_click(cell, data):
    if not cell or not data: return ""
    ioc = data[cell["row"]]["IOC"]
    return html.Div([html.H4(ioc, style={"color":NEON}), styled_table(df[df["IOC"]==ioc], ["Timestamp","Host","AlertTitle"], page_size=5)])

@app.callback(Output("ioa-detail","children"), Input("ioa-table","active_cell"), State("ioa-table","data"), prevent_initial_call=True)
def ioa_click(cell, data):
    if not cell or not data: return ""
    ioa = data[cell["row"]]["IOA"]
    return html.Div([html.H4(ioa, style={"color":NEON}), styled_table(df[df["IOA"]==ioa], ["Timestamp","Host","AlertTitle"], page_size=5)])

if __name__ == "__main__":
    app.run(debug=True, port=8050)

server = app.server