#!/usr/bin/env python3
"""
InfoSec Analyst Handbook - local tool for tracking CIS Controls v8.1
with practical requirements and a lightweight MITRE ATT&CK TTP context.

Requirements: Python 3.8+ (standard library only).
Run: python3 infosec_handbook.py
The browser opens automatically at http://127.0.0.1:8765
"""

import json
import os
import threading
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HOST = "127.0.0.1"
PORT = 8765
PROJECT_FILE = Path(__file__).with_name("cis_controls_project.json")
MAX_IMAGE_BYTES = 8 * 1024 * 1024

CONTROLS = [
    (
        0,
        "Physical Security",
        "Prevent unauthorized physical access to facilities, people, devices, and information",
        [
            "0.1 Establish and Maintain a Physical Security Policy and Procedures",
            "0.2 Require Employees to Display Their Identification Badges at All Times",
            "0.3 Control All Facility Entry and Exit Points with Electronic Badge or Biometric Readers",
            "0.4 Maintain and Periodically Review an Approved Access List for Restricted Areas and Server Rooms",
            "0.5 Record and Retain Physical Entry and Exit Logs, and Review Them for Anomalies",
            "0.6 Register Visitors and Contractors, Issue Temporary Badges, and Escort Them in Restricted Areas",
            "0.7 Enforce Anti-Tailgating Practices and Challenge or Report Unbadged Individuals",
            "0.8 Define and Communicate a Lost or Stolen Badge Reporting Process, and Immediately Disable Lost Credentials",
            "0.9 Revoke Physical Access Promptly When Employees or Contractors Leave or Change Roles",
            "0.10 Secure Keys, Badges, PINs, and Other Physical Access Devices; Inventory Them and Rotate Compromised Credentials",
            "0.11 Keep Desks and Shared Areas Clear of Sensitive Documents, Passwords, Tokens, and Unattended Removable Media",
            "0.12 Store Sensitive Paper Records in Locked Cabinets and Securely Shred Unneeded Copies",
            "0.13 Lock Workstations and Physically Secure Laptops and Other Portable Devices When Unattended",
            "0.14 Restrict Access to Network Closets, Telecom Rooms, Equipment Racks, and Other IT Infrastructure",
            "0.15 Monitor Entrances and Sensitive Areas with CCTV or Other Appropriate Detection, and Protect Recordings",
            "0.16 Establish Procedures for Reporting Suspicious Activity, Unauthorized Entry, and Physical Security Incidents",
        ],
        [
            "T1200 - Hardware Additions: prevent and detect unauthorized devices being connected to enterprise systems",
            "T1091 - Replication Through Removable Media: control physical access to removable media and ports",
            "T1552.001 - Credentials In Files: prevent credentials from being left in exposed documents or locations",
            "T1005 - Data from Local System: protect unattended endpoints and sensitive information from physical access",
        ],
    ),
    (
        1,
        "Inventory and Control of Enterprise Assets",
        "Know and manage all enterprise assets",
        [
            "1.1 Establish and Maintain Detailed Enterprise Asset Inventory",
            "1.2 Address Unauthorized Assets",
            "1.3 Utilize an Active Discovery Tool",
            "1.4 Use Dynamic Host Configuration Protocol (DHCP) Logging to Update Enterprise Asset Inventory",
            "1.5 Use a Passive Asset Discovery Tool",
            "[Practice] Find assets that don't have authorization",
            "[Practice] Include mobile devices in the enterprise asset inventory",
            "[Practice] Utilize a tool to control and monitor assets in the cloud",
        ],
        [
            "T1046 - Detect unauthorized network service scanning / discovery",
            "T1082 - Inventory coverage for system information discovery attempts",
            "T1018 - Detect remote system discovery from unauthorized hosts",
        ],
    ),
    (
        2,
        "Inventory and Control of Software Assets",
        "Know and manage all software assets",
        [
            "2.1 Establish and Maintain a Software Inventory",
            "2.2 Ensure Authorized Software is Currently Supported",
            "2.3 Address Unauthorized Software",
            "2.4 Utilize Automated Software Inventory Tools",
            "2.5 Allowlist Authorized Software",
            "2.6 Allowlist Authorized Libraries",
            "2.7 Allowlist Authorized Scripts",
        ],
        [
            "T1059 - Restrict / monitor unauthorized command and scripting interpreters",
            "T1059.001 - Constrain PowerShell (Constrained Language Mode, logging, blocklists)",
            "T1204 - Prevent execution of unauthorized software (allowlisting)",
        ],
    ),
    (
        3,
        "Data Protection",
        "Identify, classify, handle, retain, and dispose of data securely",
        [
            "3.1 Establish and Maintain a Data Management Process",
            "3.2 Establish and Maintain a Data Inventory",
            "3.3 Configure Data Access Control Lists",
            "3.4 Enforce Data Retention",
            "3.5 Securely Dispose of Data",
            "3.6 Encrypt Data on End-User Devices",
            "3.7 Establish and Maintain a Data Classification Scheme",
            "3.8 Document Data Flows",
            "3.9 Encrypt Data on Removable Media",
            "3.10 Encrypt Sensitive Data in Transit",
            "3.11 Encrypt Sensitive Data at Rest",
            "3.12 Segment Data Processing and Storage Based on Sensitivity",
            "3.13 Deploy a Data Loss Prevention Solution",
            "3.14 Log Sensitive Data Access",
            "[Practice] Try to upload files to bypass DLP",
        ],
        [
            "T1048 - Detect/block data exfiltration over alternative protocols",
            "T1567 - Detect/block exfiltration to cloud storage / web services",
            "T1005 - Control and monitor sensitive data access on local systems",
            "T1530 - Protect data from cloud storage object stores",
        ],
    ),
    (
        4,
        "Secure Configuration of Enterprise Assets and Software",
        "Establish and maintain secure configurations",
        [
            "4.1 Establish and Maintain a Secure Configuration Process",
            "4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure",
            "4.3 Configure Automatic Session Locking on Enterprise Assets",
            "4.4 Implement and Manage a Firewall on Servers",
            "4.5 Implement and Manage a Firewall on End-User Devices",
            "4.6 Securely Manage Enterprise Assets and Software",
            "4.7 Manage Default Accounts on Enterprise Assets and Software",
            "4.8 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software",
            "4.9 Configure Trusted DNS Servers on Enterprise Assets",
            "4.10 Enforce Automatic Device Lockout on Portable End-User Devices",
            "4.11 Enforce Remote Wipe Capability on Portable End-User Devices",
            "4.12 Separate Enterprise Workspaces on Mobile End-User Devices",
            "[Practice] Monitor for configuration drift",
        ],
        [
            "T1548 - Mitigate abuse of elevation control mechanisms (UAC, sudo)",
            "T1543 - Prevent persistence via system process / service creation where possible",
            "T1112 - Detect unauthorized modification of registry / system configuration",
        ],
    ),
    (
        5,
        "Account Management",
        "Manage accounts and credentials",
        [
            "5.1 Establish and Maintain an Inventory of Accounts",
            "5.2 Use Unique Passwords",
            "5.3 Disable Dormant Accounts",
            "5.4 Restrict Administrator Privileges to Dedicated Administrator Accounts",
            "5.5 Establish and Maintain an Inventory of Service Accounts",
            "5.6 Centralize Account Management",
            "[Practice] Sanitize the administrator group",
            "[Practice] Do not let users share their passwords",
            "[Practice] Block USB storage where appropriate",
        ],
        [
            "T1078 - Detect and restrict use of valid/compromised accounts",
            "T1110 - Protect against brute force / password spraying",
            "T1136 - Detect unauthorized account creation",
            "T1098 - Detect account manipulation (privileges, credentials)",
        ],
    ),
    (
        6,
        "Access Control Management",
        "Grant, manage, and revoke access",
        [
            "6.1 Establish an Access Granting Process",
            "6.2 Establish an Access Revoking Process",
            "6.3 Require MFA for Externally-Exposed Applications",
            "6.4 Require MFA for Remote Network Access",
            "6.5 Require MFA for Administrative Access",
            "6.6 Establish and Maintain an Inventory of Authentication and Authorization Systems",
            "6.7 Centralize Access Control",
            "6.8 Define and Maintain Role-Based Access Control",
            "[Practice] Remove access for terminated employees and users on extended leave",
            "[Practice] Review privileged access periodically",
            "[Practice] Enforce least privilege and just-in-time access where possible",
        ],
        [
            "T1078.004 - Cloud accounts: enforce MFA and least privilege",
            "T1556 - Protect authentication mechanisms from modification",
            "T1621 - Multi-Factor Authentication Request Generation (MFA fatigue) awareness/controls",
        ],
    ),
    (
        7,
        "Continuous Vulnerability Management",
        "Assess, track, and remediate vulnerabilities",
        [
            "7.1 Establish and Maintain a Vulnerability Management Process",
            "7.2 Establish and Maintain a Remediation Process",
            "7.3 Perform Automated Operating System Patch Management",
            "7.4 Perform Automated Application Patch Management",
            "7.5 Perform Automated Vulnerability Scans of Internal Enterprise Assets",
            "7.6 Perform Automated Vulnerability Scans of Externally-Exposed Enterprise Assets",
            "7.7 Remediate Detected Vulnerabilities",
            "[Practice] Install agents and/or scan the internal network periodically",
            "[Practice] Scan external IPs and applications",
        ],
        [
            "T1190 - Reduce exposure of public-facing applications (patch/scan)",
            "T1210 - Limit exploitation of remote services via timely patching",
            "T1068 - Reduce privilege escalation via known vulnerabilities",
        ],
    ),
    (
        8,
        "Audit Log Management",
        "Collect, retain, and review audit logs",
        [
            "8.1 Establish and Maintain an Audit Log Management Process",
            "8.2 Collect Audit Logs",
            "8.3 Ensure Adequate Audit Log Storage",
            "8.4 Standardize Time Synchronization",
            "8.5 Collect Detailed Audit Logs",
            "8.6 Collect DNS Query Audit Logs",
            "8.7 Collect URL Request Audit Logs",
            "8.8 Collect Command-Line Audit Logs",
            "8.9 Centralize Audit Logs",
            "8.10 Retain Audit Logs",
            "8.11 Conduct Audit Log Reviews",
            "8.12 Collect Service Provider Logs",
        ],
        [
            "T1070 - Detect attempts to clear or impair audit logs",
            "T1562 - Detect impairment of defensive logging / sensors",
            "T1105 - Monitor ingress tool transfer via enhanced logging",
        ],
    ),
    (
        9,
        "Email and Web Browser Protections",
        "Protect against email and web-based threats",
        [
            "9.1 Ensure Use of Only Fully Supported Browsers and Email Clients",
            "9.2 Use DNS Filtering Services",
            "9.3 Maintain and Enforce Network-Based URL Filters",
            "9.4 Restrict Unnecessary or Unauthorized Browser and Email Client Extensions",
            "9.5 Implement DMARC",
            "9.6 Block Unnecessary File Types",
            "9.7 Deploy and Maintain Email Server Anti-Malware Protections",
            "[Practice] Create a whitelist of allowed extensions",
            "[Practice] Block potentially malicious macro extensions (docm, dotm, xlsm, pptm)",
            "[Practice] Block executable extensions (exe, ps1, bat, cmd, py, js)",
            "[Practice] Create impostor / lookalike domain detection for emails",
        ],
        [
            "T1566 - Phishing: block and detect malicious emails",
            "T1566.001 - Spearphishing attachment: block executables and macros from external mail",
            "T1204.002 - User execution of malicious file: reduce via attachment controls",
            "T1534 - Internal spearphishing: monitor/limit internal mail abuse",
        ],
    ),
    (
        10,
        "Malware Defenses",
        "Prevent and control malware",
        [
            "10.1 Deploy and Maintain Anti-Malware Software",
            "10.2 Configure Automatic Anti-Malware Signature Updates",
            "10.3 Disable Autorun and Autoplay for Removable Media",
            "10.4 Configure Automatic Anti-Malware Scanning of Removable Media",
            "10.5 Enable Anti-Exploitation Features",
            "10.6 Centrally Manage Anti-Malware Software",
            "10.7 Use Behavior-Based Anti-Malware Software",
            "[Practice] Install antivirus on all possible hosts",
            "[Practice] Ensure real-time protection and automatic updates",
            "[Practice] Automatic isolation of host for critical malware detections",
        ],
        [
            "T1204 - User execution: EDR/AV coverage and alerting",
            "T1059 - Script interpreters abused by malware: constrain and monitor",
            "T1027 - Obfuscated files/info: behavior-based detection",
            "T1105 - Ingress tool transfer: detect payload download",
        ],
    ),
    (
        11,
        "Data Recovery",
        "Recover data after incidents",
        [
            "11.1 Establish and Maintain a Data Recovery Process",
            "11.2 Perform Automated Backups",
            "11.3 Protect Recovery Data",
            "11.4 Establish and Maintain an Isolated Instance of Recovery Data",
            "11.5 Test Data Recovery",
        ],
        [
            "T1486 - Data encrypted for impact (ransomware): immutable/offline backups",
            "T1490 - Inhibit system recovery: protect backup infrastructure and VSS",
            "T1485 - Data destruction: recovery readiness",
        ],
    ),
    (
        12,
        "Network Infrastructure Management",
        "Secure network infrastructure",
        [
            "12.1 Ensure Network Infrastructure is Up-to-Date",
            "12.2 Establish and Maintain a Secure Network Architecture",
            "12.3 Securely Manage Network Infrastructure",
            "12.4 Establish and Maintain Architecture Diagram(s)",
            "12.5 Centralize Network Authentication, Authorization, and Auditing (AAA)",
            "12.6 Use of Secure Network Management and Communication Protocols",
            "12.7 Ensure Remote Devices Utilize a VPN and are Connecting to an Enterprise's AAA Infrastructure",
            "12.8 Establish and Maintain Dedicated Computing Resources for All Administrative Work",
            "[Practice] Segregate the network",
            "[Practice] Create and maintain an inventory of all network devices",
            "[Practice] Implement geolocation blocks",
            "[Practice] Use dynamic lists of malicious IPs to block (firewall provider lists)",
            "[Practice] Implement a ZTNA or micro-segmentation tool",
        ],
        [
            "T1021.001 - Restrict/monitor RDP across the network",
            "T1021.002 - Restrict/monitor SMB lateral movement",
            "T1021.006 - Restrict/monitor WinRM",
            "T1133 - Control external remote services (VPN, exposed admin interfaces)",
            "T1048 - Limit unauthorized protocol tunneling / exfil paths at perimeter",
        ],
    ),
    (
        13,
        "Network Monitoring and Defense",
        "Monitor and defend the network",
        [
            "13.1 Centralize Security Event Alerting",
            "13.2 Deploy a Host-Based Intrusion Detection Solution",
            "13.3 Deploy a Network Intrusion Detection Solution",
            "13.4 Perform Traffic Filtering Between Network Segments",
            "13.5 Manage Access Control for Remote Assets",
            "13.6 Collect Network Traffic Flow Logs",
            "13.7 Deploy a Host-Based Intrusion Prevention Solution",
            "13.8 Deploy a Network Intrusion Prevention Solution",
            "13.9 Deploy Port-Level Access Control",
            "13.10 Perform Application Layer Filtering",
            "13.11 Tune Security Event Alerting Thresholds",
            "[Practice] Restrict RDP, SMB, RPC, and WinRM across the network",
            "[Practice] Implement IPS and NAC",
            "[Practice] Deploy and use a SIEM",
            "[Practice] Maintain incident response playbooks and run tests",
            "[Practice] Implement a honeypot connected to other security solutions",
        ],
        [
            "T1021 - Detect lateral movement via remote services (RDP/SMB/WinRM/SSH)",
            "T1046 - Detect internal network scanning",
            "T1071 - Detect application layer C2 / uncommon protocols",
            "T1041 - Detect exfiltration over C2 channel",
            "T1205 - Detect traffic signaling / covert channels where feasible",
        ],
    ),
    (
        14,
        "Security Awareness and Skills Training",
        "Train the workforce on security",
        [
            "14.1 Establish and Maintain a Security Awareness Program",
            "14.2 Train Workforce Members to Recognize Social Engineering Attacks",
            "14.3 Train Workforce Members on Authentication Best Practices",
            "14.4 Train Workforce Members on Data Handling Best Practices",
            "14.5 Train Workforce Members on Causes of Unintentional Data Exposure",
            "14.6 Train Workforce Members on Recognizing and Reporting Security Incidents",
            "14.7 Train Workforce on How to Identify and Report if Their Enterprise Assets are Missing Security Updates",
            "14.8 Train Workforce on the Dangers of Connecting to and Transmitting Enterprise Data Over Insecure Networks",
            "14.9 Conduct Role-Specific Security Awareness and Skills Training",
            "[Practice] Send emails explaining real-world attacks (fake IT support, credential phishing, false promotions, malicious USB)",
            "[Practice] Gather emails that are exposed on the internet",
            "[Practice] Create a learning path for users",
            "[Practice] Execute phishing tests by email, phone, physical channels, etc.",
            "[Practice] Test the IT team by attempting password resets and MFA social engineering",
        ],
        [
            "T1566 - Phishing resilience through continuous training and testing",
            "T1534 - Internal spearphishing awareness",
            "T1204 - User execution: reduce via awareness of unexpected attachments/links",
            "T1656 - Impersonation / social engineering of helpdesk and IT staff",
        ],
    ),
    (
        15,
        "Service Provider Management",
        "Manage third-party service providers",
        [
            "15.1 Establish and Maintain an Inventory of Service Providers",
            "15.2 Establish and Maintain a Service Provider Management Policy",
            "15.3 Classify Service Providers",
            "15.4 Ensure Service Provider Contracts Include Security Requirements",
            "15.5 Assess Service Providers",
            "15.6 Monitor Service Providers",
            "15.7 Securely Decommission Service Providers",
        ],
        [
            "T1199 - Trusted relationship abuse: limit and monitor third-party access",
            "T1078.004 - Cloud account abuse via providers: contractual and technical controls",
            "T1552 - Credentials in provider environments: require secure handling",
        ],
    ),
    (
        16,
        "Application Software Security",
        "Secure the application lifecycle",
        [
            "16.1 Establish and Maintain a Secure Application Development Process",
            "16.2 Establish and Maintain a Process to Accept and Address Software Vulnerabilities",
            "16.3 Perform Root Cause Analysis on Security Vulnerabilities",
            "16.4 Establish and Manage an Inventory of Third-Party Software Components",
            "16.5 Use Up-to-Date and Trusted Third-Party Software Components",
            "16.6 Establish and Maintain a Severity Rating System and Process for Application Vulnerabilities",
            "16.7 Use Standard Hardening Configuration Templates for Application Infrastructure",
            "16.8 Separate Production and Non-Production Systems",
            "16.9 Train Developers in Application Security Concepts and Secure Coding",
            "16.10 Apply Secure Design Principles in Application Architectures",
            "16.11 Leverage Vetted Modules or Services for Application Security Components",
            "16.12 Implement Code-Level Security Checks",
            "16.13 Conduct Application Penetration Testing",
            "16.14 Conduct Threat Modeling",
            "[Practice] Perform security testing (SAST/DAST/dependency scanning)",
        ],
        [
            "T1190 - Exploit public-facing application: secure SDLC and testing",
            "T1505 - Server software component implants: integrity and change control",
            "T1059 - Injection / script abuse in apps: input validation and CSP",
        ],
    ),
    (
        17,
        "Incident Response Management",
        "Prepare for and respond to incidents",
        [
            "17.1 Designate Personnel to Manage Incident Handling",
            "17.2 Establish and Maintain Contact Information for Reporting Security Incidents",
            "17.3 Establish and Maintain an Enterprise Process for Reporting Incidents",
            "17.4 Establish and Maintain an Incident Response Process",
            "17.5 Assign Key Roles and Responsibilities",
            "17.6 Define Mechanisms for Communicating During Incident Response",
            "17.7 Conduct Routine Incident Response Exercises",
            "17.8 Conduct Post-Incident Reviews",
            "17.9 Establish and Maintain Security Incident Thresholds",
        ],
        [
            "T1486 - Ransomware response playbooks exercised",
            "T1078 - Compromised account response playbooks",
            "T1566 - Phishing incident handling and containment",
        ],
    ),
    (
        18,
        "Penetration Testing",
        "Test defenses through controlled attacks",
        [
            "18.1 Establish and Maintain a Penetration Testing Program",
            "18.2 Perform Periodic External Penetration Tests",
            "18.3 Remediate Penetration Test Findings",
            "18.4 Validate Security Measures",
            "18.5 Perform Periodic Internal Penetration Tests",
            "[Practice] Create a routine of meetings between pentesters and developers to discuss vulnerabilities and good practices",
        ],
        [
            "T1190 - Validate public-facing app defenses via external tests",
            "T1021 - Validate lateral movement controls via internal tests",
            "T1078 - Validate account and privilege controls via purple-team style tests",
        ],
    ),
]

STATUSES = ["Not assessed", "In progress", "Implemented", "Not applicable"]


def empty_project():
    controls = {}
    for n, _, _, reqs, mitre in CONTROLS:
        controls[str(n)] = {
            "notes": "",
            "status": "Not assessed",
            "images": [],
            "requirements": [False] * len(reqs),
            "mitre": [False] * len(mitre),
        }
    return {
        "schema_version": 6,
        "framework": "CIS Controls v8.1 + custom physical security baseline + ATT&CK TTP context",
        "updated_at": None,
        "controls": controls,
    }


def _normalize_bool_list(raw, expected_len):
    if isinstance(raw, list):
        done = [bool(x) for x in raw[:expected_len]]
        while len(done) < expected_len:
            done.append(False)
        return done
    return [False] * expected_len


def load_project():
    if PROJECT_FILE.exists():
        try:
            data = json.loads(PROJECT_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("controls"), dict):
                base = empty_project()
                status_map = {
                    "Não avaliado": "Not assessed",
                    "Em andamento": "In progress",
                    "Implementado": "Implemented",
                    "Não aplicável": "Not applicable",
                }
                for number in base["controls"]:
                    incoming = data["controls"].get(number, {})
                    if not isinstance(incoming, dict):
                        continue
                    exp_req = len(base["controls"][number]["requirements"])
                    exp_mitre = len(base["controls"][number]["mitre"])
                    status = incoming.get("status", "Not assessed")
                    status = status_map.get(status, status)
                    if status not in STATUSES:
                        status = "Not assessed"
                    base["controls"][number].update({
                        "notes": str(incoming.get("notes", "")),
                        "status": status,
                        "images": incoming.get("images", []) if isinstance(incoming.get("images", []), list) else [],
                        "requirements": _normalize_bool_list(incoming.get("requirements", []), exp_req),
                        "mitre": _normalize_bool_list(incoming.get("mitre", []), exp_mitre),
                    })
                base["updated_at"] = data.get("updated_at")
                base["schema_version"] = 6
                return base
        except (OSError, json.JSONDecodeError):
            pass
    return empty_project()


PROJECT = load_project()
LOCK = threading.RLock()


def save_project():
    with LOCK:
        PROJECT["updated_at"] = datetime.now(timezone.utc).isoformat()
        temp = PROJECT_FILE.with_suffix(".tmp")
        temp.write_text(json.dumps(PROJECT, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temp, PROJECT_FILE)


HTML = '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>InfoSec Analyst Handbook</title>\n<style>\n:root{color-scheme:dark;--bg:#0a0a0a;--panel:#141414;--panel2:#1c1c1c;--line:#3d3420;--text:#f5e6c8;--muted:#a89878;--accent:#d4a017;--green:#c9a227;--bar-bg:#2a2418;--bar-fill:#d4a017;--practice:#e8c547;--attack:#c9a227}\n*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}\nheader{padding:24px max(20px,calc((100% - 1180px)/2));background:#0f0f0f;border-bottom:1px solid var(--line)}\nh1{margin:0 0 4px;font-size:25px;color:#f0d78c}header p{margin:0;color:var(--muted)}\nmain{max-width:1180px;margin:24px auto;padding:0 18px}\n.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:18px}\nbutton,.button{border:1px solid var(--line);border-radius:8px;padding:9px 13px;background:var(--panel2);color:var(--text);cursor:pointer;font:inherit}\nbutton:hover,.button:hover{border-color:var(--accent)}button.primary{background:#5c4a12;border-color:#d4a017}\ninput[type=search]{flex:1;min-width:220px;padding:10px 12px;border-radius:8px;border:1px solid var(--line);background:var(--panel);color:var(--text);font:inherit}\n.summary{color:var(--muted);font-size:13px;margin:4px 0 14px}\n.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:12px 0;overflow:hidden}\n.card-head{display:flex;gap:14px;align-items:center;padding:16px;cursor:pointer}\n.num{display:grid;place-items:center;min-width:42px;height:42px;border-radius:10px;background:#3d3420;color:#f0d78c;font-weight:700}\n.heading{flex:1;min-width:0}.heading strong{display:block;color:#f5e6c8}.heading span{color:var(--muted);font-size:13px}\n.status{font-size:12px;color:var(--muted);white-space:nowrap}\n.help-btn{border:1px solid var(--line);background:var(--panel2);color:var(--accent);border-radius:50%;width:26px;height:26px;padding:0;font-weight:700;font-size:13px;cursor:pointer;flex-shrink:0;line-height:1}\n.help-btn:hover{border-color:var(--accent);background:#2a2418}\n.help-pop{display:none;margin:0 16px 12px 72px;padding:12px 14px;background:#1a1608;border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:8px;font-size:13px;color:var(--text);line-height:1.45}\n.help-pop.open{display:block}\n.help-pop strong{color:var(--accent);display:block;margin-bottom:4px;font-size:12px;text-transform:uppercase;letter-spacing:.04em}\n.progress-wrap{padding:0 16px 10px 72px}\n.progress-bar{height:8px;background:var(--bar-bg);border-radius:6px;overflow:hidden;margin-bottom:4px}\n.progress-fill{height:100%;background:var(--bar-fill);border-radius:6px;transition:width .35s ease}\n.progress-fill.attack{background:#a67c00}\n.progress-label{font-size:12px;color:var(--muted);margin-top:2px}\n.editor{padding:0 16px 18px 72px;display:none}.card.open .editor{display:block}\nlabel{display:block;font-size:13px;color:var(--muted);margin:12px 0 6px}\n.section-title{font-size:13px;color:var(--muted);margin:16px 0 6px;font-weight:600}\n.section-title.attack{color:var(--attack)}\ntextarea{width:100%;min-height:130px;resize:vertical;background:#0a0a0a;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:11px;font:14px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}\nselect{background:#0a0a0a;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px}\n.req-list{list-style:none;padding:0;margin:8px 0 0}\n.req-list li{display:flex;gap:10px;align-items:flex-start;padding:8px 10px;margin:4px 0;background:#0a0a0a;border:1px solid var(--line);border-radius:8px}\n.req-list li.done{border-color:#8a7020;background:#1a1608}\n.req-list li.practice{border-left:3px solid var(--practice)}\n.req-list li.attack{border-left:3px solid var(--attack)}\n.req-list input[type=checkbox]{margin-top:3px;width:16px;height:16px;accent-color:var(--accent);cursor:pointer;flex-shrink:0}\n.req-list label{margin:0;color:var(--text);font-size:13.5px;cursor:pointer;flex:1;line-height:1.4}\n.req-list .tag{font-size:11px;font-weight:600;margin-right:4px}\n.req-list .tag.practice{color:var(--practice)}\n.req-list .tag.attack{color:var(--attack)}\n.images{display:flex;flex-wrap:wrap;gap:12px;margin-top:10px}.image-item{position:relative;width:150px;background:#0a0a0a;border:1px solid var(--line);border-radius:8px;padding:7px}\n.image-item img{width:100%;height:105px;object-fit:contain;display:block}.image-item small{display:block;overflow-wrap:anywhere;color:var(--muted);margin-top:5px}\n.remove{position:absolute;right:4px;top:4px;background:#5c2020;border:0;padding:3px 7px;color:#f5e6c8}\n.actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.hint{font-size:12px;color:var(--muted)}\n#toast{position:fixed;bottom:18px;right:18px;background:#2a2418;border:1px solid #d4a017;padding:10px 15px;border-radius:8px;display:none;z-index:20;color:var(--text)}\n@media(max-width:650px){.card-head{align-items:flex-start}.status{display:none}.editor,.progress-wrap,.help-pop{padding-left:14px;margin-left:14px}.num{min-width:36px;height:36px}}\n</style>\n</head>\n<body>\n<header><h1>InfoSec Analyst Handbook</h1>\n<p>CIS Controls v8.1 · custom Control 0 physical security baseline · relevant ATT&amp;CK TTPs · checklist for security analysts</p></header>\n<main>\n<div class="toolbar">\n<input id="search" type="search" placeholder="Search by number, name, safeguard, ATT&amp;CK, or notes...">\n<button class="primary" onclick="exportProject()">Export project</button>\n<button onclick="document.getElementById(\'importFile\').click()">Import project</button>\n<input id="importFile" type="file" accept=".json,application/json" hidden>\n</div>\n<div class="summary" id="summary">Loading controls...</div>\n<div id="controls"></div>\n<p class="hint">Gold border = [Practice]. Accent border on ATT&amp;CK items = relevant mitigations (not the full framework). Click <strong>?</strong> on a control for its objective. Data is saved to cis_controls_project.json.</p>\n</main>\n<div id="toast"></div>\n<script>\nconst controls = [\n[0,"Physical Security","Prevent unauthorized physical access to facilities, people, devices, and information",[\n  "0.1 Establish and Maintain a Physical Security Policy and Procedures",\n  "0.2 Require Employees to Display Their Identification Badges at All Times",\n  "0.3 Control All Facility Entry and Exit Points with Electronic Badge or Biometric Readers",\n  "0.4 Maintain and Periodically Review an Approved Access List for Restricted Areas and Server Rooms",\n  "0.5 Record and Retain Physical Entry and Exit Logs, and Review Them for Anomalies",\n  "0.6 Register Visitors and Contractors, Issue Temporary Badges, and Escort Them in Restricted Areas",\n  "0.7 Enforce Anti-Tailgating Practices and Challenge or Report Unbadged Individuals",\n  "0.8 Define and Communicate a Lost or Stolen Badge Reporting Process, and Immediately Disable Lost Credentials",\n  "0.9 Revoke Physical Access Promptly When Employees or Contractors Leave or Change Roles",\n  "0.10 Secure Keys, Badges, PINs, and Other Physical Access Devices; Inventory Them and Rotate Compromised Credentials",\n  "0.11 Keep Desks and Shared Areas Clear of Sensitive Documents, Passwords, Tokens, and Unattended Removable Media",\n  "0.12 Store Sensitive Paper Records in Locked Cabinets and Securely Shred Unneeded Copies",\n  "0.13 Lock Workstations and Physically Secure Laptops and Other Portable Devices When Unattended",\n  "0.14 Restrict Access to Network Closets, Telecom Rooms, Equipment Racks, and Other IT Infrastructure",\n  "0.15 Monitor Entrances and Sensitive Areas with CCTV or Other Appropriate Detection, and Protect Recordings",\n  "0.16 Establish Procedures for Reporting Suspicious Activity, Unauthorized Entry, and Physical Security Incidents"\n],[\n  "T1200 - Hardware Additions: prevent and detect unauthorized devices being connected to enterprise systems",\n  "T1091 - Replication Through Removable Media: control physical access to removable media and ports",\n  "T1552.001 - Credentials In Files: prevent credentials from being left in exposed documents or locations",\n  "T1005 - Data from Local System: protect unattended endpoints and sensitive information from physical access"\n]],[1,"Inventory and Control of Enterprise Assets","Know and manage all enterprise assets",[\n  "1.1 Establish and Maintain Detailed Enterprise Asset Inventory",\n  "1.2 Address Unauthorized Assets",\n  "1.3 Utilize an Active Discovery Tool",\n  "1.4 Use Dynamic Host Configuration Protocol (DHCP) Logging to Update Enterprise Asset Inventory",\n  "1.5 Use a Passive Asset Discovery Tool",\n  "[Practice] Find assets that don\'t have authorization",\n  "[Practice] Include mobile devices in the enterprise asset inventory",\n  "[Practice] Utilize a tool to control and monitor assets in the cloud"\n],[\n  "T1046 - Detect unauthorized network service scanning / discovery",\n  "T1082 - Inventory coverage for system information discovery attempts",\n  "T1018 - Detect remote system discovery from unauthorized hosts"\n]],\n[2,"Inventory and Control of Software Assets","Know and manage all software assets",[\n  "2.1 Establish and Maintain a Software Inventory",\n  "2.2 Ensure Authorized Software is Currently Supported",\n  "2.3 Address Unauthorized Software",\n  "2.4 Utilize Automated Software Inventory Tools",\n  "2.5 Allowlist Authorized Software",\n  "2.6 Allowlist Authorized Libraries",\n  "2.7 Allowlist Authorized Scripts"\n],[\n  "T1059 - Restrict / monitor unauthorized command and scripting interpreters",\n  "T1059.001 - Constrain PowerShell (Constrained Language Mode, logging, blocklists)",\n  "T1204 - Prevent execution of unauthorized software (allowlisting)"\n]],\n[3,"Data Protection","Identify, classify, handle, retain, and dispose of data securely",[\n  "3.1 Establish and Maintain a Data Management Process",\n  "3.2 Establish and Maintain a Data Inventory",\n  "3.3 Configure Data Access Control Lists",\n  "3.4 Enforce Data Retention",\n  "3.5 Securely Dispose of Data",\n  "3.6 Encrypt Data on End-User Devices",\n  "3.7 Establish and Maintain a Data Classification Scheme",\n  "3.8 Document Data Flows",\n  "3.9 Encrypt Data on Removable Media",\n  "3.10 Encrypt Sensitive Data in Transit",\n  "3.11 Encrypt Sensitive Data at Rest",\n  "3.12 Segment Data Processing and Storage Based on Sensitivity",\n  "3.13 Deploy a Data Loss Prevention Solution",\n  "3.14 Log Sensitive Data Access",\n  "[Practice] Try to upload files to bypass DLP"\n],[\n  "T1048 - Detect/block data exfiltration over alternative protocols",\n  "T1567 - Detect/block exfiltration to cloud storage / web services",\n  "T1005 - Control and monitor sensitive data access on local systems",\n  "T1530 - Protect data from cloud storage object stores"\n]],\n[4,"Secure Configuration of Enterprise Assets and Software","Establish and maintain secure configurations",[\n  "4.1 Establish and Maintain a Secure Configuration Process",\n  "4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure",\n  "4.3 Configure Automatic Session Locking on Enterprise Assets",\n  "4.4 Implement and Manage a Firewall on Servers",\n  "4.5 Implement and Manage a Firewall on End-User Devices",\n  "4.6 Securely Manage Enterprise Assets and Software",\n  "4.7 Manage Default Accounts on Enterprise Assets and Software",\n  "4.8 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software",\n  "4.9 Configure Trusted DNS Servers on Enterprise Assets",\n  "4.10 Enforce Automatic Device Lockout on Portable End-User Devices",\n  "4.11 Enforce Remote Wipe Capability on Portable End-User Devices",\n  "4.12 Separate Enterprise Workspaces on Mobile End-User Devices",\n  "[Practice] Monitor for configuration drift"\n],[\n  "T1548 - Mitigate abuse of elevation control mechanisms (UAC, sudo)",\n  "T1543 - Prevent persistence via system process / service creation where possible",\n  "T1112 - Detect unauthorized modification of registry / system configuration"\n]],\n[5,"Account Management","Manage accounts and credentials",[\n  "5.1 Establish and Maintain an Inventory of Accounts",\n  "5.2 Use Unique Passwords",\n  "5.3 Disable Dormant Accounts",\n  "5.4 Restrict Administrator Privileges to Dedicated Administrator Accounts",\n  "5.5 Establish and Maintain an Inventory of Service Accounts",\n  "5.6 Centralize Account Management",\n  "[Practice] Sanitize the administrator group",\n  "[Practice] Do not let users share their passwords",\n  "[Practice] Block USB storage where appropriate"\n],[\n  "T1078 - Detect and restrict use of valid/compromised accounts",\n  "T1110 - Protect against brute force / password spraying",\n  "T1136 - Detect unauthorized account creation",\n  "T1098 - Detect account manipulation (privileges, credentials)"\n]],\n[6,"Access Control Management","Grant, manage, and revoke access",[\n  "6.1 Establish an Access Granting Process",\n  "6.2 Establish an Access Revoking Process",\n  "6.3 Require MFA for Externally-Exposed Applications",\n  "6.4 Require MFA for Remote Network Access",\n  "6.5 Require MFA for Administrative Access",\n  "6.6 Establish and Maintain an Inventory of Authentication and Authorization Systems",\n  "6.7 Centralize Access Control",\n  "6.8 Define and Maintain Role-Based Access Control",\n  "[Practice] Remove access for terminated employees and users on extended leave",\n  "[Practice] Review privileged access periodically",\n  "[Practice] Enforce least privilege and just-in-time access where possible"\n],[\n  "T1078.004 - Cloud accounts: enforce MFA and least privilege",\n  "T1556 - Protect authentication mechanisms from modification",\n  "T1621 - Multi-Factor Authentication Request Generation (MFA fatigue) awareness/controls"\n]],\n[7,"Continuous Vulnerability Management","Assess, track, and remediate vulnerabilities",[\n  "7.1 Establish and Maintain a Vulnerability Management Process",\n  "7.2 Establish and Maintain a Remediation Process",\n  "7.3 Perform Automated Operating System Patch Management",\n  "7.4 Perform Automated Application Patch Management",\n  "7.5 Perform Automated Vulnerability Scans of Internal Enterprise Assets",\n  "7.6 Perform Automated Vulnerability Scans of Externally-Exposed Enterprise Assets",\n  "7.7 Remediate Detected Vulnerabilities",\n  "[Practice] Install agents and/or scan the internal network periodically",\n  "[Practice] Scan external IPs and applications"\n],[\n  "T1190 - Reduce exposure of public-facing applications (patch/scan)",\n  "T1210 - Limit exploitation of remote services via timely patching",\n  "T1068 - Reduce privilege escalation via known vulnerabilities"\n]],\n[8,"Audit Log Management","Collect, retain, and review audit logs",[\n  "8.1 Establish and Maintain an Audit Log Management Process",\n  "8.2 Collect Audit Logs",\n  "8.3 Ensure Adequate Audit Log Storage",\n  "8.4 Standardize Time Synchronization",\n  "8.5 Collect Detailed Audit Logs",\n  "8.6 Collect DNS Query Audit Logs",\n  "8.7 Collect URL Request Audit Logs",\n  "8.8 Collect Command-Line Audit Logs",\n  "8.9 Centralize Audit Logs",\n  "8.10 Retain Audit Logs",\n  "8.11 Conduct Audit Log Reviews",\n  "8.12 Collect Service Provider Logs"\n],[\n  "T1070 - Detect attempts to clear or impair audit logs",\n  "T1562 - Detect impairment of defensive logging / sensors",\n  "T1105 - Monitor ingress tool transfer via enhanced logging"\n]],\n[9,"Email and Web Browser Protections","Protect against email and web-based threats",[\n  "9.1 Ensure Use of Only Fully Supported Browsers and Email Clients",\n  "9.2 Use DNS Filtering Services",\n  "9.3 Maintain and Enforce Network-Based URL Filters",\n  "9.4 Restrict Unnecessary or Unauthorized Browser and Email Client Extensions",\n  "9.5 Implement DMARC",\n  "9.6 Block Unnecessary File Types",\n  "9.7 Deploy and Maintain Email Server Anti-Malware Protections",\n  "[Practice] Create a whitelist of allowed extensions",\n  "[Practice] Block potentially malicious macro extensions (docm, dotm, xlsm, pptm)",\n  "[Practice] Block executable extensions (exe, ps1, bat, cmd, py, js)",\n  "[Practice] Create impostor / lookalike domain detection for emails"\n],[\n  "T1566 - Phishing: block and detect malicious emails",\n  "T1566.001 - Spearphishing attachment: block executables and macros from external mail",\n  "T1204.002 - User execution of malicious file: reduce via attachment controls",\n  "T1534 - Internal spearphishing: monitor/limit internal mail abuse"\n]],\n[10,"Malware Defenses","Prevent and control malware",[\n  "10.1 Deploy and Maintain Anti-Malware Software",\n  "10.2 Configure Automatic Anti-Malware Signature Updates",\n  "10.3 Disable Autorun and Autoplay for Removable Media",\n  "10.4 Configure Automatic Anti-Malware Scanning of Removable Media",\n  "10.5 Enable Anti-Exploitation Features",\n  "10.6 Centrally Manage Anti-Malware Software",\n  "10.7 Use Behavior-Based Anti-Malware Software",\n  "[Practice] Install antivirus on all possible hosts",\n  "[Practice] Ensure real-time protection and automatic updates",\n  "[Practice] Automatic isolation of host for critical malware detections"\n],[\n  "T1204 - User execution: EDR/AV coverage and alerting",\n  "T1059 - Script interpreters abused by malware: constrain and monitor",\n  "T1027 - Obfuscated files/info: behavior-based detection",\n  "T1105 - Ingress tool transfer: detect payload download"\n]],\n[11,"Data Recovery","Recover data after incidents",[\n  "11.1 Establish and Maintain a Data Recovery Process",\n  "11.2 Perform Automated Backups",\n  "11.3 Protect Recovery Data",\n  "11.4 Establish and Maintain an Isolated Instance of Recovery Data",\n  "11.5 Test Data Recovery"\n],[\n  "T1486 - Data encrypted for impact (ransomware): immutable/offline backups",\n  "T1490 - Inhibit system recovery: protect backup infrastructure and VSS",\n  "T1485 - Data destruction: recovery readiness"\n]],\n[12,"Network Infrastructure Management","Secure network infrastructure",[\n  "12.1 Ensure Network Infrastructure is Up-to-Date",\n  "12.2 Establish and Maintain a Secure Network Architecture",\n  "12.3 Securely Manage Network Infrastructure",\n  "12.4 Establish and Maintain Architecture Diagram(s)",\n  "12.5 Centralize Network Authentication, Authorization, and Auditing (AAA)",\n  "12.6 Use of Secure Network Management and Communication Protocols",\n  "12.7 Ensure Remote Devices Utilize a VPN and are Connecting to an Enterprise\'s AAA Infrastructure",\n  "12.8 Establish and Maintain Dedicated Computing Resources for All Administrative Work",\n  "[Practice] Segregate the network",\n  "[Practice] Create and maintain an inventory of all network devices",\n  "[Practice] Implement geolocation blocks",\n  "[Practice] Use dynamic lists of malicious IPs to block (firewall provider lists)",\n  "[Practice] Implement a ZTNA or micro-segmentation tool"\n],[\n  "T1021.001 - Restrict/monitor RDP across the network",\n  "T1021.002 - Restrict/monitor SMB lateral movement",\n  "T1021.006 - Restrict/monitor WinRM",\n  "T1133 - Control external remote services (VPN, exposed admin interfaces)",\n  "T1048 - Limit unauthorized protocol tunneling / exfil paths at perimeter"\n]],\n[13,"Network Monitoring and Defense","Monitor and defend the network",[\n  "13.1 Centralize Security Event Alerting",\n  "13.2 Deploy a Host-Based Intrusion Detection Solution",\n  "13.3 Deploy a Network Intrusion Detection Solution",\n  "13.4 Perform Traffic Filtering Between Network Segments",\n  "13.5 Manage Access Control for Remote Assets",\n  "13.6 Collect Network Traffic Flow Logs",\n  "13.7 Deploy a Host-Based Intrusion Prevention Solution",\n  "13.8 Deploy a Network Intrusion Prevention Solution",\n  "13.9 Deploy Port-Level Access Control",\n  "13.10 Perform Application Layer Filtering",\n  "13.11 Tune Security Event Alerting Thresholds",\n  "[Practice] Restrict RDP, SMB, RPC, and WinRM across the network",\n  "[Practice] Implement IPS and NAC",\n  "[Practice] Deploy and use a SIEM",\n  "[Practice] Maintain incident response playbooks and run tests",\n  "[Practice] Implement a honeypot connected to other security solutions"\n],[\n  "T1021 - Detect lateral movement via remote services (RDP/SMB/WinRM/SSH)",\n  "T1046 - Detect internal network scanning",\n  "T1071 - Detect application layer C2 / uncommon protocols",\n  "T1041 - Detect exfiltration over C2 channel",\n  "T1205 - Detect traffic signaling / covert channels where feasible"\n]],\n[14,"Security Awareness and Skills Training","Train the workforce on security",[\n  "14.1 Establish and Maintain a Security Awareness Program",\n  "14.2 Train Workforce Members to Recognize Social Engineering Attacks",\n  "14.3 Train Workforce Members on Authentication Best Practices",\n  "14.4 Train Workforce Members on Data Handling Best Practices",\n  "14.5 Train Workforce Members on Causes of Unintentional Data Exposure",\n  "14.6 Train Workforce Members on Recognizing and Reporting Security Incidents",\n  "14.7 Train Workforce on How to Identify and Report if Their Enterprise Assets are Missing Security Updates",\n  "14.8 Train Workforce on the Dangers of Connecting to and Transmitting Enterprise Data Over Insecure Networks",\n  "14.9 Conduct Role-Specific Security Awareness and Skills Training",\n  "[Practice] Send emails explaining real-world attacks (fake IT support, credential phishing, false promotions, malicious USB)",\n  "[Practice] Gather emails that are exposed on the internet",\n  "[Practice] Create a learning path for users",\n  "[Practice] Execute phishing tests by email, phone, physical channels, etc.",\n  "[Practice] Test the IT team by attempting password resets and MFA social engineering"\n],[\n  "T1566 - Phishing resilience through continuous training and testing",\n  "T1534 - Internal spearphishing awareness",\n  "T1204 - User execution: reduce via awareness of unexpected attachments/links",\n  "T1656 - Impersonation / social engineering of helpdesk and IT staff"\n]],\n[15,"Service Provider Management","Manage third-party service providers",[\n  "15.1 Establish and Maintain an Inventory of Service Providers",\n  "15.2 Establish and Maintain a Service Provider Management Policy",\n  "15.3 Classify Service Providers",\n  "15.4 Ensure Service Provider Contracts Include Security Requirements",\n  "15.5 Assess Service Providers",\n  "15.6 Monitor Service Providers",\n  "15.7 Securely Decommission Service Providers"\n],[\n  "T1199 - Trusted relationship abuse: limit and monitor third-party access",\n  "T1078.004 - Cloud account abuse via providers: contractual and technical controls",\n  "T1552 - Credentials in provider environments: require secure handling"\n]],\n[16,"Application Software Security","Secure the application lifecycle",[\n  "16.1 Establish and Maintain a Secure Application Development Process",\n  "16.2 Establish and Maintain a Process to Accept and Address Software Vulnerabilities",\n  "16.3 Perform Root Cause Analysis on Security Vulnerabilities",\n  "16.4 Establish and Manage an Inventory of Third-Party Software Components",\n  "16.5 Use Up-to-Date and Trusted Third-Party Software Components",\n  "16.6 Establish and Maintain a Severity Rating System and Process for Application Vulnerabilities",\n  "16.7 Use Standard Hardening Configuration Templates for Application Infrastructure",\n  "16.8 Separate Production and Non-Production Systems",\n  "16.9 Train Developers in Application Security Concepts and Secure Coding",\n  "16.10 Apply Secure Design Principles in Application Architectures",\n  "16.11 Leverage Vetted Modules or Services for Application Security Components",\n  "16.12 Implement Code-Level Security Checks",\n  "16.13 Conduct Application Penetration Testing",\n  "16.14 Conduct Threat Modeling",\n  "[Practice] Perform security testing (SAST/DAST/dependency scanning)"\n],[\n  "T1190 - Exploit public-facing application: secure SDLC and testing",\n  "T1505 - Server software component implants: integrity and change control",\n  "T1059 - Injection / script abuse in apps: input validation and CSP"\n]],\n[17,"Incident Response Management","Prepare for and respond to incidents",[\n  "17.1 Designate Personnel to Manage Incident Handling",\n  "17.2 Establish and Maintain Contact Information for Reporting Security Incidents",\n  "17.3 Establish and Maintain an Enterprise Process for Reporting Incidents",\n  "17.4 Establish and Maintain an Incident Response Process",\n  "17.5 Assign Key Roles and Responsibilities",\n  "17.6 Define Mechanisms for Communicating During Incident Response",\n  "17.7 Conduct Routine Incident Response Exercises",\n  "17.8 Conduct Post-Incident Reviews",\n  "17.9 Establish and Maintain Security Incident Thresholds"\n],[\n  "T1486 - Ransomware response playbooks exercised",\n  "T1078 - Compromised account response playbooks",\n  "T1566 - Phishing incident handling and containment"\n]],\n[18,"Penetration Testing","Test defenses through controlled attacks",[\n  "18.1 Establish and Maintain a Penetration Testing Program",\n  "18.2 Perform Periodic External Penetration Tests",\n  "18.3 Remediate Penetration Test Findings",\n  "18.4 Validate Security Measures",\n  "18.5 Perform Periodic Internal Penetration Tests",\n  "[Practice] Create a routine of meetings between pentesters and developers to discuss vulnerabilities and good practices"\n],[\n  "T1190 - Validate public-facing app defenses via external tests",\n  "T1021 - Validate lateral movement controls via internal tests",\n  "T1078 - Validate account and privilege controls via purple-team style tests"\n]],\n];\nconst objectives = {\n  0: "This is a custom foundational baseline, not an official numbered CIS Control. Physical security protects the people, facilities, devices, and information that support the organization. A person who can enter an office, server room, or unattended workstation may bypass many logical controls, steal equipment or records, connect unauthorized devices, or obtain exposed credentials. Clear access rules, monitored entry points, visitor controls, secure work areas, and rapid badge revocation reduce these opportunities and provide evidence for investigations.",\n  1: "Maintain a complete, accurate inventory of all enterprise assets (endpoints, servers, network gear, IoT, cloud). You cannot protect what you do not know exists; inventory is the foundation for every other control.",\n  2: "Know which software is installed and authorized, and keep it supported. Unauthorized or end-of-life software is a common path for attackers and a major source of unpatched risk.",\n  3: "Identify, classify, protect, retain, and dispose of data appropriately. Most breaches aim at data; strong data protection limits impact when other controls fail.",\n  4: "Hardened, consistent configurations reduce attack surface. Default settings favor usability over security; secure baselines and drift monitoring close easy entry points.",\n  5: "Accounts and credentials are the primary target of many attacks. Strong account hygiene (unique passwords, no shared accounts, no dormant privileged access) sharply reduces successful compromise.",\n  6: "Least privilege and timely access revocation limit what an attacker can do after obtaining a valid account. MFA on remote, external, and admin access blocks many credential-based intrusions.",\n  7: "Unpatched vulnerabilities remain one of the most exploited paths. Continuous discovery and timely remediation close known holes before they are weaponized at scale.",\n  8: "Without reliable logs you cannot detect, investigate, or recover effectively. Centralized, protected, reviewed audit data is essential for both operations and incident response.",\n  9: "Email and the web are the main delivery channels for phishing and malware. Filtering, blocking risky file types, and hardening browsers/email clients stop many initial compromises.",\n  10: "Malware is still a core attacker tool. Broad coverage, up-to-date signatures/behavior detection, and rapid response (including isolation) reduce successful infection and spread.",\n  11: "When prevention fails, recovery is the last line of defense—especially against ransomware. Tested, protected, offline or immutable backups enable recovery without paying attackers.",\n  12: "Network design and device hardening constrain lateral movement and exposure. Segmentation, secure management, and controlled remote access make compromise harder to expand.",\n  13: "You cannot respond to what you cannot see. Monitoring, detection, and defensive controls on the network turn raw traffic and alerts into timely action.",\n  14: "People are frequently the first target. Awareness and practical skills reduce successful phishing, social engineering, and accidental data exposure.",\n  15: "Third parties often hold your data or access your systems. Managing providers as part of your risk surface prevents supply-chain and trusted-relationship abuse.",\n  16: "Applications—especially internet-facing ones—are high-value targets. Secure development, testing, and dependency management reduce exploitable defects before production.",\n  17: "Incidents are inevitable. Prepared roles, processes, and practiced playbooks shorten detection and containment time and improve recovery quality.",\n  18: "Penetration tests validate whether controls work against real techniques. Findings and retests close gaps that paper policies and scanners miss."\n};\nconst statuses=["Not assessed","In progress","Implemented","Not applicable"];\nlet project={};\nlet saveTimer;\nconst esc=s=>String(s??"").replace(/[&<>"\']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",\'"\':"&quot;","\'":"&#39;"}[c]));\nfunction toast(msg){const t=document.getElementById("toast");t.textContent=msg;t.style.display="block";setTimeout(()=>t.style.display="none",2200)}\nasync function api(path,options={}){const r=await fetch(path,options);if(!r.ok){let m=await r.text();throw new Error(m||r.statusText)}return r.json()}\nfunction ensure(n){\n  if(!project.controls[n])project.controls[n]={notes:"",status:statuses[0],images:[],requirements:[],mitre:[]};\n  const expected=controls.find(c=>c[0]===n);\n  const lenR=expected?expected[3].length:0;\n  const lenM=expected?expected[4].length:0;\n  if(!Array.isArray(project.controls[n].requirements))project.controls[n].requirements=[];\n  if(!Array.isArray(project.controls[n].mitre))project.controls[n].mitre=[];\n  while(project.controls[n].requirements.length<lenR)project.controls[n].requirements.push(false);\n  if(project.controls[n].requirements.length>lenR)project.controls[n].requirements=project.controls[n].requirements.slice(0,lenR);\n  while(project.controls[n].mitre.length<lenM)project.controls[n].mitre.push(false);\n  if(project.controls[n].mitre.length>lenM)project.controls[n].mitre=project.controls[n].mitre.slice(0,lenM);\n  return project.controls[n];\n}\nfunction progressOf(n){\n  const d=ensure(n);\n  const tr=d.requirements.length, tm=d.mitre.length;\n  const dr=d.requirements.filter(Boolean).length, dm=d.mitre.filter(Boolean).length;\n  const total=tr+tm, done=dr+dm;\n  return {\n    doneReq:dr, totalReq:tr, pctReq:tr?Math.round(dr/tr*100):0,\n    doneMitre:dm, totalMitre:tm, pctMitre:tm?Math.round(dm/tm*100):0,\n    done, total, pct:total?Math.round(done/total*100):0\n  };\n}\nfunction render(){\n  const q=document.getElementById("search").value.toLowerCase();\n  const root=document.getElementById("controls");root.innerHTML="";\n  let shown=0,doneControls=0,totalAll=0,doneAll=0;\n  controls.forEach(([n,en,sub,reqs,mitre])=>{\n    const d=ensure(n);\n    const prog=progressOf(n);\n    totalAll+=prog.total;doneAll+=prog.done;\n    if(d.status==="Implemented")doneControls++;\n    const hay=[n,en,sub,d.notes,d.status,...reqs,...mitre].join(" ").toLowerCase();\n    if(q&&!hay.includes(q))return;\n    shown++;\n    const card=document.createElement("section");card.className="card";card.id="control-"+n;\n    const head=document.createElement("div");head.className="card-head";\n    const helpPop=document.createElement("div");\n    helpPop.className="help-pop";\n    helpPop.innerHTML=`<strong>Objective & importance</strong>${esc(objectives[n]||"")}`;\n    head.innerHTML=`<div class="num">${n}</div><div class="heading"><strong>${esc(en)}</strong><span>${esc(sub)}</span></div><div class="status">${esc(d.status)}</div><button type="button" class="help-btn" title="Why this control matters" aria-label="Control objective">?</button><span>⌄</span>`;\n    const helpBtn=head.querySelector(".help-btn");\n    helpBtn.onclick=(ev)=>{ev.stopPropagation();helpPop.classList.toggle("open");};\n    head.onclick=()=>card.classList.toggle("open");\n    card.appendChild(head);\n    card.appendChild(helpPop);\n    const progWrap=document.createElement("div");progWrap.className="progress-wrap";\n    progWrap.innerHTML=`\n      <div class="progress-bar"><div class="progress-fill" style="width:${prog.pctReq}%"></div></div>\n      <div class="progress-label">CIS / practice: ${prog.doneReq}/${prog.totalReq} · ${prog.pctReq}%</div>\n      <div class="progress-bar" style="margin-top:6px"><div class="progress-fill attack" style="width:${prog.pctMitre}%"></div></div>\n      <div class="progress-label">ATT&CK TTPs: ${prog.doneMitre}/${prog.totalMitre} · ${prog.pctMitre}%</div>`;\n    card.appendChild(progWrap);\n    const editor=document.createElement("div");editor.className="editor";\n    let reqHtml="", mitreHtml="";\n    if(reqs.length){\n      reqHtml=`<div class="section-title">CIS safeguards and practice items</div><ul class="req-list" id="reqs-${n}">`+\n        reqs.map((txt,i)=>{\n          const isPractice=txt.startsWith("[Practice]");\n          const display=isPractice?txt.replace(/^\\[Practice\\]\\s*/,""):txt;\n          return `<li class="${d.requirements[i]?"done":""}${isPractice?" practice":""}">\n          <input type="checkbox" id="req-${n}-${i}" ${d.requirements[i]?"checked":""}>\n          <label for="req-${n}-${i}">${isPractice?\'<span class="tag practice">[Practice]</span>\':""}${esc(display)}</label>\n        </li>`;\n        }).join("")+`</ul>`;\n    }\n    if(mitre.length){\n      mitreHtml=`<div class="section-title attack">Relevant ATT&CK techniques / TTPs</div><ul class="req-list" id="mitre-${n}">`+\n        mitre.map((txt,i)=>`<li class="${d.mitre[i]?"done":""} attack">\n          <input type="checkbox" id="mitre-${n}-${i}" ${d.mitre[i]?"checked":""}>\n          <label for="mitre-${n}-${i}"><span class="tag attack">[ATT&CK]</span>${esc(txt)}</label>\n        </li>`).join("")+`</ul>`;\n    }\n    editor.innerHTML=`${reqHtml}${mitreHtml}\n      <label for="status-${n}">Overall status</label>\n      <select id="status-${n}">${statuses.map(s=>`<option ${d.status===s?"selected":""}>${s}</option>`).join("")}</select>\n      <label for="notes-${n}">Notes / action plan / evidence</label>\n      <textarea id="notes-${n}" placeholder="Record the current state, gaps, owners, links, evidence, and next steps...">${esc(d.notes)}</textarea>\n      <label>Images and visual evidence</label>\n      <div class="actions"><input type="file" id="images-${n}" accept="image/*" multiple><span class="hint">Maximum 8 MB per image.</span></div>\n      <div class="images" id="gallery-${n}"></div>`;\n    card.appendChild(editor);\n    root.appendChild(card);\n    const statusEl=editor.querySelector("select");\n    const notesEl=editor.querySelector("textarea");\n    const filesEl=editor.querySelector(\'input[type=file]\');\n    statusEl.onchange=()=>{d.status=statusEl.value;head.querySelector(".status").textContent=d.status;scheduleSave();updateSummary();};\n    notesEl.oninput=()=>{d.notes=notesEl.value;scheduleSave()};\n    filesEl.onchange=()=>addImages(n,filesEl.files);\n    const updateBars=()=>{\n      const p=progressOf(n);\n      const fills=card.querySelectorAll(".progress-fill");\n      const labels=card.querySelectorAll(".progress-label");\n      if(fills[0])fills[0].style.width=p.pctReq+"%";\n      if(fills[1])fills[1].style.width=p.pctMitre+"%";\n      if(labels[0])labels[0].textContent=`CIS / practice: ${p.doneReq}/${p.totalReq} · ${p.pctReq}%`;\n      if(labels[1])labels[1].textContent=`ATT&CK TTPs: ${p.doneMitre}/${p.totalMitre} · ${p.pctMitre}%`;\n    };\n    reqs.forEach((_,i)=>{\n      const cb=document.getElementById(`req-${n}-${i}`);\n      if(!cb)return;\n      cb.onchange=()=>{d.requirements[i]=cb.checked;const li=cb.closest("li");if(li)li.classList.toggle("done",cb.checked);updateBars();scheduleSave();updateSummary();};\n    });\n    mitre.forEach((_,i)=>{\n      const cb=document.getElementById(`mitre-${n}-${i}`);\n      if(!cb)return;\n      cb.onchange=()=>{d.mitre[i]=cb.checked;const li=cb.closest("li");if(li)li.classList.toggle("done",cb.checked);updateBars();scheduleSave();updateSummary();};\n    });\n    renderGallery(n);\n  });\n  updateSummary(shown,doneControls,doneAll,totalAll);\n}\nfunction updateSummary(shown,doneControls,doneAll,totalAll){\n  if(shown===undefined){\n    let s=0,dc=0,da=0,ta=0;\n    const q=document.getElementById("search").value.toLowerCase();\n    controls.forEach(([n,en,sub,reqs,mitre])=>{\n      const d=ensure(n);const p=progressOf(n);ta+=p.total;da+=p.done;\n      if(d.status==="Implemented")dc++;\n      const hay=[n,en,sub,d.notes,d.status,...reqs,...mitre].join(" ").toLowerCase();\n      if(!q||hay.includes(q))s++;\n    });\n    shown=s;doneControls=dc;doneAll=da;totalAll=ta;\n  }\n  const overallPct=totalAll?Math.round((doneAll/totalAll)*100):0;\n  document.getElementById("summary").textContent=\n    `${shown} of 19 controls · ${doneControls} Implemented · ${doneAll}/${totalAll} items (CIS+practice+ATT&CK) · ${overallPct}%`;\n}\nfunction renderGallery(n){\n  const gallery=document.getElementById("gallery-"+n);if(!gallery)return;\n  gallery.innerHTML="";\n  ensure(n).images.forEach((img,i)=>{\n    const item=document.createElement("div");item.className="image-item";\n    item.innerHTML=`<button class="remove" title="Remove image">×</button><img src="${img.data}" alt="${esc(img.name)}"><small>${esc(img.name)}</small>`;\n    item.querySelector("button").onclick=()=>{ensure(n).images.splice(i,1);renderGallery(n);scheduleSave()};\n    gallery.appendChild(item);\n  });\n}\nasync function addImages(n,fileList){\n  for(const file of fileList){\n    if(!file.type.startsWith("image/")){toast("File ignored: select an image.");continue}\n    if(file.size>8*1024*1024){toast(file.name+" exceeds 8 MB.");continue}\n    const data=await new Promise((resolve,reject)=>{const r=new FileReader();r.onload=()=>resolve(r.result);r.onerror=reject;r.readAsDataURL(file)});\n    ensure(n).images.push({name:file.name,type:file.type,data});\n  }\n  renderGallery(n);scheduleSave();\n}\nfunction scheduleSave(){clearTimeout(saveTimer);saveTimer=setTimeout(saveNow,450)}\nasync function saveNow(){try{await api("/api/project",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(project)});toast("Changes saved.");}catch(e){toast("Save error: "+e.message)}}\nasync function exportProject(){\n  try{await saveNow();const blob=new Blob([JSON.stringify(project,null,2)],{type:"application/json"});const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="cis_controls_project.json";a.click();URL.revokeObjectURL(a.href)}catch(e){toast("Export failed: "+e.message)}\n}\ndocument.getElementById("importFile").onchange=async e=>{\n  const file=e.target.files[0];if(!file)return;\n  try{\n    const incoming=JSON.parse(await file.text());\n    if(!incoming.controls||typeof incoming.controls!=="object")throw new Error("Invalid project format.");\n    if(!confirm("Importing this project will replace the currently open data. Continue?"))return;\n    project=await api("/api/project",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(incoming)});render();toast("Project imported and saved.");\n  }catch(err){toast("Could not import: "+err.message)}finally{e.target.value=""}\n};\ndocument.getElementById("search").oninput=render;\n(async()=>{try{project=await api("/api/project");render()}catch(e){toast("Failed to load project: "+e.message)}})();\n</script>\n</body></html>\n'


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body, content_type="application/json; charset=utf-8"):
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            self._send(200, HTML, "text/html; charset=utf-8")
        elif path == "/api/project":
            with LOCK:
                self._send(200, json.dumps(PROJECT, ensure_ascii=False))
        else:
            self._send(404, '{"error":"Not found"}')

    def do_POST(self):
        if urlparse(self.path).path != "/api/project":
            return self._send(404, '{"error":"Not found"}')
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 100 * 1024 * 1024:
                return self._send(413, '{"error":"Invalid payload or larger than 100 MB"}')
            incoming = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(incoming, dict) or not isinstance(incoming.get("controls"), dict):
                return self._send(400, '{"error":"Invalid project format"}')
            fresh = empty_project()
            status_map = {
                "Não avaliado": "Not assessed",
                "Em andamento": "In progress",
                "Implementado": "Implemented",
                "Não aplicável": "Not applicable",
            }
            for number in fresh["controls"]:
                item = incoming["controls"].get(number, {})
                if not isinstance(item, dict):
                    continue
                images = item.get("images", [])
                if not isinstance(images, list):
                    images = []
                valid_images = []
                for img in images:
                    if not isinstance(img, dict) or not isinstance(img.get("data"), str):
                        continue
                    data = img["data"]
                    if not data.startswith("data:image/") or len(data) > (MAX_IMAGE_BYTES * 4 // 3 + 1000):
                        continue
                    valid_images.append({
                        "name": str(img.get("name", "image"))[:255],
                        "type": str(img.get("type", "image/*"))[:100],
                        "data": data,
                    })
                exp_req = len(fresh["controls"][number]["requirements"])
                exp_mitre = len(fresh["controls"][number]["mitre"])
                status = item.get("status")
                status = status_map.get(status, status)
                if status not in STATUSES:
                    status = "Not assessed"
                fresh["controls"][number] = {
                    "notes": str(item.get("notes", ""))[:200000],
                    "status": status,
                    "images": valid_images,
                    "requirements": _normalize_bool_list(item.get("requirements", []), exp_req),
                    "mitre": _normalize_bool_list(item.get("mitre", []), exp_mitre),
                }
            with LOCK:
                PROJECT.clear()
                PROJECT.update(fresh)
                save_project()
                result = json.dumps(PROJECT, ensure_ascii=False)
            self._send(200, result)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, '{"error":"Invalid JSON"}')
        except OSError as exc:
            self._send(500, json.dumps({"error": str(exc)}))

    def log_message(self, fmt, *args):
        pass


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    url = f"http://{HOST}:{PORT}"
    print(f"InfoSec Analyst Handbook available at: {url}")
    print(f"Data file: {PROJECT_FILE}")
    print("Press Ctrl+C to stop.")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
