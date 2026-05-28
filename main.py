"""
Main correlator - main.py

Imports individual log parsers, merges events chronologically,
and correlates multi-stage attack patterns from a single IP source, scores threats, maps to
MITRE ATT&CK techniques, and exports results in text and JSON formats.
"""

import os
import json  # Added to load the mitre_rules.json file
from datetime import datetime
from parsers.auth_parser import parse_auth_log
from parsers.web_parser import parse_web_log

# THREAT SCORING CONSTANTS
SCORE_SSH_FAIL       = 2   # Points per failed SSH attempt
SCORE_SSH_FAIL_CAP   = 20  # Max score contribution from failures alone (prevents inflation from slow brute forces)
SCORE_SSH_COMPROMISE = 40  # Confirmed credential compromise is the heaviest 
SCORE_WEB_PROBE      = 15  # Per probe, post-compromise only

# EVENT MERGING
def merge_all_events(auth_path: str, web_path: str) -> list[dict]:
    """
    Collects events from both parsers, merges them, and sorts them
    chronologically by their normalized Python datetime objects.
    """
    all_events = []

    if os.path.exists(auth_path):
        all_events.extend(parse_auth_log(auth_path)) #appends each dict in the returned events list one by one to the all_events list
    else:
        print(f"[-] Warning: {auth_path} not found.")

    if os.path.exists(web_path):
        all_events.extend(parse_web_log(web_path))
    else:
        print(f"[-] Warning: {web_path} not found.")

    # Merge both log sources into one master chronological timeline
    all_events.sort(key=lambda x: x["timestamp"])
    return all_events

# MITRE ATT&CK LOADER
def load_mitre_mappings(filepath: str):
    """
    Loads MITRE ATT&CK technique definitions from a JSON file.
    Returns a dict with technique ID as the key, e.g.:
        { "T1110": { "name": "Brute Force", "tactic": "Credential Access", ... } 
    Returns an empty dict if the file is missing (alerts will still
    generate, just without enriched technique names and tactic context)
    """
    if not os.path.exists(filepath):
        print(f"[-] Warning: {filepath} not found. Alerts will lack MITRE context.")
        return {}
    with open(filepath, "r") as f:
        return json.load(f)


def get_technique_label(technique_id: str, mitre_db: dict):
    """Cleanly format the enriched MITRE metadata string
       to build a clean label from a MITRE technique ID.
       Example output: "T1110 -- Brute Force | Credential Access"
    """
    if technique_id in mitre_db:
        t_info = mitre_db[technique_id]
        return f"({technique_id} -- {t_info['name']} | {t_info['tactic']})"
    return f"({technique_id})"  # fallback to just the ID if technique isn't in the db


def calculate_severity(score: int):
    """Maps numerical threat scores to standardized severity tiers."""
    if score >= 70:   return "CRITICAL"
    elif score >= 40: return "HIGH"
    elif score >= 20: return "MEDIUM"
    return "LOW"

#CORRELATION BLOCK
def correlate_timeline(events: list[dict], mitre_db: dict) -> tuple[list[str], dict]:
    """
    Scans the unified timeline and detects multi-stage attack patterns.

    Patterns detected:
    - SSH brute force          : 5+ failed logins from same IP (T1110)
    - Credential compromise    : Success after failures from same IP (T1078)
    - Post-compromise recon    : Web probing from a confirmed attacker IP (T1190)
    - Unauthenticated probing  : Sensitive endpoint hits with no prior SSH context
    - Web scanning             : 404 responses suggesting automated path guessing
    """
    alerts = [] #holds security warnings generated during correlation analysis

    # A dictionary to track the state of each IP address as we process the events (stateful in-memory tracking database that prevents treating every log line as an isolated event)
    # Each key is an IP address, and the value is another dictionary that holds information about that IP's activity
    ip_tracker = {}  # Structure: { ip: { "failed_ssh_count": int, "ssh_compromised": bool, ... } }

    for event in events:
        ip     = event["source_ip"]
        e_type = event["event_type"]
        ts     = event["timestamp"].strftime("%H:%M:%S") #formats the datetime object back into a clean string timestamp for warning logs

        if ip not in ip_tracker:  # First time seeing this IP, so initialise its tracking info
            ip_tracker[ip] = {
                "failed_ssh_count": 0,
                "web_probe_count" : 0,
                "ssh_compromised" : False,
                "threat_score"    : 0,  # Track risk points per IP address
            }
        
        # A reference pointer tracking the current state of this specific IP (i.e. the active data dict in ip_tracker)
        # Updates every iteration
        tracker = ip_tracker[ip]   

        # ---- SSH Brute Force (T1110) ----
        # Count every authentication failure and alert once the threshold is reached
        if e_type == "ssh_failed": 
            tracker["failed_ssh_count"] += 1
            
            # Score accumulation: +2 per failure, capped at 20 points.
            # Cap is checked against failure count directly so scoring from
            # other event types (SSH compromise, web probes) is never affected.
            if tracker["failed_ssh_count"] * SCORE_SSH_FAIL <= SCORE_SSH_FAIL_CAP:
                tracker["threat_score"] += SCORE_SSH_FAIL

            # Alert threshold = 5 failures (ensures it fires only once per attacking IP)
            if tracker["failed_ssh_count"] == 5:
                label = get_technique_label("T1110", mitre_db)
                alerts.append(
                    f"[*] ALERT     [{ts}] Brute-force signature detected from {ip} "
                    f"— 5+ failed SSH attempts {label}"
                )

        # ---- Credential Compromise (T1078) ----
        # A successful login that followed prior failures = likely brute force success.
        elif e_type == "ssh_success":
            if tracker["failed_ssh_count"] >= 3:
                tracker["ssh_compromised"] = True
                tracker["threat_score"] += SCORE_SSH_COMPROMISE 
                
                label = get_technique_label("T1078", mitre_db)
                alerts.append(
                    f"[!] CRITICAL  [{ts}] Successful SSH login from {ip} after "
                    f"{tracker['failed_ssh_count']} failures — possible credential compromise "
                    f"{label}"
                )

        # ---- Post-Compromise Web Recon (T1190) ----
        # Sensitive endpoint probe from an IP that already has a confirmed SSH compromise.
        elif e_type == "web_probe":
            if tracker["ssh_compromised"]:
                tracker["web_probe_count"] += 1
                tracker["threat_score"] += SCORE_WEB_PROBE  
        
                # Alert on first probe only
                if tracker["web_probe_count"] == 1:
                    label = get_technique_label("T1190", mitre_db)
                    alerts.append(
                        f"[!] CRITICAL  [{ts}] Post-compromise recon started — confirmed attacker {ip} "
                        f"probing sensitive endpoints {label}"
                    )

            else:
                # No SSH history (suspicious on its own but lower confidence)
                label = get_technique_label("T1190", mitre_db)
                alerts.append(
                    f"[*] ALERT     [{ts}] Unauthenticated probe from {ip}: {event['details']} {label}"
                )

        # ---- Web Scanning Behavior ----
        # Repeated 404s on non-sensitive paths suggest automated directory brute-forcing.
        elif e_type == "web_scan":
            alerts.append(
                f"[-] WARNING   [{ts}] Possible web scanning from {ip}: {event['details']}"
            )

    return alerts, ip_tracker

#OUTPUT EXPORTERS
def export_text(timeline: list[dict], alerts: list[str], profiles: dict, filepath: str):
    """
    Writes an investigation report to a .txt file.
    Mirrors the console output so analysts can save and share findings.
    """
    os.makedirs("output", exist_ok=True)

    with open(filepath, "w") as f:
        f.write("=" * 65 + "\n")
        f.write("       Threat Timeline Reconstruction \n")
        f.write(f"       Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 65 + "\n\n")

        # Event feed section
        f.write("CHRONOLOGICAL EVENT FEED\n")
        f.write("-" * 65 + "\n")
        for event in timeline:
            ts = event["timestamp"].strftime("%H:%M:%S")
            f.write(
                f"  [{ts}]  {event['service'].upper():<6}  "
                f"{event['source_ip']:<16}  {event['details']}\n"
            )

        # Alerts section
        f.write(f"\nSECURITY ALERTS ({len(alerts)} total)\n")
        f.write("-" * 65 + "\n")
        for alert in alerts:
            f.write(f"  {alert}\n")

        # Scoring section
        f.write(f"\nHOST RISK PROFILING MATRIX\n")
        f.write("-" * 65 + "\n")
        for ip, data in profiles.items():
            if data["threat_score"] > 0:
                sev_label = calculate_severity(data["threat_score"])
                f.write(
                    f"  Host: {ip:<16} | Aggregated Score: {data['threat_score']:<3} "
                    f"| Severity Tier: [{sev_label}]\n"
                )

    print(f"[+] Text report saved to {filepath}")


def export_json(timeline: list[dict], alerts: list[str], profiles: dict, filepath: str):
    """
    Writes structured JSON output (for downstream analysis or future integration)
    Timestamps are serialized to ISO format strings since datetime object isn't JSON-serializable
    """
    os.makedirs("output", exist_ok=True)

    output = {
        "generated_at": datetime.now().isoformat(),
        "event_count":  len(timeline),
        "alert_count":  len(alerts),
        # Copy the original event dict with timestamp converted from datetime to ISO string
        "timeline": [
            {**e, "timestamp": e["timestamp"].isoformat()}
            for e in timeline
        ],
        "alerts": alerts,
        # Only export IPs that actually accumulated a score
        "threat_scores": {
            ip: {
                "score":    data["threat_score"],
                "severity": calculate_severity(data["threat_score"]),
            }
            for ip, data in profiles.items()
            if data["threat_score"] > 0
        },
    }

    with open(filepath, "w") as f:
        json.dump(output, f, indent=2)

    print(f"[+] JSON report saved to {filepath}")

#ENTRY POINT
#To run: python3 main.py
if __name__ == "__main__":
    print("=" * 65)
    print("       Threat Timeline Reconstruction")
    print("=" * 65)

    # Load MITRE Knowledge Base
    mitre_data = load_mitre_mappings("mitre/mappings.json")

    # Parse and merge both log sources
    timeline = merge_all_events("logs/auth.log", "logs/access.log")
    print(f"\n[+] Loaded {len(timeline)} total events across both log sources.\n")

    # Print the unified chronological event feed
    print("-" * 65)
    print("CHRONOLOGICAL EVENT FEED")
    print("-" * 65)
    for event in timeline:
        ts = event["timestamp"].strftime("%H:%M:%S")
        print(
            f"  [{ts}]  {event['service'].upper():<6}  "  # Uses padding alignment markers to format the data to fixed width columns(left-aligned) for cleaner visualisation
            f"{event['source_ip']:<16}  {event['details']}"
        )

    # Run correlation and print alerts
    print(f"\n{'-' * 65}")
    print("SECURITY ANALYSIS")
    print("-" * 65)

    alerts, final_profiles = correlate_timeline(timeline, mitre_data)

    if alerts:
        print(f"\n[+] {len(alerts)} alert(s) generated:\n")
        for alert in alerts:
            print(f"  {alert}")
    else:
        print("\n[+] No suspicious activity detected.")

    # Print Threat Scoring Matrix Summary
    print(f"\n{'-' * 65}")
    print("HOST RISK PROFILING MATRIX")
    print("-" * 65)
    for target_ip, data in final_profiles.items():
        if data["threat_score"] > 0:
            sev_label = calculate_severity(data["threat_score"])
            print(f"  Host: {target_ip:<16} | Aggregated Score: {data['threat_score']:<3} | Severity Tier: [{sev_label}]")

    print(f"\n{'-' * 65}")

    # Export results to disk in both formats
    print(f"\n{'-' * 65}")
    print("EXPORTING REPORTS")
    print("-" * 65 + "\n")
    export_text(timeline, alerts, final_profiles, "output/timeline_report.txt")
    export_json(timeline, alerts, final_profiles, "output/timeline_report.json")
