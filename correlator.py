"""
Main correlator - correlator.py

Imports individual log parsers, merges events chronologically,
and correlates multi-stage attack patterns from a single IP source.
"""

import os
from parsers.auth_parser import parse_auth_log
from parsers.web_parser import parse_web_log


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


def correlate_timeline(events: list[dict]) -> list[str]:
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
                "ssh_compromised" :  False,
            }
        
        # A reference pointer tracking the current state of this specific IP (i.e. the active data dict in ip_tracker)
        # Updates every iteration
        tracker = ip_tracker[ip]   

        # ---- SSH Brute Force (T1110) ----
        # Count every authentication failure and alert once the threshold is reached
        if e_type == "ssh_failed": 
            tracker["failed_ssh_count"] += 1

            # Alert threshold = 5 failures (ensures it fires only once per attacking IP)
            if tracker["failed_ssh_count"] == 5:
                alerts.append(
                    f"[*] ALERT     [{ts}] Brute-force signature detected from {ip} "
                    f"— 5+ failed SSH attempts (MITRE T1110)"
                )

        # ---- Credential Compromise (T1078) ----
        # A successful login that followed prior failures = likely brute force success.
        elif e_type == "ssh_success":
            if tracker["failed_ssh_count"] >= 3:
                tracker["ssh_compromised"] = True
                alerts.append(
                    f"[!] CRITICAL  [{ts}] Successful SSH login from {ip} after "
                    f"{tracker['failed_ssh_count']} failures — possible credential compromise "
                    f"(MITRE T1078)"
                )

        # ---- Post-Compromise Web Recon (T1190) ----
        # Sensitive endpoint probe from an IP that already has a confirmed SSH compromise.
        elif e_type == "web_probe":
            if tracker["ssh_compromised"]:
                tracker["web_probe_count"] += 1
        
                # Alert on first probe only
                if tracker["web_probe_count"] == 1:
                    alerts.append(
                    f"[!] CRITICAL  [{ts}] Post-compromise recon started — confirmed attacker {ip} "
                    f"probing sensitive endpoints (MITRE T1190)"
                )

            else:
                # No SSH history (suspicious on its own but lower confidence)
                alerts.append(
                    f"[*] ALERT     [{ts}] Unauthenticated probe from {ip}: {event['details']}"
                )

        # ---- Web Scanning Behavior ----
        # Repeated 404s on non-sensitive paths suggest automated directory brute-forcing.
        elif e_type == "web_scan":
            alerts.append(
                f"[-] WARNING   [{ts}] Possible web scanning from {ip}: {event['details']}"
            )

    return alerts

#To run: python3 correlator.py
if __name__ == "__main__":
    print("-" * 65)
    print("       Threat Timeline Reconstruction")
    print("-" * 65)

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

    alerts = correlate_timeline(timeline)

    if alerts:
        print(f"\n[+] {len(alerts)} alert(s) generated:\n")
        for alert in alerts:
            print(f"  {alert}")
    else:
        print("\n[+] No suspicious activity detected.")
