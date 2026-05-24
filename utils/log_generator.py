"""
Simple log generator used for cybersecurity testing/demo purposes.

This script creates:
1. auth.log   - SSH login activity
2. access.log - Web server requests

Scenarios simulated(MITRE ATT&CK):
- Normal user activity
- T1110 : Brute Force (repeated SSH failures from attacker IP)
- T1078 : Valid Accounts (successful SSH login after brute force)
- T1190 : Exploit Public-Facing Application (web probing post-login)
"""

import os
from datetime import datetime, timedelta

# Create logs folder if it doesn't already exist
os.makedirs("logs", exist_ok=True)

# Main IPs used in the simulation
TARGET_IP = "192.168.1.50"
ATTACKER_IP = "203.0.113.5"

# Legitimate users to make the logs feel realistic
NORMAL_IPS = [
    "192.168.1.10",
    "192.168.1.12",
    "198.51.100.42"
]

# Start timeline from 2 hours ago
base_time = datetime.now() - timedelta(hours=2)


# -------------------------------------------------------------------
# AUTH.LOG GENERATION
# -------------------------------------------------------------------
# Simulates Linux SSH authentication logs.
# Mix normal login activity with an attack sequence.

auth_events = []

# Normal SSH logins from real users
for i, ip in enumerate(NORMAL_IPS):

    # Spread events out naturally over time (every 15 minutes)
    log_time = base_time + timedelta(minutes=i * 15)
    # Formats Python datetime object into standard Linux syslog format (May 24 20:30:15)
    timestamp = log_time.strftime("%b %d %H:%M:%S") 
    
    #e.g.log: May 24 20:45:00 ubuntu-server sshd[5678]:  Failed password for invalid user admin from 203.0.113.5 port 51234 ssh2
    auth_events.append((
        log_time,
        f"{timestamp} ubuntu-server sshd[1234]: "
        f"Accepted password for ubuntu from {ip} port 49212 ssh2"  
    ))  

# Simulated brute-force attack
# Multiple failed login attempts coming from the same attacker IP
for i in range(12):

    # Attempts happen every 8 seconds(quickly) starting 45 minutes after the base time
    log_time = base_time + timedelta(minutes=45, seconds=i * 8)
    timestamp = log_time.strftime("%b %d %H:%M:%S")

    auth_events.append((
        log_time,
        f"{timestamp} ubuntu-server sshd[5678]: "
        f"Failed password for invalid user admin "
        f"from {ATTACKER_IP} port 51234 ssh2"
    ))

# Eventually the attacker succeeds in logging in
success_time = base_time + timedelta(minutes=47)

timestamp = success_time.strftime("%b %d %H:%M:%S")

auth_events.append((
    success_time,
    f"{timestamp} ubuntu-server sshd[5678]: "
    f"Accepted password for admin "
    f"from {ATTACKER_IP} port 51234 ssh2"
))

# Sorts the events by the first item (log_time) in each tuple to ensure chronological order
auth_events.sort(key=lambda x: x[0])


# -------------------------------------------------------------------
# ACCESS.LOG GENERATION
# -------------------------------------------------------------------
# Simulates Apache/Nginx web traffic.
# Includes both normal browsing and attacker probing.

web_events = []

# Legitimate users visiting the website normally
for i, ip in enumerate(NORMAL_IPS):

    log_time = base_time + timedelta(minutes=i * 12)
    # Formats the time to standard Combined Log Format conventions used by web servers (24/May/2026:20:30:15 +0000)
    timestamp = log_time.strftime("%d/%b/%Y:%H:%M:%S +0000")

    web_events.append((
        log_time,
        f'{ip} - - [{timestamp}] '
        f'"GET /index.html HTTP/1.1" 200 4321'
    ))

# Sensitive files or admin panels that attackers usually probe for after gaining SSH access
suspicious_endpoints = [
    "/admin",
    "/config.php",
    "/.env",
    "/backup.zip"
]

for i, endpoint in enumerate(suspicious_endpoints):

    # Malicious traffic begins 5 minutes after the attacker successfully compromises the SSH
    log_time = success_time + timedelta(minutes=5, seconds=i * 30)

    timestamp = log_time.strftime("%d/%b/%Y:%H:%M:%S +0000")

    web_events.append((
        log_time,
        f'{ATTACKER_IP} - - [{timestamp}] '
        f'"GET {endpoint} HTTP/1.1" 404 231' # 404 Not Found responses for these probes show attacker is blindly guessing paths
    ))

# Sort requests chronologically
web_events.sort(key=lambda x: x[0])


# -------------------------------------------------------------------
# WRITE LOG FILES
# -------------------------------------------------------------------
# Remove the python datetime object before saving to disk 
# _ convention to indicate we are ignoring the first item in the tuple (log_time) and only writing the second item (the log line)
with open("logs/auth.log", "w") as f:
    f.write("\n".join(line for _, line in auth_events) + "\n") 

with open("logs/access.log", "w") as f:
    f.write("\n".join(line for _, line in web_events) + "\n")


# -------------------------------------------------------------------
# SUMMARY OUTPUT
# -------------------------------------------------------------------

print("Log files generated successfully")

print(f"    auth.log   : {len(auth_events)} events")
print(f"    access.log : {len(web_events)} events")

print("\nAttack timeline:")
print(f" - {base_time + timedelta(minutes=45):%H:%M:%S} -> Brute-force starts")
print(f" - {success_time:%H:%M:%S} -> Attacker login succeeds")
print(f" - {success_time + timedelta(minutes=5):%H:%M:%S} -> Web probing begins")