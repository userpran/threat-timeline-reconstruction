"""
Auth Log Parser — parsers/auth_parser.py

Reads Linux SSH authentication logs (auth.log) and extracts
relevant events into a normalized format for the correlator.

Detected event types:
- ssh_failed  : Failed login attempt (T1110 - Brute Force)
- ssh_success : Successful login     (T1078 - Valid Accounts)
"""

import re
from datetime import datetime


# Regex pattern to match sshd lines we need
# Captures month, day, time, pid, event keyword, username, source IP
#
# Matches lines like:
#   May 24 23:05:13 ubuntu-server sshd[5678]: Failed password for invalid user admin from 203.0.113.5 port 51234 ssh2
#   May 24 23:07:13 ubuntu-server sshd[5678]: Accepted password for admin from 203.0.113.5 port 51234 ssh2

AUTH_PATTERN = re.compile(          #Pre-compiles a regular expression pattern into a reusable regex object
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)"   # timestamp
    r".+sshd\[\d+\]:\s+"                                         # host + service
    r"(?P<keyword>Failed|Accepted) password for (invalid user )?" # event type
    r"(?P<user>\w+) from (?P<ip>[\d.]+)"                         # username + IP
)


def parse_timestamp(month: str, day: str, time: str) :
    """
    Converts syslog timestamp parts into a Python datetime object.
    Uses system's current year since auth.log doesn't include it

    Example input : month="May", day="24", time="23:05:13"
    Example output: datetime(2026, 5, 24, 23, 5, 13)
    """
    now = datetime.now()
    year = now.year
    raw = f"{month} {day} {time} {year}" #adds current year to the syslog timestamp to create a complete timestamp string for parsing
    dt = datetime.strptime(raw, "%b %d %H:%M:%S %Y") #parses the raw timestamp string into a datetime object using the specified format
    
    # If the parsed datetime is ahead of the current clock, it belongs to last year
    if dt > now:
        dt = dt.replace(year=year - 1)
        
    return dt


def parse_auth_log(filepath: str) -> list[dict]:
    """
    Reads auth.log line by line and returns a list of normalized events.
    Lines that don't match the pattern (e.g. cron jobs, sudo) are skipped.

    Each returned event is a dict with these keys:
        timestamp  : datetime object
        source_ip  : str  - IP address the login came from
        event_type : str  - "ssh_failed" or "ssh_success"
        service    : str  - always "sshd" for this parser
        details    : str  - human readable summary
        raw        : str  - original unmodified log line
    """
    events = []
    skipped = 0  # Initialize skipped lines counter

    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            # Skip blank lines
            if not line:
                continue

            match = AUTH_PATTERN.search(line)

            # Skip lines that aren't SSH login events (cron, systemd, etc.)
            if not match:
                skipped += 1  # Track unrecognized lines
                continue

            keyword = match.group("keyword")   # "Failed" or "Accepted"
            user    = match.group("user")
            ip      = match.group("ip")

            # Map the sshd keyword directly to our internal event type
            event_type = "ssh_success" if keyword == "Accepted" else "ssh_failed"

            event = {
                "timestamp":  parse_timestamp(
                                match.group("month"),
                                match.group("day"),
                                match.group("time")
                              ),
                "source_ip":  ip,
                "event_type": event_type,
                "service":    "sshd",
                "details":    f"{keyword} password for user '{user}' from {ip}",
                "raw":        line,
            }

            events.append(event)

    # Report unmatched lines for visibility
    if skipped:
        print(f"[-] Skipped {skipped} unrecognized/non-SSH lines in {filepath}")

    return events



# Command to run this file directly to verify the parser works:
#   python3 parsers/auth_parser.py
if __name__ == "__main__":
    events = parse_auth_log("logs/auth.log")

    print(f"Parsed {len(events)} events from auth.log\n")

    for e in events:
        ts = e["timestamp"].strftime("%H:%M:%S")
        print(f"  [{ts}] {e['event_type']:<12} | {e['source_ip']:<16} | {e['details']}")