"""
Web Log Parser — parsers/web_parser.py

Reads Apache/Nginx access logs and extracts HTTP requests
into normalized events for the correlator.

Detected event types:
- web_probe : Request to a known sensitive endpoint (T1190)
- web_scan  : Rapid requests suggesting automated scanning
- web_normal: Benign request (retained for context, not alerted on)
"""

import re
from datetime import datetime


# ---------------------------------------------------------------------------
# Regex pattern for Apache/Nginx Combined Log Format.
# Captures: IP, timestamp, HTTP method, path, status code
#
# Matches lines like:
#   203.0.113.5 - - [24/May/2026:23:12:13 +0000] "GET /admin HTTP/1.1" 404 231
# ---------------------------------------------------------------------------
WEB_PATTERN = re.compile(
    r"(?P<ip>[\d.]+)"                                               # client IP
    r".+\[(?P<timestamp>\d+/\w+/\d+:\d+:\d+:\d+)\s[+\-]\d+\]"     # timestamp (strip timezone)
    r'\s+"(?P<method>\w+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"'          # HTTP method + URL path (skips HTTP version tag)
    r"\s+(?P<status>\d+)"                                           # HTTP response status code
)

# Endpoints that are inherently suspicious regardless of who requests them.
# Any hit on these gets flagged as a web_probe event.
SENSITIVE_ENDPOINTS = {
    "/admin", "/config.php", "/.env", "/backup.zip",
    "/wp-admin", "/phpmyadmin", "/.git", "/etc/passwd",
    "/shell", "/cmd", "/upload", "/.htaccess"
}

# HTTP status codes that suggest the request was malicious or unauthorized
SUSPICIOUS_STATUS = {400, 401, 403, 404, 405, 500}


def parse_timestamp(raw: str):
    """
    Converts Apache/Nginx log timestamp into a Python datetime object.
    Timezone offset is stripped before parsing since we work in local time.

    Example input : "24/May/2026:23:12:13"
    Example output: datetime(2026, 5, 24, 23, 12, 13)
    """
    return datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S")


def classify_web_event(path: str, status: int):
    """
    Determines the event type for a web request based on:
    - Whether the path is a known sensitive endpoint
    - Whether the response code suggests a failed/blocked attempt

    Returns one of: "web_probe", "web_scan", "web_normal"
    """
    # Normalize path (strip query strings) and isolate the base path alone(index 0)
    clean_path = path.split("?")[0].lower()

    # Sensitive path = probe, regardless of response code
    if clean_path in SENSITIVE_ENDPOINTS:
        return "web_probe"

    # Non-sensitive path but suspicious response = scanning activity
    if status in SUSPICIOUS_STATUS:
        return "web_scan"

    return "web_normal"


def parse_web_log(filepath: str) -> list[dict]:
    """
    Reads an Apache/Nginx access log and returns a list of normalized events.
    Lines that don't match the expected format are skipped(regex pattern)

    Each returned event is a dict with these keys:
        timestamp  : datetime object
        source_ip  : str  — client IP
        event_type : str  — "web_probe", "web_scan", or "web_normal"
        service    : str  — always "apache" for this parser
        details    : str  — human readable summary
        raw        : str  — original unmodified log line
    """
    events = []
    skipped = 0

    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            if not line:
                continue

            match = WEB_PATTERN.search(line)

            if not match:
                skipped += 1
                continue

            ip         = match.group("ip")
            method     = match.group("method")
            path       = match.group("path")
            status     = int(match.group("status"))
            event_type = classify_web_event(path, status)

            event = {
                "timestamp":  parse_timestamp(match.group("timestamp")),
                "source_ip":  ip,
                "event_type": event_type,
                "service":    "apache",
                "details":    f"{method} {path} -> HTTP {status}",
                "raw":        line,
            }

            events.append(event)
            
    if skipped:
        print(f"[-] Skipped {skipped} unrecognized lines in {filepath}")

    return events



# Command to run this file directly to verify the parser works:
#   python3 parsers/web_parser.py

if __name__ == "__main__":
    events = parse_web_log("logs/access.log")

    print(f"Parsed {len(events)} events from access.log\n")

    for e in events:
        ts = e["timestamp"].strftime("%H:%M:%S")
        print(f"  [{ts}] {e['event_type']:<12} | {e['source_ip']:<16} | {e['details']}")