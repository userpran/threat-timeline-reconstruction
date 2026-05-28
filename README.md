# Threat Timeline Reconstruction

Threat Timeline Reconstruction is a lightweight Python DFIR tool that parses Linux authentication logs and web server access logs, correlates suspicious activity across sources, and reconstructs multi-stage attack timelines mapped to MITRE ATT&CK techniques.

The project focuses on cross-source event correlation rather than isolated detections, simulating how SOC and DFIR analysts investigate attacker activity across systems.

---

## Features

* Parses Linux `auth.log` SSH authentication events
* Parses Apache/Nginx access logs
* Correlates events across multiple log sources
* Detects brute force and post-compromise activity
* Maps detections to MITRE ATT&CK techniques
* Generates human-readable and JSON reports
* Includes a realistic log generator for testing

---

## Architecture

```text
logs/auth.log  ──┐
                 ├──> parsers/ ──> normalized events ──> main.py
logs/access.log ─┘                                        │
                                                          ├── correlation engine
                                                          ├── MITRE ATT&CK mapping
                                                          ├── threat scoring
                                                          └── report generation
```

Normalized event structure:

```python
{
  "timestamp": datetime,
  "source_ip": "203.0.113.5",
  "event_type": "ssh_failed",
  "service": "sshd",
  "details": "Failed password for user 'admin'"
  "raw":     "original log line"  
}
```

---

## Repository Structure

```text
threat-timeline-engine/
├── logs/
├── parsers/
│   ├── auth_parser.py
│   └── web_parser.py
├── mitre/
│   └── mappings.json
├── utils/
│   └── log_generator.py
├── output/
├── main.py
├── requirements.txt
└── README.md
```

---

## Example Detection Flow

```text
23:05  Multiple failed SSH logins from 203.0.113.5
23:07  Successful SSH login from same IP
23:12  Requests to /admin and /.env detected
```

Generated alerts:

* SSH brute force activity
* Successful login after repeated failures
* Post-compromise reconnaissance

Mapped MITRE ATT&CK techniques:

* T1110 — Brute Force
* T1078 — Valid Accounts
* T1190 — Exploit Public-Facing Application

---

## Setup

### Requirements

* Python 3.10+
* Linux/Ubuntu recommended

### Installation

```bash
git clone https://github.com/userpran/threat-timeline-reconstruction.git
cd threat-timeline-reconstruction

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
```

### Generate Sample Logs

```bash
python3 utils/log_generator.py
```

### Run the Engine

```bash
python3 main.py
```

Generated reports:

```text
output/timeline_report.txt
output/timeline_report.json
```

To analyze custom logs, replace the files inside `logs/` and rerun the engine.

---

## Current Limitations

* IPv4-only regex matching
* No support for compressed rotated logs (`.gz`)
* Distributed brute force attacks are not correlated across IPs
* Shared NAT environments may produce false positives

---

## Future Improvements

* IPv6 support
* Gzip log parsing
* GeoIP enrichment
* SQLite-backed event persistence
* Time-window based correlation
* Distributed attack clustering

