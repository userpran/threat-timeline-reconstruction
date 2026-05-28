# Threat Timeline Reconstruction

Threat Timeline Reconstruction is a lightweight Python DFIR tool that parses Linux authentication logs and web server access logs, correlates suspicious activity across sources, and reconstructs attack timelines mapped to MITRE ATT&CK techniques.

The project focuses on event correlation rather than isolated detections. Instead of treating each log line independently, it builds a chronological activity profile per IP address to identify multi-stage attack behavior.

---

## Overview

The engine ingests events from:

* Linux `auth.log`
* Apache/Nginx access logs

Each parser normalizes raw log entries into a shared event structure, allowing the correlation engine to analyze activity across services in a unified timeline.

Example attack chain:

* Multiple failed SSH logins
* Successful authentication from the same source IP
* Follow-up probing of sensitive web endpoints such as `/admin` or `/.env`

This mirrors a common SOC/DFIR workflow where analysts reconstruct attacker behavior from distributed evidence.

---

## Architecture

```text
logs/auth.log  ──┐
                 ├──> parsers/ ──> normalized events ──> main.py
logs/access.log ─┘                                        │
                                                          ├── correlation logic
                                                          ├── MITRE ATT&CK mapping
                                                          ├── threat scoring
                                                          └── report generation
```

Normalized event format:

```python
{
  "timestamp":  datetime,
  "source_ip":  "203.0.113.5",
  "event_type": "ssh_failed",
  "service":    "sshd",
  "details":    "Failed password for user 'admin'",
  "raw":        "original log line"
}
```

---

## Repository Structure

```text
threat-timeline-engine/
├── logs/
│   ├── auth.log
│   └── access.log
├── parsers/
│   ├── auth_parser.py
│   └── web_parser.py
├── mitre/
│   └── mappings.json
├── utils/
│   └── log_generator.py
├── output/
│   ├── timeline_report.txt
│   └── timeline_report.json
├── main.py
├── requirements.txt
└── README.md
```

---

## Simulated Attack Scenario

The included log generator produces a dataset containing both legitimate activity and attacker behavior.

Timeline:

```text
22:20 – 22:50   Normal user activity
23:05           SSH brute force begins
23:07           Successful SSH login after repeated failures
23:12 – 23:13   Web reconnaissance against sensitive endpoints
```

Sensitive paths include:

* `/admin`
* `/config.php`
* `/.env`
* `/backup.zip`

---

## Detection Logic

| Detection             | Condition                                     | Severity |
| --------------------- | --------------------------------------------- | -------- |
| SSH Brute Force       | 5+ failed SSH logins from one IP              | Medium   |
| Credential Compromise | Successful login after repeated failures      | High     |
| Post-Compromise Recon | Sensitive web probing after compromise        | Critical |
| Unauthenticated Probe | Sensitive endpoint access without SSH context | Medium   |
| Web Scanning          | Suspicious requests on uncommon paths         | Low      |

---

## MITRE ATT&CK Mapping

| Technique | Description                       | Tactic                        |
| --------- | --------------------------------- | ----------------------------- |
| T1110     | Brute Force                       | Credential Access             |
| T1078     | Valid Accounts                    | Persistence / Defense Evasion |
| T1190     | Exploit Public-Facing Application | Initial Access                |

---

## Threat Scoring

Each source IP accumulates a risk score based on observed behavior.

| Activity                        | Score |
| ------------------------------- | ----- |
| Failed SSH login                | +2    |
| Successful login after failures | +40   |
| Sensitive web probe             | +15   |

Severity thresholds:

| Score Range | Severity |
| ----------- | -------- |
| < 20        | LOW      |
| 20–39       | MEDIUM   |
| 40–69       | HIGH     |
| ≥ 70        | CRITICAL |

The simulated attacker reaches a score of `120 (CRITICAL)`.

---

## Example Output

```text
=================================================================
Threat Timeline Reconstruction
=================================================================

[+] Loaded 23 events

CHRONOLOGICAL EVENT FEED
-----------------------------------------------------------------
[22:20:13] SSHD    192.168.1.10    Accepted password for user 'ubuntu'
[23:05:13] SSHD    203.0.113.5     Failed password for user 'admin'
...
[23:07:13] SSHD    203.0.113.5     Accepted password for user 'admin'
[23:12:13] APACHE  203.0.113.5     GET /admin -> HTTP 404

SECURITY ANALYSIS
-----------------------------------------------------------------
[*] ALERT     Brute-force activity detected from 203.0.113.5
              MITRE: T1110 — Brute Force

[!] CRITICAL  Successful SSH login after repeated failures
              MITRE: T1078 — Valid Accounts

[!] CRITICAL  Post-compromise reconnaissance detected
              MITRE: T1190 — Exploit Public-Facing Application

HOST RISK PROFILE
-----------------------------------------------------------------
203.0.113.5   | Score: 120 | Severity: CRITICAL
```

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
* Cross-source timestamp drift can occur if systems use different timezones

---

## Planned Improvements

* IPv6 support
* Gzip log parsing
* GeoIP enrichment
* SQLite-backed event persistence
* Structured alert exports
* Time-window correlation
* Distributed attack clustering

---
