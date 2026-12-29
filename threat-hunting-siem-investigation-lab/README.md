# Threat Hunting & SIEM Investigation Lab

**Portfolio project | Defensive security | Synthetic telemetry**

## Executive summary
This project simulates a security operations investigation using Windows-style event telemetry, endpoint process events, DNS observations, firewall events, and VPN authentication failures. It demonstrates alert triage, hypothesis-driven threat hunting, event correlation, timeline construction, query writing, and incident documentation.

> **Data disclaimer:** All users, hostnames, IP addresses, event records, and findings are synthetic. The IP `198.51.100.77` is from a documentation-only address range. No real intrusion or production SIEM data is represented.

## Scenario
A fictional financial services organization receives two high-priority SIEM alerts:
1. PowerShell command-line anomaly on `WS-FIN-014`.
2. Repeated VPN authentication failures against `VPN-GW-01`.

The analyst correlates process, script-block, DNS, network, and authentication telemetry to decide what is known, what remains uncertain, and what evidence is needed next.

## Repository contents
```text
.
├── data/
│   ├── raw/
│   │   ├── synthetic_security_events.csv
│   │   └── siem_alert_queue.csv
│   └── processed/
│       └── hunt_leads.csv
├── docs/
│   ├── investigation_methodology.md
│   └── analyst_runbook.md
├── queries/
│   ├── kql/
│   └── spl/
├── reports/
│   └── incident_investigation_report.md
├── screenshots/
│   ├── siem_alert_dashboard.png
│   └── investigation_timeline.png
├── src/
│   └── correlate_events.py
└── templates/
    └── incident_tracker.csv
```

## Run locally
Requires Python 3.9+ and pandas.

```bash
python -m pip install -r requirements.txt
python src/correlate_events.py
```

The script reads synthetic records and writes `data/processed/hunt_leads.csv`.

## Investigation objectives
- Triage alerts by severity, scope, and business context.
- Develop testable hypotheses rather than treating alerts as proof.
- Correlate endpoint, identity, DNS, and network events.
- Build a timestamped event timeline.
- Write reusable KQL and SPL hunting queries.
- Document confidence, gaps, containment considerations, and follow-up evidence.

## Important interpretation
The PowerShell-to-DNS-to-network sequence is suspicious and merits investigation, but the synthetic records do not prove malware execution, command-and-control, data theft, or account compromise. The VPN failures similarly require checking for successful sign-ins, MFA outcomes, source reputation, and identity risk.

## Suggested extensions
1. Import Sysmon logs from an isolated Windows lab and map event fields.
2. Add MITRE ATT&CK technique mapping with evidence-based rationale.
3. Add enrichment for domain age/reputation and IP context using approved sources.
4. Add alert tuning and false-positive disposition notes.
5. Connect a lab Microsoft Sentinel or Splunk instance and capture genuine screenshots.
6. Add an incident response handoff and lessons-learned section.

## Safe portfolio practices
Never publish production logs, personal data, tokens, internal IP ranges, hostnames, customer information, or confidential detection logic. Keep this repository synthetic unless you have explicit authorization to share sanitized lab evidence.
