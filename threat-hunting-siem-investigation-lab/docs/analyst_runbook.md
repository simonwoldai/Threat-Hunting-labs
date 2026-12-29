# SOC Analyst Runbook

1. **Acknowledge:** Record alert ID, detection time, severity, affected asset, and analyst.
2. **Scope:** Identify user, device, IP, related alerts, and time window.
3. **Validate:** Check raw telemetry and data-source health; confirm the event is not a parsing or duplication artifact.
4. **Correlate:** Search identity, endpoint, DNS, proxy/firewall, and cloud audit records.
5. **Enrich:** Review asset criticality, user role, approved software, threat intelligence, and known maintenance.
6. **Decide:** Close as benign with rationale, continue monitoring, or escalate under incident response procedures.
7. **Document:** Preserve query, timestamps, evidence references, confidence, impact, and next actions.
8. **Improve:** Tune detections only after documenting the false-positive cause and ensuring malicious variants remain detectable.

## Useful investigation questions
- Did a suspicious process have an unusual parent or user context?
- Was script-block logging enabled and complete?
- Did the endpoint resolve a rare or newly observed domain?
- Was there a successful outbound connection or only a blocked attempt?
- Did repeated authentication failures precede a successful login?
- Were MFA challenges approved, denied, or absent?
- Are there related alerts on other hosts or accounts?
