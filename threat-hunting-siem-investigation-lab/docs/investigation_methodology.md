# Investigation Methodology

## 1. Alert triage
Validate alert time, affected asset, user, data source, severity, and detection logic. Check whether telemetry is complete and whether the activity is expected for the host and user.

## 2. Hypothesis-driven hunting
**Hypothesis A:** A PowerShell anomaly may be associated with follow-on suspicious name resolution and outbound network activity.
- Search process creation and script-block events.
- Correlate DNS and network events on the same endpoint.
- Inspect parent process, command line, script content, signer, prevalence, destination, and user context.
- Seek independent corroboration before escalation.

**Hypothesis B:** Repeated VPN failures may indicate password guessing or a misconfigured client.
- Group failures by source and account.
- Check for successful authentication after the failure burst.
- Review MFA results, conditional access, geo/device context, and source reputation.
- Distinguish malicious activity from expected user/device behavior.

## 3. Evidence handling
Record source, query, UTC timestamp, event identifiers, relevant fields, and collection method. Preserve original logs according to organizational retention and evidence-handling procedures. Avoid modifying source records.

## 4. Confidence and disposition
Use confidence labels (low/medium/high) and explain the evidence supporting them. A correlation is an investigative lead, not proof of causation or compromise.

## 5. Containment and escalation
If evidence supports active compromise, follow the organization's incident response plan: notify the incident lead, preserve evidence, and use approved endpoint/identity controls. Do not take disruptive actions in production without authorization.
