# SIEM Investigation Report

**Case:** SOC-2026-014  
**Organization:** Fictional Financial Services Enterprise  
**Data:** Synthetic lab telemetry only  
**Status:** Investigation lead; not a confirmed incident

## Executive summary
Two high-priority investigation leads were identified in synthetic telemetry: a PowerShell event sequence on `WS-FIN-014` and repeated VPN authentication failures against `VPN-GW-01`. The available sample supports further investigation but is insufficient to conclude that either endpoint or account was compromised.

## Case 1 — PowerShell and follow-on network activity
**Observed evidence**
- PowerShell process telemetry on `WS-FIN-014`.
- A script-block record containing an encoded-command keyword.
- A subsequent unusual DNS lookup from the same endpoint.
- An outbound connection record, followed later by a blocked outbound connection.

**Assessment:** High-priority lead requiring validation. The temporal sequence raises concern but does not prove malicious execution or command-and-control.

**Next steps**
1. Retrieve full process command line, parent process, process hash, signer, and script-block content.
2. Validate DNS domain and destination against approved threat-intelligence sources.
3. Determine whether the outbound session was allowed, completed, or blocked; inspect proxy/firewall details.
4. Review endpoint telemetry for persistence, child processes, credential access, and lateral movement indicators.
5. Check whether the user confirms the activity and whether it matches approved administrative work.

## Case 2 — Repeated VPN authentication failures
**Observed evidence**
- Five authentication failures from documentation-range IP `198.51.100.77` in the sample.
- No successful VPN login from that source is included in the supplied records.

**Assessment:** Suspicious authentication pattern; source and account context are incomplete. This could reflect password guessing, a test, or a misconfigured client.

**Next steps**
1. Search for successful sign-ins from the same source and targeted accounts.
2. Review MFA and conditional-access outcomes.
3. Check source reputation and related activity across other identity systems.
4. Confirm whether the source is an approved test or corporate egress address.

## Disposition
Keep both leads open pending enrichment. Escalate if independent evidence confirms malicious execution, unauthorized access, or successful suspicious authentication. Preserve relevant logs and follow the organization's incident response process.

## Limitations
All events are synthetic. The dataset is intentionally small and does not include complete endpoint, identity, proxy, DNS, or cloud audit telemetry. No real compromise is asserted.
