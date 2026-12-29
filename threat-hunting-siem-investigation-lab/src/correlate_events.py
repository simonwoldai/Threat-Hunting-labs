#!/usr/bin/env python3
"""Correlate synthetic SIEM events into investigation leads."""
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / "data/raw/synthetic_security_events.csv"
OUT = ROOT / "data/processed/hunt_leads.csv"

def main():
    df = pd.read_csv(EVENTS)
    df["timestamp_utc"] = pd.to_datetime(df["timestamp_utc"], utc=True)
    leads = []
    # Hunt 1: PowerShell anomaly followed by rare DNS and outbound activity on same host.
    ps = df[(df["event_type"] == "PROCESS") &
            (df["activity"].str.contains("powershell", case=False, na=False))]
    for _, p in ps.iterrows():
        window = df[(df["hostname"] == p["hostname"]) &
                    (df["timestamp_utc"] >= p["timestamp_utc"]) &
                    (df["timestamp_utc"] <= p["timestamp_utc"] + pd.Timedelta(minutes=10))]
        dns = window[window["event_type"] == "DNS"]
        net = window[window["event_type"] == "NETWORK"]
        if not dns.empty and not net.empty:
            leads.append({
                "hunt_id": "HUNT-001", "hostname": p["hostname"],
                "user": p["user"], "signal": "PowerShell + DNS + outbound sequence",
                "evidence_count": 1 + len(dns) + len(net),
                "assessment": "High-priority lead; validate script content, domain reputation, and destination"
            })
    # Hunt 2: repeated VPN failures from same source.
    vpn = df[(df["event_id"] == "VPN-FAIL")].groupby("source_ip").size()
    for ip, count in vpn.items():
        if count >= 5:
            leads.append({
                "hunt_id": "HUNT-002", "hostname": "VPN-GW-01", "user": "unknown",
                "signal": f"Repeated VPN failures from {ip}",
                "evidence_count": int(count),
                "assessment": "Investigate source reputation and check for subsequent successful authentication"
            })
    out = pd.DataFrame(leads, columns=["hunt_id","hostname","user","signal","evidence_count","assessment"])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(OUT, index=False)
    print(f"Generated {len(out)} hunt leads: {OUT}")
    print(out.to_string(index=False))

if __name__ == "__main__":
    main()
