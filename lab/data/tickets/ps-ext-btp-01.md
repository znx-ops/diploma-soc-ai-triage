# Ticket: Port_Scan_From_Remote_IP on 100.64.2.11

Incident Title: Port Scan Detected from Remote IP

Detection Rule: Port_Scan_From_Remote_IP

Description:

At 2026-12-16 20:02:21Z, potential port scanning activity was detected originating from remote IP address 100.64.2.11 using source port multiple (39 distinct) and targeting destination IP address 100.64.0.10 on destination port multiple (39 distinct).

This activity may indicate network reconnaissance or an attempt to identify exposed services on the target system.


## Evidence (from Elasticsearch)
- Source IP: 100.64.2.11  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:02:21Z to 2026-12-16 20:02:21Z

Asset context (from CMDB):
- Qualys external scan, change CHG-2041, authorised window today 09:00-18:00

```json
{
  "@timestamp": "2026-12-16T20:28:10.673Z",
  "source.ip": "100.64.2.11",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **false_positive**, severity **medium**, model confidence 0.80, escalate: yes

The alert shows a port scan from 100.64.2.11 to 100.64.0.10, but the asset context indicates an authorized Qualys scan. The activity window is outside the authorized window, suggesting it might be a false positive.

**Evidence**
- The alert indicates a potential port scan from 100.64.2.11 to 100.64.0.10 with 39 distinct ports.
- The asset context mentions a Qualys external scan authorized under change CHG-2041 during the window 09:00-18:00.
- The activity window is at 20:02:21Z, which is outside the authorized window.

**Recommended actions**
- Verify if the scan is part of the authorized Qualys scan.
- Check if the scan was initiated during the authorized window.

Model: qwen3:8b
