# Ticket: Internal_Port_Scanning on 10.10.0.50

Incident Title: Internal Port Scanning Activity Detected

Detection Rule: Internal_Port_Scanning

Description:

At 2026-12-16 20:04:50Z, potential internal port scanning activity was detected originating from internal IP address 10.10.0.50 using source port multiple (39 distinct) and targeting destination IP address 10.10.0.10 on destination port multiple (39 distinct).

This activity may indicate internal network reconnaissance, unauthorized service discovery, or potential preparation for lateral movement within the organization's network.


## Evidence (from Elasticsearch)
- Source IP: 10.10.0.50  (classification: internal host)
- Destination IP(s): 10.10.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:04:50Z to 2026-12-16 20:04:51Z

Asset context (from CMDB):
- Approved internal vulnerability scanner (Nessus), weekly window Wed 12:00-18:00, CHG-1042

```json
{
  "@timestamp": "2026-12-16T20:28:10.663Z",
  "source.ip": "10.10.0.50",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **false_positive**, severity **medium**, model confidence 0.75, escalate: yes

The alert indicates internal port scanning activity, but the source IP is associated with an approved vulnerability scanner. The activity window is outside the scheduled window for the scanner, which may suggest a false positive. Further investigation is needed to confirm if this is a legitimate scan or malicious activity.

**Evidence**
- The source IP (10.10.0.50) is classified as internal.
- The destination IP (10.10.0.10) is a single host.
- There are 39 distinct destination ports scanned, including common services like SSH (22), HTTP (80), and RDP (3389).
- The activity window is very short (1 second), which is unusual for port scanning.
- The asset context mentions an approved internal vulnerability scanner (Nessus) with a weekly window, but the activity is outside that window.

**Recommended actions**
- Verify if the scan was initiated by the approved Nessus scanner.
- Check for any scheduled scans or maintenance windows that may have been missed.
- Investigate the destination IP (10.10.0.10) for any unauthorized access or compromise.

Model: qwen3:8b
