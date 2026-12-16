# Ticket: Port_Scan_From_Remote_IP on 100.64.2.12

Incident Title: Port Scan Detected from Remote IP

Detection Rule: Port_Scan_From_Remote_IP

Description:

At 2026-12-16 20:02:21Z, potential port scanning activity was detected originating from remote IP address 100.64.2.12 using source port multiple (39 distinct) and targeting destination IP address 100.64.0.10 on destination port multiple (39 distinct).

This activity may indicate network reconnaissance or an attempt to identify exposed services on the target system.


## Evidence (from Elasticsearch)
- Source IP: 100.64.2.12  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:02:21Z to 2026-12-16 20:02:21Z

Asset context (from CMDB):
- Approved third-party penetration test, engagement CHG-2048, vendor Praetorian

```json
{
  "@timestamp": "2026-12-16T20:28:10.673Z",
  "source.ip": "100.64.2.12",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **benign_true_positive**, severity **medium**, model confidence 0.85, escalate: yes

The alert shows a port scan from an external IP to an internal IP, but the asset context indicates it is part of an approved penetration test. The activity is real but authorized.

**Evidence**
- The alert indicates a potential port scan from 100.64.2.12 to 100.64.0.10 with 39 distinct destination ports.
- The asset context mentions an approved third-party penetration test, which may explain the activity.
- The source IP is external, and the activity window is very short, suggesting a focused scan.

**Recommended actions**
- Verify that the penetration test is still in progress and that the activity is part of the authorized engagement.
- Monitor for any additional suspicious activity beyond the scope of the test.

Model: qwen3:8b
