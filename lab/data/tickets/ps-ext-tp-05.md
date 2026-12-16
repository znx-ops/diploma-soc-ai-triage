# Ticket: Port_Scan_From_Remote_IP on 100.64.1.15

Incident Title: Port Scan Detected from Remote IP

Detection Rule: Port_Scan_From_Remote_IP

Description:

At 2026-12-16 20:02:20Z, potential port scanning activity was detected originating from remote IP address 100.64.1.15 using source port multiple (39 distinct) and targeting destination IP address 100.64.0.10 on destination port multiple (39 distinct).

This activity may indicate network reconnaissance or an attempt to identify exposed services on the target system.


## Evidence (from Elasticsearch)
- Source IP: 100.64.1.15  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:02:20Z to 2026-12-16 20:02:20Z

```json
{
  "@timestamp": "2026-12-16T20:28:10.671Z",
  "source.ip": "100.64.1.15",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **insufficient_data**, severity **medium**, model confidence 0.60, escalate: yes

The alert shows a potential port scan from a remote IP to multiple ports on a target system. The narrow activity window and lack of additional context make it difficult to determine if this is a real threat or a false positive.

**Evidence**
- The alert indicates a potential port scan from a remote IP (100.64.1.15) targeting multiple ports on 100.64.0.10.
- The number of distinct source and destination ports (39 each) suggests a systematic scan.
- The activity window is very narrow (single timestamp), which may indicate a false positive or a test scan.

**Recommended actions**
- Investigate the source IP (100.64.1.15) for any known malicious activity.
- Check if the target IP (100.64.0.10) has any exposed services that could be targeted.
- Monitor for additional activity from the same source or similar patterns.

Model: qwen3:8b
