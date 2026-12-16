# Ticket: Port_Scan_From_Remote_IP on 100.64.1.19

Incident Title: Port Scan Detected from Remote IP

Detection Rule: Port_Scan_From_Remote_IP

Description:

At 2026-12-16 20:02:21Z, potential port scanning activity was detected originating from remote IP address 100.64.1.19 using source port multiple (39 distinct) and targeting destination IP address 100.64.0.10 on destination port multiple (39 distinct).

This activity may indicate network reconnaissance or an attempt to identify exposed services on the target system.


## Evidence (from Elasticsearch)
- Source IP: 100.64.1.19  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:02:21Z to 2026-12-16 20:02:21Z

```json
{
  "@timestamp": "2026-12-16T20:28:10.672Z",
  "source.ip": "100.64.1.19",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **high**, model confidence 0.95, escalate: yes

A potential port scan was detected from the remote IP 100.64.1.19 targeting multiple ports on 100.64.0.10. The scan involved 39 distinct source and destination ports, with 5 open and 34 closed responses. This activity is likely indicative of network reconnaissance or an attempt to identify exposed services.

**Evidence**
- The alert indicates a potential port scan from a remote IP (100.64.1.19) targeting multiple ports on 100.64.0.10.
- The number of distinct source and destination ports (39 each) suggests a systematic scan.
- The activity window is very narrow, indicating a possible automated scan.

**Recommended actions**
- Investigate the source IP (100.64.1.19) for any known malicious activity.
- Check if the target IP (100.64.0.10) has any exposed services that should not be accessible.
- Monitor for further suspicious activity from the source IP.
- Consider blocking the source IP if it is confirmed to be malicious.

Model: qwen3:8b
