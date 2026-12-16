# Ticket: Port_Scan_From_Remote_IP on 100.64.1.17

Incident Title: Port Scan Detected from Remote IP

Detection Rule: Port_Scan_From_Remote_IP

Description:

At 2026-12-16 20:02:21Z, potential port scanning activity was detected originating from remote IP address 100.64.1.17 using source port multiple (39 distinct) and targeting destination IP address 100.64.0.10 on destination port multiple (39 distinct).

This activity may indicate network reconnaissance or an attempt to identify exposed services on the target system.


## Evidence (from Elasticsearch)
- Source IP: 100.64.1.17  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:02:21Z to 2026-12-16 20:02:21Z

```json
{
  "@timestamp": "2026-12-16T20:28:10.671Z",
  "source.ip": "100.64.1.17",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **medium**, model confidence 0.90, escalate: yes

A potential port scan was detected from the external IP 100.64.1.17 to 100.64.0.10, targeting 39 distinct ports. The activity is likely reconnaissance, and the low number of open ports suggests it may not be a successful attack. However, the scan itself is a clear indicator of malicious intent.

**Evidence**
- The alert indicates a potential port scan from 100.64.1.17 to 100.64.0.10 with 39 distinct destination ports.
- The source IP is classified as external/remote, suggesting it's not from the internal network.
- The activity window is very short, indicating a possible automated scan.
- The number of open ports (5) is low, but the number of closed ports (34) is high, which is typical for a scan.

**Recommended actions**
- Investigate the source IP 100.64.1.17 for any known malicious activity.
- Check if the destination IP 100.64.0.10 has any exposed services that could be targeted.
- Monitor for any follow-up attacks or additional scanning activity from the same source.
- Consider implementing network segmentation or firewall rules to block such scans.

Model: qwen3:8b
