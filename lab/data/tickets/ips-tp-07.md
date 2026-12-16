# Ticket: Internal_Port_Scanning on 10.10.0.66

Incident Title: Internal Port Scanning Activity Detected

Detection Rule: Internal_Port_Scanning

Description:

At 2026-12-16 20:04:50Z, potential internal port scanning activity was detected originating from internal IP address 10.10.0.66 using source port multiple (39 distinct) and targeting destination IP address 10.10.0.10 on destination port multiple (39 distinct).

This activity may indicate internal network reconnaissance, unauthorized service discovery, or potential preparation for lateral movement within the organization's network.


## Evidence (from Elasticsearch)
- Source IP: 10.10.0.66  (classification: internal host)
- Destination IP(s): 10.10.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:04:50Z to 2026-12-16 20:04:51Z

```json
{
  "@timestamp": "2026-12-16T20:28:10.667Z",
  "source.ip": "10.10.0.66",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **high**, model confidence 0.95, escalate: yes

The alert indicates potential internal port scanning activity from 10.10.0.66 to 10.10.0.10 on multiple ports. The short activity window and high number of distinct ports suggest reconnaissance or lateral movement attempts. This is a high-severity threat.

**Evidence**
- The alert indicates internal port scanning from 10.10.0.66 to 10.10.0.10 on 39 distinct ports.
- The activity window is very short (1 second), which is unusual for port scanning.
- The source IP is internal, and the destination IP is also internal, suggesting internal network reconnaissance.
- The number of distinct ports scanned is high, which is suspicious.

**Recommended actions**
- Investigate the source IP (10.10.0.66) for unauthorized access or compromise.
- Check if the destination IP (10.10.0.10) hosts any services that should not be scanned.
- Review logs for any other suspicious activity from the same source or destination.
- Consider implementing network segmentation or access controls to prevent unauthorized scanning.

Model: qwen3:8b
