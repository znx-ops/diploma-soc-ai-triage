# Ticket: Internal_Port_Scanning on 10.10.0.63

Incident Title: Internal Port Scanning Activity Detected

Detection Rule: Internal_Port_Scanning

Description:

At 2026-12-16 20:04:50Z, potential internal port scanning activity was detected originating from internal IP address 10.10.0.63 using source port multiple (39 distinct) and targeting destination IP address 10.10.0.10 on destination port multiple (39 distinct).

This activity may indicate internal network reconnaissance, unauthorized service discovery, or potential preparation for lateral movement within the organization's network.


## Evidence (from Elasticsearch)
- Source IP: 10.10.0.63  (classification: internal host)
- Destination IP(s): 10.10.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:04:50Z to 2026-12-16 20:04:50Z

```json
{
  "@timestamp": "2026-12-16T20:28:10.666Z",
  "source.ip": "10.10.0.63",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **high**, model confidence 0.90, escalate: yes

The alert shows internal port scanning from 10.10.0.63 to 10.10.0.10 on multiple ports, which is suspicious and could indicate reconnaissance or lateral movement. The activity is concentrated on a single point in time, suggesting a scan or a single event.

**Evidence**
- The alert indicates internal port scanning from 10.10.0.63 to 10.10.0.10 with 39 distinct ports.
- The activity window is a single point in time, which may suggest a scan or a single event.
- The destination ports include common services like SSH (22), HTTP (80), and RDP (3389).

**Recommended actions**
- Investigate the source IP 10.10.0.63 for unauthorized access or compromise.
- Check if the destination IP 10.10.0.10 is a known internal service or host.
- Review logs for any additional activity from the same source or related to the destination.

Model: qwen3:8b
