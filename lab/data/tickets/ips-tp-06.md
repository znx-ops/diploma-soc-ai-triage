# Ticket: Internal_Port_Scanning on 10.10.0.65

Incident Title: Internal Port Scanning Activity Detected

Detection Rule: Internal_Port_Scanning

Description:

At 2026-12-16 20:04:50Z, potential internal port scanning activity was detected originating from internal IP address 10.10.0.65 using source port multiple (39 distinct) and targeting destination IP address 10.10.0.10 on destination port multiple (39 distinct).

This activity may indicate internal network reconnaissance, unauthorized service discovery, or potential preparation for lateral movement within the organization's network.


## Evidence (from Elasticsearch)
- Source IP: 10.10.0.65  (classification: internal host)
- Destination IP(s): 10.10.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:04:50Z to 2026-12-16 20:04:50Z

```json
{
  "@timestamp": "2026-12-16T20:28:10.667Z",
  "source.ip": "10.10.0.65",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **insufficient_data**, severity **medium**, model confidence 0.60, escalate: yes

The alert shows internal port scanning activity from 10.10.0.65 to 10.10.0.10 on multiple ports. While the activity could indicate reconnaissance or lateral movement, the single point in time and low number of open ports make it unclear whether this is a real threat or a false positive. More context is needed to determine the intent of the activity.

**Evidence**
- The alert indicates internal port scanning from 10.10.0.65 to 10.10.0.10 on 39 distinct ports.
- The activity window is a single point in time, which may suggest a scan or a single event.
- The source IP is internal, and the destination IP is also internal, indicating internal network activity.
- The number of open ports (5) is low, but the number of closed ports (34) suggests the scan may not have found many services.

**Recommended actions**
- Investigate the source and destination hosts to determine if the activity is authorized.
- Check for additional related events or logs that may indicate a larger pattern.
- Verify if the source IP (10.10.0.65) has legitimate access to the destination IP (10.10.0.10).

Model: qwen3:8b
