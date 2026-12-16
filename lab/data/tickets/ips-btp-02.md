# Ticket: Internal_Port_Scanning on 10.10.0.55

Incident Title: Internal Port Scanning Activity Detected

Detection Rule: Internal_Port_Scanning

Description:

At 2026-12-16 20:04:50Z, potential internal port scanning activity was detected originating from internal IP address 10.10.0.55 using source port multiple (39 distinct) and targeting destination IP address 10.10.0.10 on destination port multiple (39 distinct).

This activity may indicate internal network reconnaissance, unauthorized service discovery, or potential preparation for lateral movement within the organization's network.


## Evidence (from Elasticsearch)
- Source IP: 10.10.0.55  (classification: internal host)
- Destination IP(s): 10.10.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:04:50Z to 2026-12-16 20:04:51Z

Asset context (from CMDB):
- IT asset-discovery service (Lansweeper), continuous inventory, approved

```json
{
  "@timestamp": "2026-12-16T20:28:10.664Z",
  "source.ip": "10.10.0.55",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **benign_true_positive**, severity **medium**, model confidence 0.80, escalate: yes

The alert shows internal port scanning activity from 10.10.0.55 to 10.10.0.10 on multiple ports. The activity is brief and the destination is part of an approved asset-discovery service, suggesting it is likely legitimate but still warrants investigation.

**Evidence**
- The alert indicates internal port scanning from 10.10.0.55 to 10.10.0.10 on 39 distinct ports.
- The source IP is classified as internal, and the destination IP is also internal.
- The activity window is very short (1 second), which may suggest automated scanning.
- The asset context shows that the destination IP is part of an approved IT asset-discovery service.

**Recommended actions**
- Investigate the source IP (10.10.0.55) to determine if it is a known asset or if it has been compromised.
- Check if the scanning activity is part of a scheduled or automated process related to the asset-discovery service.
- Monitor for any further suspicious activity from the source IP or related assets.

Model: qwen3:8b
