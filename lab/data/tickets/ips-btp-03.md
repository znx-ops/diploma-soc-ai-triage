# Ticket: Internal_Port_Scanning on 10.10.0.56

Incident Title: Internal Port Scanning Activity Detected

Detection Rule: Internal_Port_Scanning

Description:

At 2026-12-16 20:04:50Z, potential internal port scanning activity was detected originating from internal IP address 10.10.0.56 using source port multiple (39 distinct) and targeting destination IP address 10.10.0.10 on destination port multiple (39 distinct).

This activity may indicate internal network reconnaissance, unauthorized service discovery, or potential preparation for lateral movement within the organization's network.


## Evidence (from Elasticsearch)
- Source IP: 10.10.0.56  (classification: internal host)
- Destination IP(s): 10.10.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:04:50Z to 2026-12-16 20:04:51Z

Asset context (from CMDB):
- Nessus scanner, secondary node, same approved weekly window CHG-1042

```json
{
  "@timestamp": "2026-12-16T20:28:10.664Z",
  "source.ip": "10.10.0.56",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **benign_true_positive**, severity **medium**, model confidence 0.85, escalate: yes

The alert indicates internal port scanning from a Nessus scanner to a secondary node. While the activity is unusual, it aligns with an approved weekly window, suggesting it is authorized. However, the nature of the scan raises concerns about potential reconnaissance.

**Evidence**
- The source IP (10.10.0.56) is classified as internal, which is consistent with internal port scanning.
- The destination IP (10.10.0.10) is being scanned on 39 distinct ports, which is suspicious for internal reconnaissance.
- The asset context indicates the source is a Nessus scanner, which is a known security tool, but the activity is still unusual.
- The short activity window (1 second) suggests a potential automated scan.

**Recommended actions**
- Verify if the Nessus scanner is performing a scheduled scan as part of the approved window.
- Review the destination system (10.10.0.10) for any unauthorized access or configuration changes.
- Monitor for any subsequent lateral movement or unusual activity from the source IP.

Model: qwen3:8b
