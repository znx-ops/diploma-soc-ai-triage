# Ticket: Internal_Port_Scanning on 10.10.0.57

Incident Title: Internal Port Scanning Activity Detected

Detection Rule: Internal_Port_Scanning

Description:

At 2026-12-16 20:04:51Z, potential internal port scanning activity was detected originating from internal IP address 10.10.0.57 using source port multiple (39 distinct) and targeting destination IP address 10.10.0.10 on destination port multiple (39 distinct).

This activity may indicate internal network reconnaissance, unauthorized service discovery, or potential preparation for lateral movement within the organization's network.


## Evidence (from Elasticsearch)
- Source IP: 10.10.0.57  (classification: internal host)
- Destination IP(s): 10.10.0.10
- Connection attempts: 39
- Distinct destination ports: 39  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389 ...)
- Distinct source ports: 39
- Port responses: 5 open, 34 closed
- Activity window: 2026-12-16 20:04:51Z to 2026-12-16 20:04:51Z

Asset context (from CMDB):
- Security team internal pentest host, engagement CHG-2210

```json
{
  "@timestamp": "2026-12-16T20:28:10.665Z",
  "source.ip": "10.10.0.57",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **benign_true_positive**, severity **medium**, model confidence 0.80, escalate: yes

The alert indicates internal port scanning from a known pentest host to another internal IP. While the activity is suspicious, the context suggests it is authorized as part of a security engagement. The scanning of multiple ports could still be a sign of reconnaissance.

**Evidence**
- The source IP (10.10.0.57) is classified as internal, which is consistent with internal port scanning.
- The destination IP (10.10.0.10) is being scanned on 39 distinct ports, which is suspicious for internal reconnaissance.
- The asset context indicates that the source is a security team internal pentest host, which may be authorized activity.

**Recommended actions**
- Verify if the pentest activity is still ongoing and if it aligns with the engagement plan.
- Monitor for any lateral movement or unauthorized access attempts from the scanned host.
- Ensure that the pentest host is properly isolated and that its activity is logged and reviewed.

Model: qwen3:8b
