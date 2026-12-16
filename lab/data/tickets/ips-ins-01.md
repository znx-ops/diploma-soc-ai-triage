# Ticket: Internal_Port_Scanning on 10.10.0.70

Incident Title: Internal Port Scanning Activity Detected

Detection Rule: Internal_Port_Scanning

Description:

At 2026-12-16 20:04:51Z, potential internal port scanning activity was detected originating from internal IP address 10.10.0.70 using source port multiple (22 distinct) and targeting destination IP address 10.10.0.10 on destination port multiple (22 distinct).

This activity may indicate internal network reconnaissance, unauthorized service discovery, or potential preparation for lateral movement within the organization's network.


## Evidence (from Elasticsearch)
- Source IP: 10.10.0.70  (classification: internal host)
- Destination IP(s): 10.10.0.10
- Connection attempts: 22
- Distinct destination ports: 22  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521)
- Distinct source ports: 22
- Port responses: 3 open, 19 closed
- Activity window: 2026-12-16 20:04:51Z to 2026-12-16 20:04:51Z

Asset context (from CMDB):
- Developer workstation; owner on leave, no change ticket found

```json
{
  "@timestamp": "2026-12-16T20:28:10.668Z",
  "source.ip": "10.10.0.70",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **high**, model confidence 0.95, escalate: yes

The alert indicates internal port scanning activity from a developer workstation with an owner on leave. The scan targets multiple common ports, which may suggest reconnaissance or unauthorized service discovery. The activity is suspicious and warrants further investigation.

**Evidence**
- The source IP (10.10.0.70) is internal, and the destination IP (10.10.0.10) is also internal, indicating internal network activity.
- The alert shows 22 distinct destination ports being scanned, which is unusual and may indicate reconnaissance.
- The asset context indicates the source is a developer workstation with an owner on leave, which may suggest unauthorized activity.
- The scan includes common ports like 22, 80, 443, and 1433, which are often used for services like SSH, HTTP, and SQL.

**Recommended actions**
- Investigate the source workstation for unauthorized access or malicious activity.
- Check if there is a legitimate reason for the port scan, such as a scheduled maintenance or testing.
- Review logs for any other suspicious activity from the same source or related assets.
- Consider implementing additional monitoring or restrictions on internal network scanning.

Model: qwen3:8b
