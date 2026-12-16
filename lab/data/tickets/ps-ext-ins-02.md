# Ticket: Port_Scan_From_Remote_IP on 100.64.1.32

Incident Title: Port Scan Detected from Remote IP

Detection Rule: Port_Scan_From_Remote_IP

Description:

At 2026-12-16 20:02:21Z, potential port scanning activity was detected originating from remote IP address 100.64.1.32 using source port multiple (22 distinct) and targeting destination IP address 100.64.0.10 on destination port multiple (22 distinct).

This activity may indicate network reconnaissance or an attempt to identify exposed services on the target system.


## Evidence (from Elasticsearch)
- Source IP: 100.64.1.32  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Connection attempts: 22
- Distinct destination ports: 22  (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1025, 1433, 1521)
- Distinct source ports: 22
- Port responses: 3 open, 19 closed
- Activity window: 2026-12-16 20:02:21Z to 2026-12-16 20:02:22Z

Asset context (from CMDB):
- Source resolves to a shared ISP NAT range; no scan authorisation on record

```json
{
  "@timestamp": "2026-12-16T20:28:10.673Z",
  "source.ip": "100.64.1.32",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **high**, model confidence 0.95, escalate: yes

A potential port scan was detected from a remote IP (100.64.1.32) targeting multiple ports on 100.64.0.10. The source IP is external and not authorized for scanning. The short activity window suggests a targeted attempt to identify exposed services.

**Evidence**
- The alert indicates a potential port scan from a remote IP (100.64.1.32) targeting multiple ports on 100.64.0.10.
- The source IP is classified as external and resolves to a shared ISP NAT range, which is not associated with the organization.
- There is no scan authorisation on record for the source IP.
- The activity window is very short (1 second), which is unusual for a port scan.

**Recommended actions**
- Investigate the source IP (100.64.1.32) for any malicious activity.
- Check if the target system (100.64.0.10) has any exposed services that should not be accessible.
- Review network security policies to ensure that external IPs are not scanning internal systems.
- Consider implementing additional network monitoring or intrusion prevention measures.

Model: qwen3:8b
