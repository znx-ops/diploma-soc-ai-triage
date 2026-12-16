# Ticket: SSH_Brute_Force_From_Remote_IP on 100.64.2.62

Incident Title: SSH Brute-Force Attempt Detected from Remote IP

Detection Rule: SSH_Brute_Force_From_Remote_IP

Description:

At 2026-12-16 20:04:05Z, multiple suspicious SSH authentication attempts were detected originating from remote IP address 100.64.2.62 using source port multiple (12 distinct) and targeting destination IP address 100.64.0.10 on destination port 22.

This activity may indicate a brute-force attack attempting to gain unauthorized access to the target system through repeated SSH authentication attempts.


## Evidence (from Elasticsearch)
- Source IP: 100.64.2.62  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Failed logins: 12, successful: 0
- Total login attempts: 12
- Destination port: 22
- Usernames tried (1): soc
- Activity window: 2026-12-16 20:04:05Z to 2026-12-16 20:04:38Z

Asset context (from CMDB):
- Internal monitoring probe (Zabbix) misconfigured with a stale credential; known source, not an intrusion attempt

```json
{
  "@timestamp": "2026-12-16T20:28:13.664Z",
  "source.ip": "100.64.2.62",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **false_positive**, severity **high**, model confidence 0.75, escalate: yes

**Safety rules applied**
- A high or critical rule is never dismissed without an analyst.

The alert shows multiple failed SSH login attempts from a remote IP, which could be a brute-force attack. However, the asset context indicates that the target system is a misconfigured internal monitoring probe, suggesting the activity is not an intrusion attempt but a false positive.

**Evidence**
- The alert indicates multiple failed SSH login attempts from a remote IP (100.64.2.62) targeting a destination IP (100.64.0.10) on port 22, which is consistent with a brute-force attack pattern.
- The asset context mentions that the internal monitoring probe (Zabbix) is misconfigured with stale credentials, which could explain the failed login attempts as a false positive.
- The source IP is classified as external/remote, which is not part of the corporate network, suggesting it is not a legitimate internal system.

**Recommended actions**
- Verify the misconfiguration of the Zabbix probe and update credentials.
- Monitor for any further suspicious activity from the remote IP.
- Review the SSH login logs for any signs of unauthorized access.

Model: qwen3:8b
