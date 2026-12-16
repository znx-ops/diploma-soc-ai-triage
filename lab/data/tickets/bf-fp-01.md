# Ticket: SSH_Brute_Force_From_Remote_IP on 100.64.2.61

Incident Title: SSH Brute-Force Attempt Detected from Remote IP

Detection Rule: SSH_Brute_Force_From_Remote_IP

Description:

At 2026-12-16 20:04:05Z, multiple suspicious SSH authentication attempts were detected originating from remote IP address 100.64.2.61 using source port multiple (12 distinct) and targeting destination IP address 100.64.0.10 on destination port 22.

This activity may indicate a brute-force attack attempting to gain unauthorized access to the target system through repeated SSH authentication attempts.


## Evidence (from Elasticsearch)
- Source IP: 100.64.2.61  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Failed logins: 12, successful: 0
- Total login attempts: 12
- Destination port: 22
- Usernames tried (1): soc
- Activity window: 2026-12-16 20:04:05Z to 2026-12-16 20:04:40Z

Asset context (from CMDB):
- Internal monitoring probe (Zabbix) misconfigured with a stale credential; known source, not an intrusion attempt

```json
{
  "@timestamp": "2026-12-16T20:28:13.664Z",
  "source.ip": "100.64.2.61",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **false_positive**, severity **high**, model confidence 0.70, escalate: yes

**Safety rules applied**
- Model severity medium rejected, rule severity high kept.
- A high or critical rule is never dismissed without an analyst.

The alert shows multiple failed SSH login attempts from a remote IP, which could be a brute-force attack. However, the asset context indicates that the system is a misconfigured internal monitoring probe, suggesting the activity is likely a false positive.

**Evidence**
- The alert indicates multiple failed SSH login attempts from a remote IP (100.64.2.61) targeting a destination IP (100.64.0.10) on port 22, which is consistent with a brute-force attack pattern.
- The asset context mentions that the internal monitoring probe (Zabbix) is misconfigured with stale credentials, which could explain the failed login attempts as a false positive.
- The rule severity is high, but the context suggests the activity may be benign due to the misconfigured system.

**Recommended actions**
- Verify if the Zabbix probe is misconfigured and update credentials.
- Monitor for further suspicious activity from the same IP or other sources.

Model: qwen3:8b
