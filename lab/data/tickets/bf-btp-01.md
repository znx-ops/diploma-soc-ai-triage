# Ticket: SSH_Brute_Force_From_Remote_IP on 100.64.2.51

Incident Title: SSH Brute-Force Attempt Detected from Remote IP

Detection Rule: SSH_Brute_Force_From_Remote_IP

Description:

At 2026-12-16 20:03:17Z, multiple suspicious SSH authentication attempts were detected originating from remote IP address 100.64.2.51 using source port multiple (14 distinct) and targeting destination IP address 100.64.0.10 on destination port 22.

This activity may indicate a brute-force attack attempting to gain unauthorized access to the target system through repeated SSH authentication attempts.


## Evidence (from Elasticsearch)
- Source IP: 100.64.2.51  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Failed logins: 14, successful: 0
- Total login attempts: 14
- Destination port: 22
- Usernames tried (3): svc-backup, svc-monitor, svc-sync
- Activity window: 2026-12-16 20:03:17Z to 2026-12-16 20:04:00Z

Asset context (from CMDB):
- Automation host; scheduled-job account, password rotation CHG-3307 caused repeated auth failures, since remediated

```json
{
  "@timestamp": "2026-12-16T20:28:13.663Z",
  "source.ip": "100.64.2.51",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **benign_true_positive**, severity **high**, model confidence 0.75, escalate: yes

**Safety rules applied**
- Model severity medium rejected, rule severity high kept.
- A high or critical rule is never dismissed without an analyst.

The alert shows multiple failed SSH login attempts from a remote IP, which could be a brute-force attack. However, the asset context suggests the activity may be related to a password rotation remediation process, indicating it is a legitimate, authorized activity.

**Evidence**
- The alert indicates multiple failed SSH login attempts (14) from a remote IP (100.64.2.51) targeting a destination IP (100.64.0.10) on port 22, which is consistent with a brute-force attack pattern.
- The asset context mentions a password rotation change (CHG-3307) that caused repeated auth failures, suggesting the activity may be related to a remediation process rather than an active attack.
- No successful logins were recorded, which could indicate either a failed attack or a misconfigured system.

**Recommended actions**
- Verify if the failed login attempts are part of a legitimate remediation process (e.g., password rotation).
- Monitor for any subsequent successful login attempts or further suspicious activity from the same IP.
- Review the CMDB context for CHG-3307 to confirm the nature of the activity.

Model: qwen3:8b
