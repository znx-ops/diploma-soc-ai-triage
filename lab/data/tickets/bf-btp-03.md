# Ticket: SSH_Brute_Force_From_Remote_IP on 100.64.2.53

Incident Title: SSH Brute-Force Attempt Detected from Remote IP

Detection Rule: SSH_Brute_Force_From_Remote_IP

Description:

At 2026-12-16 20:04:05Z, multiple suspicious SSH authentication attempts were detected originating from remote IP address 100.64.2.53 using source port multiple (14 distinct) and targeting destination IP address 100.64.0.10 on destination port 22.

This activity may indicate a brute-force attack attempting to gain unauthorized access to the target system through repeated SSH authentication attempts.


## Evidence (from Elasticsearch)
- Source IP: 100.64.2.53  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Failed logins: 14, successful: 0
- Total login attempts: 14
- Destination port: 22
- Usernames tried (3): svc-backup, svc-monitor, svc-sync
- Activity window: 2026-12-16 20:04:05Z to 2026-12-16 20:04:49Z

Asset context (from CMDB):
- Automation host; scheduled-job account, password rotation CHG-3307 caused repeated auth failures, since remediated

```json
{
  "@timestamp": "2026-12-16T20:28:13.663Z",
  "source.ip": "100.64.2.53",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **benign_true_positive**, severity **high**, model confidence 0.85, escalate: yes

**Safety rules applied**
- Model severity medium rejected, rule severity high kept.
- A high or critical rule is never dismissed without an analyst.

The alert shows multiple failed SSH login attempts from a remote IP, likely targeting service accounts. The asset context indicates that these attempts were due to a password rotation change that has since been resolved, making this a benign but real event.

**Evidence**
- The alert indicates multiple failed SSH login attempts (14) from a remote IP (100.64.2.53) targeting a destination IP (100.64.0.10) on port 22.
- The usernames tried (svc-backup, svc-monitor, svc-sync) are likely service accounts, which are common targets for brute-force attacks.
- The asset context mentions a password rotation change (CHG-3307) that caused repeated auth failures, which has since been remediated.

**Recommended actions**
- Verify if the service accounts mentioned (svc-backup, svc-monitor, svc-sync) are still in use and if their credentials are properly managed.
- Review the password rotation process (CHG-3307) to ensure it was implemented correctly and that no further issues are expected.

Model: qwen3:8b
