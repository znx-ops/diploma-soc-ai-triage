# Ticket: SSH_Brute_Force_From_Remote_IP on 100.64.1.53

Incident Title: SSH Brute-Force Attempt Detected from Remote IP

Detection Rule: SSH_Brute_Force_From_Remote_IP

Description:

At 2026-12-16 20:02:23Z, multiple suspicious SSH authentication attempts were detected originating from remote IP address 100.64.1.53 using source port multiple (14 distinct) and targeting destination IP address 100.64.0.10 on destination port 22.

This activity may indicate a brute-force attack attempting to gain unauthorized access to the target system through repeated SSH authentication attempts.


## Evidence (from Elasticsearch)
- Source IP: 100.64.1.53  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Failed logins: 14, successful: 0
- Total login attempts: 14
- Destination port: 22
- Usernames tried (9): admin, administrator, oracle, root, user, git, postgres, test, ubuntu
- Activity window: 2026-12-16 20:02:23Z to 2026-12-16 20:03:12Z

```json
{
  "@timestamp": "2026-12-16T20:28:13.661Z",
  "source.ip": "100.64.1.53",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **high**, model confidence 0.95, escalate: yes

A brute-force attack is likely in progress, with multiple failed SSH login attempts from a remote IP targeting a system. The use of common usernames and the short activity window support this assessment.

**Evidence**
- Multiple failed SSH login attempts (14) from a remote IP (100.64.1.53) targeting a known SSH port (22) suggest a brute-force attack.
- The attempt used common usernames (admin, root, etc.), which is typical for automated brute-force attacks.
- The activity window is short (within 30 seconds), indicating a focused attack attempt.

**Recommended actions**
- Investigate the target system (100.64.0.10) for signs of compromise.
- Block the source IP (100.64.1.53) temporarily to prevent further attempts.
- Review SSH configurations to enforce account lockout policies or rate limiting.
- Monitor for additional suspicious activity from the same IP or related accounts.

Model: qwen3:8b
