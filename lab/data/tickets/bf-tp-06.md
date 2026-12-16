# Ticket: SSH_Brute_Force_From_Remote_IP on 100.64.1.56

Incident Title: SSH Brute-Force Attempt Detected from Remote IP

Detection Rule: SSH_Brute_Force_From_Remote_IP

Description:

At 2026-12-16 20:03:17Z, multiple suspicious SSH authentication attempts were detected originating from remote IP address 100.64.1.56 using source port multiple (14 distinct) and targeting destination IP address 100.64.0.10 on destination port 22.

This activity may indicate a brute-force attack attempting to gain unauthorized access to the target system through repeated SSH authentication attempts.


## Evidence (from Elasticsearch)
- Source IP: 100.64.1.56  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Failed logins: 14, successful: 0
- Total login attempts: 14
- Destination port: 22
- Usernames tried (9): admin, administrator, oracle, root, user, git, postgres, test, ubuntu
- Activity window: 2026-12-16 20:03:17Z to 2026-12-16 20:04:00Z

```json
{
  "@timestamp": "2026-12-16T20:28:13.661Z",
  "source.ip": "100.64.1.56",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **high**, model confidence 0.95, escalate: yes

This alert indicates a potential SSH brute-force attack from the remote IP 100.64.1.56. The attacker attempted to log in with multiple common usernames, and all attempts failed. The short time window suggests a focused attack attempt.

**Evidence**
- Multiple failed SSH login attempts (14) from a remote IP (100.64.1.56) targeting port 22, which is commonly used for SSH.
- The usernames tried include common administrative accounts (admin, root, etc.), which is suspicious for brute-force attempts.
- The activity window is short (within 43 seconds), indicating a focused attack attempt.

**Recommended actions**
- Investigate the source IP 100.64.1.56 for any known malicious activity.
- Review SSH server logs for any signs of successful login or other suspicious behavior.
- Consider implementing rate-limiting or IP blocking for the source IP if this is a known attacker.

Model: qwen3:8b
