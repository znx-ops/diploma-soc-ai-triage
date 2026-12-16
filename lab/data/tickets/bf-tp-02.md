# Ticket: SSH_Brute_Force_From_Remote_IP on 100.64.1.52

Incident Title: SSH Brute-Force Attempt Detected from Remote IP

Detection Rule: SSH_Brute_Force_From_Remote_IP

Description:

At 2026-12-16 20:02:23Z, multiple suspicious SSH authentication attempts were detected originating from remote IP address 100.64.1.52 using source port multiple (14 distinct) and targeting destination IP address 100.64.0.10 on destination port 22.

This activity may indicate a brute-force attack attempting to gain unauthorized access to the target system through repeated SSH authentication attempts.


## Evidence (from Elasticsearch)
- Source IP: 100.64.1.52  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Failed logins: 14, successful: 0
- Total login attempts: 14
- Destination port: 22
- Usernames tried (9): admin, administrator, oracle, root, user, git, postgres, test, ubuntu
- Activity window: 2026-12-16 20:02:23Z to 2026-12-16 20:03:08Z

```json
{
  "@timestamp": "2026-12-16T20:28:13.660Z",
  "source.ip": "100.64.1.52",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **high**, model confidence 0.95, escalate: yes

This alert indicates a potential SSH brute-force attack from the remote IP 100.64.1.52, targeting the destination IP 100.64.0.10. The attack involved 14 failed login attempts using common administrative usernames, which is a strong indicator of a malicious attempt to gain unauthorized access.

**Evidence**
- Multiple failed SSH login attempts (14) from a remote IP (100.64.1.52) targeting a destination IP (100.64.0.10) on port 22.
- The activity window is short (within 45 seconds), indicating a potential brute-force attack.
- The usernames tried include common administrative accounts (admin, root, etc.), which is suspicious.

**Recommended actions**
- Investigate the source IP (100.64.1.52) for any known malicious activity.
- Check if the target system (100.64.0.10) has any vulnerabilities or misconfigurations that could be exploited.
- Block the source IP temporarily and monitor for further attempts.
- Review SSH logs for any signs of successful login or other suspicious activity.

Model: qwen3:8b
