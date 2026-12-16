# Ticket: SSH_Brute_Force_From_Remote_IP on 100.64.1.62

Incident Title: SSH Brute-Force Attempt Detected from Remote IP

Detection Rule: SSH_Brute_Force_From_Remote_IP

Description:

At 2026-12-16 20:03:16Z, multiple suspicious SSH authentication attempts were detected originating from remote IP address 100.64.1.62 using source port multiple (14 distinct) and targeting destination IP address 100.64.0.10 on destination port 22.

This activity may indicate a brute-force attack attempting to gain unauthorized access to the target system through repeated SSH authentication attempts.


## Evidence (from Elasticsearch)
- Source IP: 100.64.1.62  (classification: external / remote (outside the corporate network))
- Destination IP(s): 100.64.0.10
- Failed logins: 13, successful: 1
- Total login attempts: 14
- Destination port: 22
- Usernames tried (10): admin, administrator, root, user, git, oracle, postgres, soc, test, ubuntu
- Activity window: 2026-12-16 20:03:16Z to 2026-12-16 20:03:55Z

```json
{
  "@timestamp": "2026-12-16T20:28:13.662Z",
  "source.ip": "100.64.1.62",
  "event.kind": "signal"
}
```

---

**AI triage (advice only, an analyst decides)**

Verdict: **true_positive**, severity **high**, model confidence 0.95, escalate: yes

This alert indicates a potential SSH brute-force attack from the external IP 100.64.1.62. The attacker attempted 14 logins, with 13 failures and 1 success, targeting common administrative accounts. The short activity window and external source suggest an automated attack attempt.

**Evidence**
- Multiple failed SSH login attempts (13) with a single successful login suggest a brute-force attack.
- The source IP (100.64.1.62) is classified as external/remote, indicating it's outside the corporate network.
- The activity window is short (less than a minute), which is typical for automated brute-force attempts.
- The usernames tried include common administrative accounts (admin, root, etc.), which are often targeted in such attacks.

**Recommended actions**
- Investigate the successful login to determine if it was authorized.
- Review system logs for any suspicious activity related to the successful login.
- Consider implementing rate-limiting or IP blocking for the source IP 100.64.1.62.
- Monitor for further attempts from this IP or similar patterns.

Model: qwen3:8b
