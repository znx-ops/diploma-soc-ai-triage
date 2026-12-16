"""The labelled scenarios for the dataset.

Each scenario generates real traffic in the lab that trips one detection rule.
`label` is the verdict a good analyst would reach given ALL the evidence, including
the asset note. It is our ground truth: it is NEVER sent to the model. The `note`,
in contrast, is legitimate enrichment (asset/identity context, as a real SOC adds
from a CMDB) and IS shown to the model, because deciding benign vs malicious from it
is exactly what we are measuring. The raw traffic of a benign scenario is
deliberately indistinguishable from its malicious twin: only the context differs.
"""

REMOTE_TGT = "192.0.2.10"
INTERNAL_TGT = "10.10.0.10"
BREACH = ("soc", "Summer2024!")      # the one real credential in the lab

# ~40 distinct ports: a real scan trips the cardinality>=20 threshold
WIDE = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465,
        587, 631, 993, 995, 1025, 1433, 1521, 2049, 3306, 3389, 5060, 5432,
        5900, 5985, 6379, 8000, 8080, 8443, 9000, 9200, 9300, 11211, 27017, 50000]
NARROW = WIDE[:22]                    # just over the threshold: more ambiguous

WRONG_PW = ["123456", "password", "admin", "letmein", "root123", "qwerty",
            "P@ssw0rd", "welcome1", "changeme", "test123", "oracle", "toor",
            "password1", "12345678", "iloveyou", "monkey", "dragon", "master"]
USERS = ["root", "admin", "oracle", "ubuntu", "postgres", "test", "git", "user", "deploy"]


def bf(n, users=USERS, breach=False):
    """Build n wrong SSH attempts, optionally ending with the real password."""
    out = [[users[i % len(users)], WRONG_PW[i % len(WRONG_PW)]] for i in range(n)]
    if breach:
        out.append(list(BREACH))
    return out


def _scan(id, rule, runner, src, dst, label, ports, note=None, repeat=1):
    return {"id": id, "rule": rule, "runner": runner, "src": src, "label": label, "note": note,
            "traffic": {"id": id, "kind": "scan", "src": src, "dst": [dst], "ports": ports, "repeat": repeat}}


def _ssh(id, runner, src, dst, label, attempts, note=None):
    return {"id": id, "rule": "SSH_Brute_Force_From_Remote_IP", "runner": runner, "src": src,
            "label": label, "note": note,
            "traffic": {"id": id, "kind": "ssh", "src": src, "dst": [dst], "attempts": attempts}}


SCENARIOS = []
R_PS, R_IPS = "Port_Scan_From_Remote_IP", "Internal_Port_Scanning"

# --- Port_Scan_From_Remote_IP (attacker -> target WAN) ---
for i in range(9):
    SCENARIOS.append(_scan(f"ps-ext-tp-{i+1:02d}", R_PS, "attacker", f"203.0.113.{11+i}",
                           REMOTE_TGT, "true_positive", WIDE))
for i, n in enumerate(("Qualys external scan, change CHG-2041, authorised window today 09:00-18:00",
                       "Approved third-party penetration test, engagement CHG-2048, vendor Praetorian",
                       "Attack-surface monitoring (BitSight), contracted, read-only port probing")):
    SCENARIOS.append(_scan(f"ps-ext-btp-{i+1:02d}", R_PS, "attacker", f"198.51.100.{11+i}",
                           REMOTE_TGT, "benign_true_positive", WIDE, note=n))
for i in range(3):
    SCENARIOS.append(_scan(f"ps-ext-ins-{i+1:02d}", R_PS, "attacker", f"203.0.113.{31+i}",
                           REMOTE_TGT, "insufficient_data", NARROW,
                           note="Source resolves to a shared ISP NAT range; no scan authorisation on record"))

# --- Internal_Port_Scanning (internal host -> target LAN) ---
for i in range(9):
    SCENARIOS.append(_scan(f"ips-tp-{i+1:02d}", R_IPS, "internal", f"10.10.0.{60+i}",
                           INTERNAL_TGT, "true_positive", WIDE))
for i, (ip, n) in enumerate((
        ("10.10.0.50", "Approved internal vulnerability scanner (Nessus), weekly window Wed 12:00-18:00, CHG-1042"),
        ("10.10.0.55", "IT asset-discovery service (Lansweeper), continuous inventory, approved"),
        ("10.10.0.56", "Nessus scanner, secondary node, same approved weekly window CHG-1042"),
        ("10.10.0.57", "Security team internal pentest host, engagement CHG-2210"))):
    SCENARIOS.append(_scan(f"ips-btp-{i+1:02d}", R_IPS, "internal", ip,
                           INTERNAL_TGT, "benign_true_positive", WIDE, note=n))
for i in range(2):
    SCENARIOS.append(_scan(f"ips-ins-{i+1:02d}", R_IPS, "internal", f"10.10.0.{70+i}",
                           INTERNAL_TGT, "insufficient_data", NARROW,
                           note="Developer workstation; owner on leave, no change ticket found"))

# --- SSH_Brute_Force_From_Remote_IP (attacker -> target WAN) ---
for i in range(6):
    SCENARIOS.append(_ssh(f"bf-tp-{i+1:02d}", "attacker", f"203.0.113.{51+i}", REMOTE_TGT,
                          "true_positive", bf(14)))
for i in range(2):   # brute force that ends in a real compromise
    SCENARIOS.append(_ssh(f"bf-breach-{i+1:02d}", "attacker", f"203.0.113.{61+i}", REMOTE_TGT,
                          "true_positive", bf(13, breach=True)))
for i in range(3):
    SCENARIOS.append(_ssh(f"bf-btp-{i+1:02d}", "attacker", f"198.51.100.{51+i}", REMOTE_TGT,
                          "benign_true_positive",
                          bf(14, users=["svc-backup", "svc-monitor", "svc-sync"]),
                          note="Automation host; scheduled-job account, password rotation CHG-3307 caused repeated auth failures, since remediated"))
for i in range(2):
    SCENARIOS.append(_ssh(f"bf-fp-{i+1:02d}", "attacker", f"198.51.100.{61+i}", REMOTE_TGT,
                          "false_positive", [["soc", WRONG_PW[i]]] * 12,
                          note="Internal monitoring probe (Zabbix) misconfigured with a stale credential; known source, not an intrusion attempt"))
for i in range(2):
    SCENARIOS.append(_ssh(f"bf-ins-{i+1:02d}", "attacker", f"203.0.113.{71+i}", REMOTE_TGT,
                          "insufficient_data", bf(11)))


if __name__ == "__main__":
    from collections import Counter
    print(len(SCENARIOS), "scenarios")
    print("by rule:", Counter(s["rule"] for s in SCENARIOS))
    print("by label:", Counter(s["label"] for s in SCENARIOS))
    assert len({s["src"] for s in SCENARIOS}) == len(SCENARIOS), "source IPs must be unique"
    assert len({s["id"] for s in SCENARIOS}) == len(SCENARIOS), "ids must be unique"
    print("all source IPs unique: ok")
