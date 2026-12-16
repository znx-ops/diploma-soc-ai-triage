"""One-time setup: TheHive org, accounts, fields and keys; Kibana rules. Safe to re-run."""
import os, time
from common import ES, HIVE, KIBANA, ORG, HttpError, basic, call, save_env

ADMIN = "admin@thehive.local"

def wait(name, fn):
    for _ in range(60):
        try:
            return fn()
        except Exception as e:
            last = e
            time.sleep(5)
    raise SystemExit(f"{name} is not ready: {last}")

def tolerate(fn, *words):
    try:
        return fn()
    except HttpError as e:
        if any(w in e.body.lower() for w in words):
            return None
        raise

def setup_hive():
    wait("TheHive", lambda: call("GET", f"{HIVE}/api/status"))
    new, old = basic(ADMIN, os.environ["THEHIVE_ADMIN_PASSWORD"]), basic(ADMIN, "secret")
    try:
        call("GET", f"{HIVE}/api/v1/user/current", auth=new)
    except HttpError:  # first run: replace the well-known default password
        me = call("GET", f"{HIVE}/api/v1/user/current", auth=old)
        call("POST", f"{HIVE}/api/v1/user/{me['_id']}/password/change",
             {"currentPassword": "secret", "password": os.environ["THEHIVE_ADMIN_PASSWORD"]}, auth=old)
    api = lambda m, p, b=None, **k: call(m, f"{HIVE}/api/v1/{p}", b, auth=new, **k)
    tolerate(lambda: api("POST", "organisation", {"name": ORG, "description": "SOC beta"}), "exist")
    for name, kind in (("ai-verdict", "string"), ("ai-confidence", "float"), ("ai-model", "string"), ("original-severity", "string")):
        tolerate(lambda: api("POST", "customField", {"name": name, "displayName": name, "group": "ai",
                 "description": "Set by the AI triage service", "type": kind, "mandatory": False, "options": []}), "exist")
    users = (("analyst@soc.local", "SOC analyst", "Normal", "org-admin", None),
             ("triage@soc.local", "AI triage", "Service", "analyst", "HIVE_TRIAGE_KEY"),
             ("forwarder@soc.local", "Elastic forwarder", "Service", "analyst", "HIVE_FORWARDER_KEY"))
    for login, name, kind, profile, key in users:
        body = {"login": login, "name": name, "type": kind, "organisation": ORG, "profile": profile}
        if not key:
            body["password"] = os.environ["THEHIVE_ANALYST_PASSWORD"]
        tolerate(lambda: api("POST", "user", body), "exist")
        if key and not os.environ.get(key):
            save_env(key, api("POST", f"user/{login}/key/renew", raw=True).strip().strip('"'))
    print("TheHive ready")

RULES = [
    ("beta-ssh-bruteforce", "SSH brute force followed by login", "Many failed SSH logins and then a success from one source.", "high", 73, "event.action:ssh_bruteforce_success"),
    ("beta-encoded-powershell", "Encoded PowerShell command", "PowerShell started with an encoded command line.", "high", 73, "process.name:powershell.exe and process.command_line:*EncodedCommand*"),
    ("beta-port-scan", "Internal port scan", "One host contacted many ports on internal hosts.", "medium", 47, "event.action:port_scan"),
    ("beta-new-admin", "User added to administrators", "An account was added to a privileged group.", "medium", 47, "event.action:added-member-to-group"),
]

def setup_kibana():
    auth = basic("elastic", os.environ["ELASTIC_PASSWORD"])
    wait("Kibana", lambda: call("GET", f"{KIBANA}/api/detection_engine/rules/_find", auth=auth, headers={"kbn-xsrf": "beta"}))
    tolerate(lambda: call("PUT", f"{ES}/soc-demo-logs", {"mappings": {
        "dynamic_templates": [{"s": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}],
        "properties": {"@timestamp": {"type": "date"}, "source.ip": {"type": "ip"}, "destination.ip": {"type": "ip"},
                       "process.command_line": {"type": "wildcard"}}}}, auth=auth), "already_exists")
    for rid, name, about, sev, risk, query in RULES:
        tolerate(lambda: call("POST", f"{KIBANA}/api/detection_engine/rules", {
            "rule_id": rid, "name": name, "description": about, "severity": sev, "risk_score": risk,
            "type": "query", "language": "kuery", "query": query, "index": ["soc-demo-logs"],
            "interval": "1m", "from": "now-6m", "enabled": True}, auth=auth, headers={"kbn-xsrf": "beta"}), "already exists")
    print("Kibana ready,", len(RULES), "rules")

if __name__ == "__main__":
    setup_hive()
    setup_kibana()
