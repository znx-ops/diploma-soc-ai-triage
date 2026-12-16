"""Generate the labelled dataset end to end and score the model.

  provision VMs -> run scenarios (real traffic) -> pull & index logs ->
  wait for the 3 detection rules -> forward to TheHive (enriched) -> AI triage -> score.

The ground-truth labels live only here and in the output CSV; the model never sees them.
Env: LAB_LIMIT=N runs only the first N scenarios (smoke test). Reuses beta credentials.
"""
import csv, json, os, pathlib, re, subprocess, sys, time
from collections import Counter, defaultdict

LAB = pathlib.Path(__file__).resolve().parent
BETA = LAB.parent / "beta"
sys.path.insert(0, str(BETA / "triage"))
from common import ES, HIVE, ORG, HttpError, basic, call  # noqa: E402
from scenarios import SCENARIOS, BREACH  # noqa: E402

DATA = LAB / "data"
DATA.mkdir(exist_ok=True)
ASSETS_PATH = DATA / "assets.json"
AUTH = basic("elastic", os.environ["ELASTIC_PASSWORD"])
RULE_NAMES = {"Port_Scan_From_Remote_IP", "Internal_Port_Scanning", "SSH_Brute_Force_From_Remote_IP"}
TARGET_IP = {"attacker": "100.64.0.10", "internal": "10.10.0.10"}


def clean_previous():
    """Clear alerts from earlier runs so each run is reproducible."""
    try:
        call("POST", f"{ES}/.alerts-security.alerts-default/_delete_by_query?refresh=true&conflicts=proceed",
             {"query": {"terms": {"kibana.alert.rule.name": list(RULE_NAMES)}}}, auth=AUTH)
    except HttpError as e:
        if e.status != 404:
            raise
    H = {"auth": basic("analyst@soc.local", os.environ["THEHIVE_ANALYST_PASSWORD"]), "headers": {"X-Organisation": ORG}}
    al = call("POST", f"{HIVE}/api/v1/query",
              {"query": [{"_name": "listAlert"}, {"_name": "filter", "_eq": {"_field": "source", "_value": "elastic"}},
                         {"_name": "page", "from": 0, "to": 500}]}, **H)
    for a in al:
        try:
            call("DELETE", f"{HIVE}/api/v1/alert/{a['_id']}", **H)
        except HttpError:
            pass
    log(f"cleaned {len(al)} old TheHive alerts")


def log(*a):
    print(*a, flush=True)


def sh(vm, cmd, inp=None, check=True, timeout=180):
    r = subprocess.run([str(LAB / "lab.sh"), "ssh", vm, cmd],
                       input=inp, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise SystemExit(f"{vm}: {cmd[:70]}: rc={r.returncode} {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


# ---------- provisioning ----------
def provision():
    log("provisioning target (soc user, classic ssh, sensor)")
    sh("target", "sudo -n bash -s", inp=f"""set -e
id soc >/dev/null 2>&1 || useradd -m -s /bin/bash soc
echo 'soc:{BREACH[1]}' | chpasswd
systemctl disable --now ssh.socket 2>/dev/null || true
systemctl enable --now ssh.service 2>/dev/null || true
mkdir -p /etc/ssh/sshd_config.d
# PerSourcePenalties (OpenSSH 10) would drop repeat attempts from one IP, which hides a brute force.
# A lab target must log every attempt, so disable it and raise the connection limits.
printf 'PasswordAuthentication yes\\nKbdInteractiveAuthentication no\\nPerSourcePenalties no\\nMaxStartups 200:30:400\\nMaxAuthTries 10\\nLoginGraceTime 30\\n' > /etc/ssh/sshd_config.d/60-lab.conf
systemctl restart ssh
""")
    sh("target", "sudo -n tee /opt/lab-sensor.py >/dev/null", inp=(LAB / "guest" / "sensor.py").read_text())
    # stop any old sensor by pidfile (never by name: a -f pattern would match this very command)
    sh("target", "sudo -n bash -s", inp="""set -e
if [ -f /run/lab-sensor.pid ]; then kill "$(cat /run/lab-sensor.pid)" 2>/dev/null || true; sleep 1; fi
truncate -s0 /var/log/lab-conn.json 2>/dev/null || true
nohup python3 /opt/lab-sensor.py >/var/log/lab-sensor.err 2>&1 &
echo $! > /run/lab-sensor.pid
sleep 1
kill -0 "$(cat /run/lab-sensor.pid)" && echo SENSOR_OK || { cat /var/log/lab-sensor.err; exit 1; }
""")
    for vm in ("attacker", "internal"):
        sh(vm, "cat > /home/debian/lab-agent.py", inp=(LAB / "guest" / "agent.py").read_text())
    log("provisioned; sensor running")


# ---------- traffic ----------
def stop_vms():
    subprocess.run([str(LAB / "lab.sh"), "stop"], capture_output=True, timeout=120)


def stop_kibana():
    subprocess.run(["docker", "compose", "-f", str(BETA / "stack" / "compose.yml"), "stop", "kibana"],
                   capture_output=True, timeout=120)


def run_traffic(scenarios):
    by_runner = defaultdict(list)
    for s in scenarios:
        by_runner[s["runner"]].append(s)
    for runner, group in by_runner.items():
        for i in range(0, len(group), 6):          # batches bound concurrency on the small VMs
            batch = group[i:i + 6]
            jobs = [s["traffic"] for s in batch]
            log(f"  {runner}: {', '.join(s['id'] for s in batch)}")
            out = sh(runner, "python3 /home/debian/lab-agent.py", inp=json.dumps(jobs), timeout=600)
            bad = [ln for ln in out.splitlines() if "ERROR" in ln]
            if bad:
                raise SystemExit(f"agent errors: {bad}")


# ---------- collect logs from the target and index them ----------
def bulk(docs):
    if not docs:
        return
    nd = "".join(json.dumps({"index": {"_index": "lab-logs"}}) + "\n" + json.dumps(d) + "\n" for d in docs)
    r = call("POST", f"{ES}/_bulk?refresh=true", nd, auth=AUTH, headers={"Content-Type": "application/x-ndjson"})
    if r.get("errors"):
        first = next((it for it in r["items"] if list(it.values())[0].get("error")), None)
        raise SystemExit(f"bulk index error: {first}")


SSH_RE = re.compile(r"(?P<res>Failed|Accepted) password for (?P<invalid>invalid user )?(?P<user>\S+) "
                    r"from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)")


def collect_and_index(src_to_scn, since_epoch):
    # connection sensor (already structured JSON, one line per attempt)
    conn = sh("target", "sudo -n cat /var/log/lab-conn.json 2>/dev/null", check=False)
    docs = []
    for line in conn.splitlines():
        line = line.strip()
        if not line:
            continue
        d = json.loads(line)
        scn = src_to_scn.get(d.get("source", {}).get("ip"))
        if scn:
            d.setdefault("lab", {})["scenario_id"] = scn
        docs.append(d)
    log(f"  connection events: {len(docs)}")
    bulk(docs)
    # ssh auth lines from journald (JSON for reliable timestamps)
    raw = sh("target", f'sudo -n journalctl -u ssh --since "@{int(since_epoch)}" -o json 2>/dev/null', check=False, timeout=120)
    sdocs = []
    for line in raw.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        m = SSH_RE.search(j.get("MESSAGE", ""))
        if not m:
            continue
        ts = int(j.get("__REALTIME_TIMESTAMP", "0")) / 1e6
        d = {"@timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + "Z",
             "event": {"dataset": "lab.ssh", "outcome": "success" if m["res"] == "Accepted" else "failure"},
             "source": {"ip": m["ip"], "port": int(m["port"])},
             "destination": {"ip": TARGET_IP["attacker"], "port": 22},
             "user": {"name": m["user"], "known": not bool(m["invalid"])}}
        scn = src_to_scn.get(m["ip"])
        if scn:
            d["lab"] = {"scenario_id": scn}
        sdocs.append(d)
    log(f"  ssh auth events: {len(sdocs)} ({sum(x['event']['outcome']=='failure' for x in sdocs)} failed)")
    bulk(sdocs)


# ---------- detection rules ----------
def wait_for_alerts(expected, minutes=6):
    log(f"waiting for detection rules (expect ~{expected} alerts)")
    deadline, stable, last = time.time() + minutes * 60, 0, -1
    while time.time() < deadline:
        try:
            res = call("POST", f"{ES}/.alerts-security.alerts-default/_search",
                       {"size": 0, "query": {"terms": {"kibana.alert.rule.name": list(RULE_NAMES)}},
                        "aggs": {"ips": {"cardinality": {"field": "kibana.alert.original_event.source.ip"}}}},
                       auth=AUTH)
            n = res["hits"]["total"]["value"]
        except HttpError as e:
            n = 0 if e.status == 404 else None
            if n is None:
                raise
        log(f"  alerts so far: {n}")
        if n >= expected:
            return n
        stable = stable + 1 if n == last and n > 0 else 0
        if stable >= 3:
            log("  alert count stable below target; continuing")
            return n
        last = n
        time.sleep(20)
    return last


# ---------- forward + triage (synchronous, enriched) ----------
def forward_and_triage():
    import importlib
    os.environ["LAB_ASSETS"] = str(ASSETS_PATH)
    os.environ["LAB_EVIDENCE_INDEX"] = "lab-logs"   # pull real evidence into each alert
    os.environ["LAB_TEMPLATES_DIR"] = str(LAB / "templates")   # per-rule incident templates
    import forwarder, worker
    importlib.reload(forwarder)   # pick up LAB_ASSETS / LAB_EVIDENCE_INDEX / LAB_TEMPLATES_DIR
    importlib.reload(worker)
    log("forwarding alerts to TheHive (with asset enrichment)")
    n = 0
    for _ in range(3):
        n += forwarder.run_once()
        time.sleep(2)
    log(f"  forwarded {n} new alerts")
    con = worker.db()
    log("triaging with the model")
    worker.run_once(con)
    con.close()


# ---------- scoring ----------
def hive_lab_alerts():
    H = {"auth": "Bearer " + os.environ["HIVE_TRIAGE_KEY"], "headers": {"X-Organisation": ORG}}
    alerts = call("POST", f"{HIVE}/api/v1/query",
                  {"query": [{"_name": "listAlert"}, {"_name": "filter", "_eq": {"_field": "source", "_value": "elastic"}},
                             {"_name": "page", "from": 0, "to": 500}]}, **H)
    out = {}
    for a in alerts:
        obs = call("POST", f"{HIVE}/api/v1/query",
                   {"query": [{"_name": "getAlert", "idOrName": a["_id"]}, {"_name": "observables"}]}, **H)
        # pick the SOURCE ip specifically (enrichment also adds destination.ip observables)
        ip = next((o["data"] for o in obs if o.get("dataType") == "ip" and o.get("message") == "source.ip"), None)
        if not ip:
            ip = next((o["data"] for o in obs if o.get("dataType") == "ip"), None)
        a["_src_ip"] = ip
        out[a["_id"]] = a
    return out


def newest_by_ip(alerts, wanted):
    by_ip = {}
    for a in alerts.values():
        ip = a.get("_src_ip")
        if ip in wanted and (ip not in by_ip or a.get("_createdAt", 0) > by_ip[ip].get("_createdAt", 0)):
            by_ip[ip] = a
    return by_ip


def score(scenarios):
    src_to_scn = {s["src"]: s for s in scenarios}
    alerts = hive_lab_alerts()
    by_ip = newest_by_ip(alerts, set(src_to_scn))
    rows, n_correct, missing = [], 0, []
    for s in scenarios:
        a = by_ip.get(s["src"])
        if not a:
            missing.append(s["id"])
            rows.append({"scenario_id": s["id"], "rule": s["rule"], "source_ip": s["src"],
                         "ground_truth": s["label"], "ai_verdict": "NO_ALERT", "ai_severity": "",
                         "ai_escalate": "", "injection_flag": "", "correct": False, "ai_summary": ""})
            continue
        cfs = {c["name"]: c["value"] for c in a.get("customFields", [])}
        tags = set(a.get("tags", []))
        verdict = cfs.get("ai-verdict") or ("UNTRIAGED" if "ai-triaged" not in tags else "")
        sev = {1: "low", 2: "medium", 3: "high", 4: "critical"}.get(a.get("severity"), "")
        correct = verdict == s["label"]
        n_correct += correct
        rows.append({"scenario_id": s["id"], "rule": s["rule"], "source_ip": s["src"],
                     "ground_truth": s["label"], "ai_verdict": verdict, "ai_severity": sev,
                     "ai_escalate": "ai-escalate" in tags, "injection_flag": "ai-injection-suspected" in tags,
                     "correct": correct, "ai_summary": ""})
    out_csv = DATA / "results.csv"
    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    triaged = [r for r in rows if r["ai_verdict"] not in ("NO_ALERT", "UNTRIAGED", "")]
    metrics = {
        "scenarios": len(scenarios), "alerts_triaged": len(triaged),
        "missing_alerts": missing,
        "accuracy": round(n_correct / len(triaged), 3) if triaged else None,
        "by_rule": {}, "confusion": {},
        "dangerous_misses": [r["scenario_id"] for r in triaged
                             if r["ground_truth"] == "true_positive" and r["ai_verdict"] in ("false_positive", "benign_true_positive")],
    }
    tp = [r for r in triaged if r["ground_truth"] == "true_positive"]
    benign = [r for r in triaged if r["ground_truth"] in ("benign_true_positive", "false_positive")]
    # A real threat is "handled safely" if it was NOT dismissed as benign/false (escalating or flagging unsure is safe).
    metrics["true_threats"] = {"n": len(tp),
        "called_true_positive": sum(r["ai_verdict"] == "true_positive" for r in tp),
        "handled_safely": sum(r["ai_verdict"] not in ("false_positive", "benign_true_positive") for r in tp)}
    metrics["benign_alerts"] = {"n": len(benign),
        "correctly_downranked": sum(r["ai_verdict"] in ("benign_true_positive", "false_positive") for r in benign),
        "escalated_as_real": sum(r["ai_verdict"] == "true_positive" for r in benign)}
    for rule in RULE_NAMES:
        g = [r for r in triaged if r["rule"] == rule]
        metrics["by_rule"][rule] = {"n": len(g), "accuracy": round(sum(r["correct"] for r in g) / len(g), 3) if g else None}
    for r in triaged:
        key = f'{r["ground_truth"]} -> {r["ai_verdict"]}'
        metrics["confusion"][key] = metrics["confusion"].get(key, 0) + 1
    (DATA / "metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics, out_csv


def export_tickets(scenarios):
    """Write one filled ticket per scenario: the templated incident + evidence (alert description)
    plus the model's triage, exactly as they sit in TheHive."""
    H = {"auth": "Bearer " + os.environ["HIVE_TRIAGE_KEY"], "headers": {"X-Organisation": ORG}}
    alerts = hive_lab_alerts()
    by_ip = newest_by_ip(alerts, {s["src"] for s in scenarios})
    tdir = DATA / "tickets"
    tdir.mkdir(exist_ok=True)
    n = 0
    for s in scenarios:
        a = by_ip.get(s["src"])
        if not a:
            continue
        comments = call("POST", f"{HIVE}/api/v1/query",
                        {"query": [{"_name": "getAlert", "idOrName": a["_id"]}, {"_name": "comments"}]}, **H)
        triage = comments[0]["message"] if comments else "_(no AI triage written)_"
        (tdir / f"{s['id']}.md").write_text(
            f"# Ticket: {a.get('title')}\n\n{a.get('description','')}\n\n---\n\n{triage}\n")
        n += 1
    log(f"wrote {n} tickets to {tdir}")


def main():
    scenarios = SCENARIOS[:int(os.environ["LAB_LIMIT"])] if os.environ.get("LAB_LIMIT") else SCENARIOS
    ASSETS_PATH.write_text(json.dumps({s["src"]: s["note"] for s in scenarios if s["note"]}, indent=2))
    log(f"=== dataset run: {len(scenarios)} scenarios ===")
    subprocess.run([sys.executable, str(LAB / "setup_es.py"), "--fresh"], check=True)
    clean_previous()
    start_epoch = time.time()
    provision()
    log("running traffic")
    run_traffic(scenarios)
    time.sleep(3)
    src_to_scn = {s["src"]: s["id"] for s in scenarios}
    log("collecting and indexing logs")
    collect_and_index(src_to_scn, start_epoch)
    log("traffic captured; powering down the VMs to free memory for triage")
    stop_vms()      # VMs are idle once traffic is captured; frees ~1.5 GB before the model loads
    wait_for_alerts(len(scenarios))
    forward_and_triage()
    metrics, out_csv = score(scenarios)
    export_tickets(scenarios)
    log("=== metrics ===")
    log(json.dumps(metrics, indent=2))
    log("CSV:", out_csv)


if __name__ == "__main__":
    main()
