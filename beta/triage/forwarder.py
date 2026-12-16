"""Elastic Security alerts -> TheHive alerts. sourceRef makes it idempotent."""
import json, os, time
from common import ES, HIVE, ORG, HttpError, basic, call

INDEX = ".alerts-security.alerts-default"
SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Optional asset/identity context, keyed by observable value (e.g. a source IP).
# A real SOC pulls this from a CMDB; here it enriches the alert the analyst (and the model) sees.
ASSETS = {}
_ap = os.environ.get("LAB_ASSETS")
if _ap and os.path.exists(_ap):
    ASSETS = json.load(open(_ap))

def get(doc, path):
    """Read a field from a flat ("a.b") or nested document."""
    if path in doc:
        return doc[path]
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur

def to_hive(hit):
    d = hit["_source"]
    raw = {k: v for k, v in d.items() if not k.startswith(("kibana", "signal"))}
    obs, seen = [], set()
    for path, kind in (("source.ip", "ip"), ("destination.ip", "ip"), ("host.name", "hostname"),
                       ("user.name", "other"), ("file.hash.sha256", "hash"), ("dns.question.name", "domain")):
        v = get(d, path)
        for x in v if isinstance(v, list) else [v]:
            if x and (kind, x) not in seen:
                seen.add((kind, x))
                obs.append({"dataType": kind, "data": str(x), "message": path})
    name = get(d, "kibana.alert.rule.name") or "Elastic alert"
    about = get(d, "kibana.alert.rule.description") or ""
    where = get(d, "host.name") or get(d, "source.ip") or "unknown host"
    notes = []
    for o in obs:
        n = ASSETS.get(o["data"])
        if n and n not in notes:
            notes.append(n)
    context = ("\n\nAsset context (from CMDB):\n" + "\n".join("- " + n for n in notes)) if notes else ""
    return {"type": "siem", "source": "elastic", "sourceRef": hit["_id"][:120],
            "title": f"{name} on {where}",
            "description": f"{about}{context}\n\n```json\n{json.dumps(raw, indent=2, ensure_ascii=False)[:12000]}\n```",
            "severity": SEV.get(get(d, "kibana.alert.severity"), 2),
            "tags": ["elastic", f"rule:{name}"], "observables": obs}

def run_once():
    es = basic("elastic", os.environ["ELASTIC_PASSWORD"])
    hive = {"auth": "Bearer " + os.environ["HIVE_FORWARDER_KEY"], "headers": {"X-Organisation": ORG}}
    try:
        hits = call("POST", f"{ES}/{INDEX}/_search", {
            "size": 100, "sort": [{"@timestamp": "desc"}],
            "query": {"range": {"@timestamp": {"gte": "now-24h"}}}}, auth=es)["hits"]["hits"]
    except HttpError as e:
        if e.status == 404:
            return 0  # no rule has fired yet
        raise
    new = 0
    for hit in reversed(hits):
        try:
            a = call("POST", f"{HIVE}/api/v1/alert", to_hive(hit), **hive)
            print("forwarded", a.get("_id"), a.get("title"), flush=True)
            new += 1
        except HttpError as e:
            # TheHive rejects a repeated type/source/sourceRef
            if not (e.status == 400 and "already exist" in e.body.lower()):
                raise
    return new

if __name__ == "__main__":
    while True:
        try:
            run_once()
        except Exception as e:
            print("forwarder error:", e, flush=True)
        time.sleep(30)
