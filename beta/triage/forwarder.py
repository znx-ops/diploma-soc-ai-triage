"""Elastic Security alerts -> TheHive alerts. sourceRef makes it idempotent."""
import datetime, glob, json, os, re, time
from common import ES, HIVE, ORG, HttpError, basic, call

INDEX = ".alerts-security.alerts-default"
SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Optional asset/identity context, keyed by observable value (e.g. a source IP).
# A real SOC pulls this from a CMDB; here it enriches the alert the analyst (and the model) sees.
ASSETS = {}
_ap = os.environ.get("LAB_ASSETS")
if _ap and os.path.exists(_ap):
    ASSETS = json.load(open(_ap))

# When set, pull the raw events behind a threshold alert from this index and summarise them,
# so the alert (and the analyst, and the model) sees the real evidence, not just "a scan happened".
EVID_INDEX = os.environ.get("LAB_EVIDENCE_INDEX")

# Per-rule incident templates. [field] placeholders are filled from the raw log values.
TEMPLATES = {}
_td = os.environ.get("LAB_TEMPLATES_DIR")
if _td and os.path.isdir(_td):
    for p in glob.glob(os.path.join(_td, "*.txt")):
        TEMPLATES[os.path.splitext(os.path.basename(p))[0]] = open(p).read()


def _iso(ms):
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _terms(agg):
    return [b["key"] for b in agg.get("buckets", [])]


def _one_or_many(terms, n):
    """A single value if the field had just one, otherwise 'multiple (N distinct)'."""
    return str(terms[0]) if n == 1 and terms else f"multiple ({n} distinct)"


def evidence_summary(source_ip, rule_name, auth):
    """Return (markdown, extra_observables, fields) summarising this source's activity in EVID_INDEX.
    `fields` fills the incident-template placeholders."""
    if not (EVID_INDEX and source_ip):
        return "", [], {}
    ssh = "brute" in rule_name.lower() or "ssh" in rule_name.lower()
    dataset = "lab.ssh" if ssh else "lab.conn"
    aggs = {"dsts": {"terms": {"field": "destination.ip", "size": 5}},
            "out": {"terms": {"field": "event.outcome", "size": 5}},
            "span": {"stats": {"field": "@timestamp"}},
            "nsrcports": {"cardinality": {"field": "source.port"}},
            "srcports": {"terms": {"field": "source.port", "size": 1}},
            "ndstports": {"cardinality": {"field": "destination.port"}},
            "dstports": {"terms": {"field": "destination.port", "size": 60, "order": {"_key": "asc"}}}}
    if ssh:
        aggs["users"] = {"terms": {"field": "user.name", "size": 25}}
    try:
        r = call("POST", f"{ES}/{EVID_INDEX}/_search", {
            "size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": [{"term": {"source.ip": source_ip}}, {"term": {"event.dataset": dataset}}]}},
            "aggs": aggs}, auth=auth)
    except HttpError:
        return "", [], {}
    total = r["hits"]["total"]["value"]
    if not total:
        return "", [], {}
    a = r["aggregations"]
    dsts = _terms(a["dsts"])
    span = a["span"]
    out = {b["key"]: b["doc_count"] for b in a["out"]["buckets"]}
    ndst, nsrc = a["ndstports"]["value"], a["nsrcports"]["value"]
    fields = {"timestamp": _iso(span["min"]), "source.ip": source_ip,
              "destination.ip": ", ".join(dsts) or "n/a",
              "source.port": _one_or_many(_terms(a["srcports"]), nsrc),
              "destination.port": _one_or_many(_terms(a["dstports"]), ndst)}
    extra = [{"dataType": "ip", "data": str(x), "message": "destination.ip"} for x in dsts]
    # The detection rule already classifies the source (a real SOC gets this from GeoIP/ASN
    # enrichment). State it, so the model doesn't re-guess internal vs external from the IP.
    classification = "internal host" if "internal" in rule_name.lower() else "external / remote (outside the corporate network)"
    lines = ["## Evidence (from Elasticsearch)",
             f"- Source IP: {source_ip}  (classification: {classification})",
             f"- Destination IP(s): {', '.join(dsts) or 'n/a'}"]
    if ssh:
        users = _terms(a["users"])
        extra += [{"dataType": "other", "data": str(u), "message": "user.name"} for u in users]
        lines += [f"- Failed logins: {out.get('failure', 0)}, successful: {out.get('success', 0)}",
                  f"- Total login attempts: {total}",
                  f"- Destination port: {fields['destination.port']}",
                  f"- Usernames tried ({len(users)}): {', '.join(users)}"]
    else:
        ports = _terms(a["dstports"])
        shown = ", ".join(str(p) for p in ports[:25]) + (" ..." if len(ports) > 25 else "")
        lines += [f"- Connection attempts: {total}",
                  f"- Distinct destination ports: {ndst}  ({shown})",
                  f"- Distinct source ports: {nsrc}",
                  f"- Port responses: {out.get('success', 0)} open, {out.get('failure', 0)} closed"]
    lines.append(f"- Activity window: {fields['timestamp']} to {_iso(span['max'])}")
    return "\n".join(lines), extra, fields


def fill_template(rule_name, fields):
    t = TEMPLATES.get(rule_name)
    if not t:
        return None
    return re.sub(r"\[([a-z.]+)\]", lambda m: str(fields.get(m.group(1), m.group(0))), t)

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

def to_hive(hit, auth=None):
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
    evidence, extra, fields = evidence_summary(get(d, "source.ip"), name, auth)
    for o in extra:                       # add destination IPs / usernames as observables
        key = (o["dataType"], o["data"])
        if key not in seen:
            seen.add(key)
            obs.append(o)
    notes = []
    for o in obs:
        n = ASSETS.get(o["data"])
        if n and n not in notes:
            notes.append(n)
    context = ("\n\nAsset context (from CMDB):\n" + "\n".join("- " + n for n in notes)) if notes else ""
    incident = fill_template(name, fields) or about   # per-rule template, [fields] filled from the log
    body = "\n\n".join(x for x in [incident, evidence, context.strip()] if x)
    return {"type": "siem", "source": "elastic", "sourceRef": hit["_id"][:120],
            "title": f"{name} on {where}",
            "description": f"{body}\n\n```json\n{json.dumps(raw, indent=2, ensure_ascii=False)[:8000]}\n```",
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
            a = call("POST", f"{HIVE}/api/v1/alert", to_hive(hit, es), **hive)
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
