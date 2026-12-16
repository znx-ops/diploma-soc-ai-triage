"""Elasticsearch/Kibana side of the lab: the lab-logs index and the three detection rules.
Safe to re-run. Reuses the beta's HTTP helpers and credentials."""
import os, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "beta" / "triage"))
from common import ES, KIBANA, HttpError, basic, call  # noqa: E402

AUTH = basic("elastic", os.environ["ELASTIC_PASSWORD"])
XSRF = {"kbn-xsrf": "lab"}


def tolerate(fn, *words):
    try:
        return fn()
    except HttpError as e:
        if any(w in e.body.lower() for w in words):
            return None
        raise


def make_index(fresh=False):
    if fresh:
        tolerate(lambda: call("DELETE", f"{ES}/lab-logs", auth=AUTH), "no_such_index", "not_found", "404")
    tolerate(lambda: call("PUT", f"{ES}/lab-logs", {
        "settings": {"number_of_replicas": 0, "number_of_shards": 1},
        "mappings": {
            "dynamic_templates": [{"strings": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}],
            "properties": {
                "@timestamp": {"type": "date"},
                "source": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}}},
                "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}}},
                "user": {"properties": {"name": {"type": "keyword"}, "known": {"type": "boolean"}}},
            }}}, auth=AUTH), "already_exists", "resource_already_exists")


RULES = [
    ("lab-port-scan-remote", "Port_Scan_From_Remote_IP",
     "A single external (non-internal) source address attempted connections to many distinct ports on a host.",
     "medium", 47, 'event.dataset:"lab.conn" and not source.ip:"10.10.0.0/24" and not source.ip:"100.64.0.10"',
     {"field": ["source.ip"], "value": 1, "cardinality": [{"field": "destination.port", "value": 20}]}),
    ("lab-internal-port-scan", "Internal_Port_Scanning",
     "A single internal source address attempted connections to many distinct ports on another internal host.",
     "medium", 47, 'event.dataset:"lab.conn" and source.ip:"10.10.0.0/24"',
     {"field": ["source.ip"], "value": 1, "cardinality": [{"field": "destination.port", "value": 20}]}),
    ("lab-ssh-bruteforce-remote", "SSH_Brute_Force_From_Remote_IP",
     "Many failed SSH password logins from a single external source address.",
     "high", 73, 'event.dataset:"lab.ssh" and event.outcome:"failure" and not source.ip:"10.10.0.0/24"',
     {"field": ["source.ip"], "value": 10}),
]


def make_rules():
    call("GET", f"{KIBANA}/api/detection_engine/rules/_find", auth=AUTH, headers=XSRF)  # readiness
    for rid, name, about, sev, risk, query, threshold in RULES:
        body = {"rule_id": rid, "name": name, "description": about, "severity": sev, "risk_score": risk,
                "type": "threshold", "language": "kuery", "query": query, "index": ["lab-logs"],
                "threshold": threshold, "interval": "1m", "from": "now-3660s", "to": "now", "enabled": True}
        try:
            call("POST", f"{KIBANA}/api/detection_engine/rules", body, auth=AUTH, headers=XSRF)
        except HttpError as e:
            if "already exists" not in e.body.lower():
                raise
            call("PUT", f"{KIBANA}/api/detection_engine/rules", body, auth=AUTH, headers=XSRF)
    print("lab-logs index and", len(RULES), "detection rules ready")


if __name__ == "__main__":
    make_index(fresh="--fresh" in sys.argv)
    make_rules()
