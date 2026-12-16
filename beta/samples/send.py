"""Index synthetic demo events into Elasticsearch. expected = our own label, never sent to the model."""
import datetime, json, os, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "triage"))
from common import ES, basic, call

for line in (pathlib.Path(__file__).parent / "events.jsonl").read_text().splitlines():
    e = json.loads(line)
    expected = e.pop("expected")
    e["@timestamp"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    call("POST", f"{ES}/soc-demo-logs/_doc?refresh=true", e, auth=basic("elastic", os.environ["ELASTIC_PASSWORD"]))
    print("sent", e["event.action"], e["host.name"], "| expected:", expected)
