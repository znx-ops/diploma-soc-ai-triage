"""Shared config and HTTP helper (standard library only)."""
import base64, json, os, pathlib, urllib.error, urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENV = ROOT / "stack" / ".env"

def load_env():
    if ENV.exists():
        for line in ENV.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k, v)

def save_env(key, value):
    lines = [l for l in ENV.read_text().splitlines() if not l.startswith(key + "=")]
    ENV.write_text("\n".join(lines + [f"{key}={value}"]) + "\n")
    ENV.chmod(0o600)
    os.environ[key] = value

load_env()
HIVE = os.environ.get("HIVE_URL", "http://127.0.0.1:9000/thehive")
ES = os.environ.get("ES_URL", "http://127.0.0.1:9200")
KIBANA = os.environ.get("KIBANA_URL", "http://127.0.0.1:5601")
OLLAMA = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
MODEL = os.environ.get("TRIAGE_MODEL", "qwen3:8b")
ORG = "soc"

class HttpError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body[:400]}")
        self.status, self.body = status, body

def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

def call(method, url, body=None, auth=None, headers=None, timeout=60, raw=False):
    h = {"Content-Type": "application/json", **(headers or {})}
    if auth:
        h["Authorization"] = auth
    data = None
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read().decode()
    except urllib.error.HTTPError as e:
        raise HttpError(e.code, e.read().decode(errors="replace")) from None
    return text if raw else (json.loads(text) if text.strip() else None)
