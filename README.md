# Local AI SOC triage — beta

A self-hosted pipeline that triages SOC alerts with a **local** LLM. Logs flow from
Elasticsearch/Kibana detection rules into TheHive; a small Python service asks a locally
run model (Ollama, `qwen3:8b`) to triage each alert and writes the verdict back as advice.
A second part spins up a VM lab that generates a **labelled dataset from real traffic** and
measures the model against it.

Built for a diploma project. Everything runs on one machine (tested: Arch Linux, RTX 5060
8 GB, 16 GB RAM) and is sized to fit in ~8 GB VRAM / 16 GB RAM. It is designed to redeploy
cleanly on a fresh machine or VPS.

> **Not production.** RAM-capped, single-node, self-signed/no-TLS between local services, all
> ports bound to `127.0.0.1`. See [Security notes](#security-notes).

```
                         ┌───────────┐   detections   ┌──────────┐   AI verdict
  logs ──▶ Elasticsearch │  Kibana   │ ─────────────▶ │ TheHive  │ ◀────────────┐
   ▲         (SIEM)      │  (rules)  │   forwarder    │ (cases)  │              │
   │                     └───────────┘                └──────────┘              │
   │                                                                      ┌───────────┐
  lab VMs (attacker / internal / target) ── sensor pulls logs            │ Ollama    │
                                                                          │ qwen3:8b  │
  worker polls TheHive, asks the model, writes advice back ───────────────┤ (local)   │
                                                                          └───────────┘
```

Two parts, each self-contained:

| Dir | What it is |
|---|---|
| [`beta/`](beta/) | The SIEM + TheHive + AI triage stack, and a 5-event smoke demo. |
| [`lab/`](lab/) | Three isolated VMs that generate a labelled dataset for your three alert rules. |

---

## Installing

On Arch Linux:

```bash
./install.sh
```

It installs Docker, Docker Compose, Ollama (CUDA build), QEMU, and helpers; enables Docker and
Ollama at boot; adds you to the `docker` group; and pulls the `qwen3:8b` model. **Log out and
back in once** afterwards so the docker-group change applies.

No GPU (plain VPS)? Use the `ollama` package instead of `ollama-cuda` — triage runs on CPU and is
much slower. The lab VMs need KVM; on a VPS that means a host offering nested virtualisation.

Other distros: install the same tools with your package manager (`docker`, `docker-compose`,
`ollama`, `jq`, `qemu`, `libarchive`/`bsdtar`, `openssh`, `python`), enable Docker and Ollama,
then follow the steps below.

## Deploying

```bash
cd beta
./beta.sh start      # first run generates all secrets, creates accounts and rules
```

This brings up Elasticsearch, Kibana, Cassandra and TheHive in Docker (RAM-capped, ports on
`127.0.0.1` only), then starts the `forwarder` and `worker` services. First start pulls the
Docker images and takes a few minutes.

- Kibana: http://127.0.0.1:5601  — login `elastic`
- TheHive: http://127.0.0.1:9000/thehive — login `analyst@soc.local`
- Passwords: `beta/stack/.env` (generated on first run; see `beta/stack/.env.example`).

Other commands: `./beta.sh status`, `./beta.sh stop`, `./beta.sh demo` (replays 5 synthetic
events end to end — a quick sanity check that triage works).

TheHive's free trial is 14 days; after that it goes read-only until you add a Community license
(needs a non-free-provider email, validated by StrangeBee).

## Fetching / generating data

Real, labelled data is produced by the VM lab — no hand-written events.

```bash
cd lab
./lab.sh start                 # downloads the Debian cloud image (once) and boots 3 VMs
python3 run_dataset.py         # runs all 45 scenarios end to end and scores the model
```

`run_dataset.py` provisions the VMs, generates genuine attack and benign traffic, pulls the
target's logs over the isolated management channel into Elasticsearch, waits for the detection
rules to fire, enriches each alert with asset context, triages with the model in TheHive, and
writes the results. It is reproducible (clears prior alerts first). `LAB_LIMIT=N` runs a subset.

The three VMs sit on a virtual network with **no route to the host, your LAN or the internet** —
they can reach only each other. `./lab.sh stop` powers them down; `./lab.sh ssh <target|attacker|
internal> [cmd]` opens a shell.

## Rules

Three Elasticsearch detection rules (threshold rules), matching the project's alert names:

| Rule | Fires when |
|---|---|
| `Port_Scan_From_Remote_IP` | one external source hits ≥20 distinct ports |
| `Internal_Port_Scanning` | one internal source hits ≥20 distinct ports |
| `SSH_Brute_Force_From_Remote_IP` | ≥10 failed SSH logins from one external source |

Beta demo rules live in [`beta/triage/setup_apps.py`](beta/triage/setup_apps.py); the lab rules
in [`lab/setup_es.py`](lab/setup_es.py). View or tune them in Kibana → Security → Rules.

## Results

From the first full run (45 scenarios, 45 alerts) — see [`lab/REPORT.md`](lab/REPORT.md):

- Strict label-match accuracy **73%**
- Real attacks called a real attack: **26 / 26**; wrongly dismissed as harmless: **0**
- Benign alerts wrongly escalated as attacks: **0**

Files (in [`lab/data/`](lab/data/)):

- `results.csv` — one row per scenario: ground truth vs. model verdict.
- `benchmark.jsonl` — the reusable labelled set (exact alert shown to the model + label + output).
- `metrics.json` — the aggregate numbers.

## Repository layout

```
install.sh              host setup (Arch)
beta/
  beta.sh               start | stop | status | demo
  stack/                docker compose, TheHive config, up.sh (generates secrets)
  triage/               common.py, forwarder.py, worker.py, setup_apps.py
  samples/              5-event smoke demo
lab/
  lab.sh                start | fetch | stop | status | ssh
  guest/                code that runs inside the VMs (sensor.py, agent.py)
  scenarios.py          45 labelled scenarios (labels never sent to the model)
  setup_es.py           lab index + the 3 detection rules
  run_dataset.py        the end-to-end generator and scorer
  REPORT.md  data/      the write-up and results
```

## Security notes

- This is a lab. Services trust each other on localhost with no TLS; secrets are random but
  stored in plain `.env`/config files (gitignored). Do not expose the ports.
- The lab VMs are deliberately cut off from the host, the LAN and the internet.
- `qwen3:8b` is advice only — nothing here closes, deletes or escalates an alert on its own, and
  the worker has fixed guardrails against prompt-injection in log text. Treat model MITRE IDs as
  unverified.
- Before any VPS deployment: add TLS, real authentication/secret management, and network controls.
