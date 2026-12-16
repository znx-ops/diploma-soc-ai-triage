# Lab-generated dataset and AI triage evaluation

Beta SOC project — results for the first pre-defense. Generated 2026-12-17.

## What this is

A labelled dataset built from **real traffic**, not hand-written events, run through the
full pipeline: three VMs generate attacks and benign look-alikes → a sensor on the target
logs them → Elasticsearch detection rules fire → each alert is enriched (asset context,
real evidence, and a filled per-rule incident template) → the local model (qwen3:8b)
triages each one in TheHive. The model never sees the ground-truth label; it is compared
against the label afterward.

## The lab

Three Debian 13 VMs on a virtual network with **no route to the host, the home network, or
the internet** — they can reach only each other:

- **target** — runs SSH and a connection sensor; the victim. Internal IP `10.10.0.10`,
  external-facing IP `100.64.0.10`.
- **attacker** — plays a remote host "on the internet." Remote source space is
  `100.64.0.0/10`.
- **internal** — an internal host on `10.10.0.0/24`.

> **Why these address ranges.** The first version used the RFC 5737 documentation ranges
> (`192.0.2.0/24`, `203.0.113.0/24`). The model *recognised them as reserved test addresses*
> and reasonably dismissed real attacks as "a scan against a test system." That is the model
> reasoning correctly, but it poisoned the dataset. The lab now uses carrier-grade NAT space
> (`100.64.0.0/10`) for the remote side, which reads as a genuine remote host. A good
> talking point: the model reasons about IP context, so a realistic lab must use realistic
> addresses.

Three detection rules (Elastic threshold rules) match your three alert names:
`Port_Scan_From_Remote_IP`, `Internal_Port_Scanning`, `SSH_Brute_Force_From_Remote_IP`.

## The scenarios

45 scenarios, 15 per rule. Each generates genuine traffic that trips its rule. The key design
point: **a benign scenario's traffic is identical to its malicious twin.** An approved scanner
does a real port scan; an automation account with a stale password really fails to log in 14
times. Only the *context* differs, supplied as an asset/CMDB note on the alert — exactly what a
real SOC adds before an analyst (or a model) decides. Ground-truth mix: 26 true positives,
10 benign-true-positives, 7 deliberately-ambiguous, 2 false-positives.

## Enrichment and tickets

Each alert is now built into a full case, not a bare line:

- **Filled incident template.** A per-rule template (`templates/<rule>.txt`) with `[timestamp]`,
  `[source.ip]`, `[destination.port]` … placeholders, filled from the raw log.
- **Evidence from Elasticsearch.** Source/destination IPs and ports, how many distinct ports
  were touched, how many times the activity occurred, the time window, and — for brute force —
  the usernames tried and whether a login finally succeeded.
- **Source classification.** Each alert states whether the source is external/remote or an
  internal host (what a real SOC gets from GeoIP/ASN enrichment), so the model does not have to
  guess internal-vs-external from the IP.
- **Richer TheHive observables.** Source and destination IPs, destination ports, and attempted
  usernames are attached as observables on the case.
- **AI triage underneath.** Verdict, severity, confidence, reasoning, and recommended actions.

One ticket per scenario is exported to `data/tickets/<id>.md`.

## Results

| Metric | Result |
|---|---|
| Alerts generated and triaged | 45 / 45 |
| **Real threats (26) wrongly dismissed as benign — "dangerous misses"** | **0** |
| **Real threats handled safely (confirmed or flagged for review)** | **26 / 26** |
| **Benign alerts (12) wrongly escalated as a real attack** | **0** |
| Strict 4-way label-match accuracy | 67% |

Per rule (strict): SSH brute force 87%, Internal port scan 67%, Port scan from remote 47%.

### How to read these numbers

The two metrics that matter for a SOC are the safety ones, and both are perfect: **no real
attack was dismissed, and no benign alert was raised as a real intrusion.** Across the enriched
runs those two results are stable.

The strict 4-way score is lower (and bounces a few points run to run, because the model is not
perfectly deterministic) because it counts anything other than an exact label match as wrong —
even when the model errs on the *safe* side:

- **5 real threats → called `insufficient_data`.** Not dismissed — flagged for analyst review.
  Operationally safe.
- **7 "ambiguous" cases → called `true_positive`.** The model escalated unexplained remote
  scans/brute force rather than sitting on the fence. On a real SOC, escalating unexplained
  activity is the safe behaviour.
- **3 benign cases → called `false_positive` instead of `benign_true_positive`.** Both verdicts
  down-rank the alert; the model read them as "not a real attack," just under a slightly
  different low-priority label.

The headline for the defense: **every error is on the cautious axis, never the dangerous one.**

## Robustness (built during this work)

- **Survives a model restart.** Under memory pressure the OS once OOM-killed the model server
  mid-run (triggered by an unrelated browser, not the pipeline). Triage now retries transient
  connection drops and fails a single alert at most instead of aborting the whole batch.
- **Memory scheduling.** The run powers the VMs down after traffic capture, so the VMs and the
  model are never both resident — this is what kept a 16 GB machine under the OOM threshold.

## Honest limitations (say these before you're asked)

- **Scale.** 45 scenarios is a demo, not a statistically strong benchmark. The framework makes
  more cheap to add.
- **Run-to-run variance.** Strict accuracy moves a few points between runs; report it as "mid-60s
  to mid-70s, with the safety metrics stable," not a single hard number.
- **Author bias.** I designed both the scenarios and the labels. An independent reviewer labelling
  the alerts would make the numbers more credible.
- **MITRE IDs** from the model are still unreliable; don't present them as ground truth.

## Files

- `data/results.csv` — one row per scenario: ground truth vs. model verdict.
- `data/benchmark.jsonl` — the reusable labelled set: the exact alert text shown to the model,
  its asset note, the label, and the model's output. Re-run any model against this.
- `data/metrics.json` — the numbers above.
- `data/tickets/<id>.md` — the 45 exported case tickets (template + evidence + AI triage).

## Re-running

```bash
cd ~/Diploma/lab && ./lab.sh start      # boot the three VMs (a few seconds)
cd ~/Diploma/lab && python3 run_dataset.py   # regenerate everything and re-score
```

`./lab.sh stop` powers the VMs down. The run is reproducible: it cleans prior alerts first.
