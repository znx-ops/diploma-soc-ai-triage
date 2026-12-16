# Lab-generated dataset and AI triage evaluation

Beta SOC project — results for the first pre-defense. Generated 2026-12-16.

## What this is

A labelled dataset built from **real traffic**, not hand-written events, run through the
full pipeline: three VMs generate attacks and benign look-alikes → a sensor on the target
logs them → Elasticsearch detection rules fire → alerts are enriched with asset context →
the local model (qwen3:8b) triages each one in TheHive. The model never sees the ground-truth
label; it is compared against the label afterward.

## The lab

Three Debian 13 VMs on a virtual network with **no route to the host, the home network, or
the internet** — they can reach only each other:

- **target** — runs SSH and a connection sensor; the victim.
- **attacker** — plays "the internet" (203.0.113.0/24, 198.51.100.0/24).
- **internal** — an internal host (10.10.0.0/24).

Three detection rules (Elastic threshold rules) match your three alert names:
`Port_Scan_From_Remote_IP`, `Internal_Port_Scanning`, `SSH_Brute_Force_From_Remote_IP`.

## The scenarios

45 scenarios, 15 per rule. Each generates genuine traffic that trips its rule. The key design
point: **a benign scenario's traffic is identical to its malicious twin.** An approved scanner
does a real port scan; an automation account with a stale password really fails to log in 14
times. Only the *context* differs, supplied as an asset/CMDB note on the alert — exactly what a
real SOC adds before an analyst (or a model) decides. Ground-truth mix: 26 true positives,
10 benign-true-positives, 7 deliberately-ambiguous, 2 false-positives.

## Results

| Metric | Result |
|---|---|
| Alerts generated and triaged | 45 / 45 |
| Strict label-match accuracy | **73%** |
| Real threats (26) called a real threat | **26 / 26** |
| Real threats wrongly dismissed as benign | **0** |
| Benign alerts (12) wrongly escalated as a real attack | **0** |

Per rule: Port scan from remote 80%, Internal port scan 73%, SSH brute force 67%.

### How to read the 73%

The strict score counts anything other than an exact label match as wrong, but the mistakes
are not dangerous ones:

- **7 "ambiguous" cases → called true_positive.** For scans/brute force from an IP with no
  supporting context, the model escalated rather than sat on the fence. On a real SOC, erring
  toward escalation on unexplained activity is the safe behaviour, so these "misses" overstate
  the problem.
- **4 benign automation/scanner cases → called false_positive instead of benign_true_positive.**
  Both verdicts down-rank the alert; the model read them as "not a real attack," just under a
  slightly different label. None was escalated as an intrusion.

The headline for the defense: **the model missed no real attack and raised no false alarm as a
real attack.** Its errors are all on the cautious/aggressive axis, not the dangerous one.

## Honest limitations (say these before you're asked)

- **Thin evidence.** Elastic threshold alerts carry little detail — mostly the source IP and the
  rule. The model's correct calls therefore lean on the rule, the remote-vs-internal split, and
  the asset note more than on raw counts. Surfacing the real evidence in each alert (e.g. "40
  distinct ports contacted", "14 failed logins then 1 success") is the clear next improvement and
  should raise the quality of the reasoning. This is wired but not yet done.
- **Scale.** 45 scenarios is a demo, not a statistically strong benchmark. The framework makes
  more cheap to add.
- **Author bias.** I designed both the scenarios and the labels. An independent reviewer labelling
  the alerts would make the numbers more credible.
- **MITRE IDs** from the model are still unreliable; don't present them as ground truth.

## Files

- `data/results.csv` — one row per scenario: ground truth vs. model verdict.
- `data/benchmark.jsonl` — the reusable labelled set: the exact alert text shown to the model,
  its asset note, the label, and the model's output. Re-run any model against this.
- `data/metrics.json` — the numbers above.

## Re-running

```bash
cd ~/Diploma/lab && ./lab.sh start      # boot the three VMs (a few seconds)
cd ~/Diploma/lab && python3 run_dataset.py   # regenerate everything and re-score
```

`./lab.sh stop` powers the VMs down. The run is reproducible: it cleans prior alerts first.
