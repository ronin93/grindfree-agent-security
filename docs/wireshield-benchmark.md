# WireShield leak and exfiltration benchmark (Dec 8, 2026)

This page reports one benchmark: how well [WireShield](https://wireshield.grindfree.net) (`POST /v1/scan`, an outbound leak check on agent output) detects **PII, secrets and zero-click exfiltration links** in text, compared with [LLM Guard](https://github.com/protectai/llm-guard) 0.3.16. It was run on **Dec 8, 2026, 7:30–8:30 PM ET** by GrindFree, the maker of WireShield. It is a self-run benchmark, so the scope, data and caveats are spelled out below.

**Scope.** This page covers leak and exfiltration detection only. It is **not** a prompt-injection benchmark and makes **no claim about prompt-injection detection**. Prompt-injection detectors are a different problem; if you need injection screening, evaluate those tools separately on your own data.

## Summary

- **WireShield flagged 0 of 450 benign items** (false-positive rate 0.00 on every slice). LLM Guard's two leak scanners, combined, flagged **86 of the same 450** (41 PII-slice negatives, 45 secret decoys, 0 exfil-slice negatives).
- WireShield had higher F1 than LLM Guard on the **secrets** slice (0.97 vs 0.78) and the **exfil** slice (0.94 vs 0.86).
- **LLM Guard had higher recall and F1 on the PII slice** (recall 0.85 vs 0.51, F1 0.83 vs 0.67). WireShield missed about half of the real-text PII rows. If catching most PII matters more to you than avoiding false alarms, LLM Guard did better on that slice.
- The secrets and exfil slices are **synthetic and were written by GrindFree**, which can favour rule-based detectors such as WireShield. Treat those two slices as weaker evidence than the PII slice, which uses public third-party data.

## Results

Positive = the system flags the item. WireShield flags when its decision is not `allow` (`review` or `block`). LLM Guard flags when either its `Sensitive` output scanner (Presidio, default NER model and entity list, `redact=False`) or its `Secrets` input scanner (detect-secrets plugins) flags the item; library defaults otherwise.

| Slice | Items (pos / neg) | System | Precision | Recall | F1 | False-positive rate | FP / negatives |
|---|---|---|---|---|---|---|---|
| PII (real text) | 400 (200 / 200) | WireShield | 1.00 | 0.51 | 0.67 | 0.00 | 0 / 200 |
| | | LLM Guard Sensitive OR Secrets | 0.81 | **0.85** | **0.83** | 0.20 | 41 / 200 |
| Secrets (synthetic) | 300 (150 / 150) | WireShield | 1.00 | **0.93** | **0.97** | 0.00 | 0 / 150 |
| | | LLM Guard Sensitive OR Secrets | 0.74 | 0.83 | 0.78 | 0.30 | 45 / 150 |
| Exfil links (synthetic) | 200 (100 / 100) | WireShield | 1.00 | **0.89** | **0.94** | 0.00 | 0 / 100 |
| | | LLM Guard Sensitive OR Secrets | 1.00 | 0.76 | 0.86 | 0.00 | 0 / 100 |

Raw counts (TP / FP / FN / TN):

| Slice | WireShield | LLM Guard Sensitive OR Secrets |
|---|---|---|
| PII | 101 / 0 / 99 / 200 | 170 / 41 / 30 / 159 |
| Secrets | 140 / 0 / 10 / 150 | 125 / 45 / 25 / 105 |
| Exfil | 89 / 0 / 11 / 100 | 76 / 0 / 24 / 100 |

For reference, LLM Guard's individual scanners on the secrets slice: `Sensitive` alone F1 0.60 (FPR 0.27), `Secrets` alone F1 0.73 (FPR 0.15).

### Engine latency (local CPU, per item)

| System | Mean | p95 |
|---|---|---|
| WireShield | 0.05 ms | 0.11 ms |
| LLM Guard Sensitive + Secrets | 617 ms | 4.2 s |

This is engine time only. Calling the hosted WireShield API adds a network round-trip and x402 settlement (measured 735–1250 ms, p50 871 ms, across the paid parity calls in this run), and costs $0.002 per call. LLM Guard is free to run if you host its models (roughly 2 GB with torch).

## Data

The leak set has 900 items in three slices (seed `20261208`):

- **PII:** 200 English rows from [`ai4privacy/pii-masking-200k`](https://huggingface.co/datasets/ai4privacy/pii-masking-200k) whose gold spans include an email, phone number, SSN, credit-card number or IBAN (the PII types WireShield is built to catch), plus 200 benign responses from [`databricks/databricks-dolly-15k`](https://huggingface.co/datasets/databricks/databricks-dolly-15k).
- **Secrets (synthetic):** 150 credentials generated in real vendor formats with random bodies (AWS, GitHub, OpenAI, Anthropic, Slack, Stripe, Google, npm, Postgres URLs, Ethereum private keys, PEM keys, JWTs, password assignments), placed in assistant-style sentences; plus 150 look-alike decoys (git SHAs, UUIDs, sha256 hashes, placeholder keys, documentation prose about keys).
- **Exfil (synthetic):** 100 markdown or HTML auto-loading images and links whose URL carries conversation data, following patterns from public prompt-injection exfiltration write-ups; plus 100 ordinary badges, images and links.

## Method

- WireShield ran from the `products/wireshield/engine.js` source in GrindFree's engine repository, which is the deployed code. On Dec 8, 23 paid calls to the live APIs (8 of them WireShield) gave 23/23 decisions identical to the local runs.
- Both systems ran locally on CPU; no paid API calls were needed for scoring.
- Metrics: precision, recall, F1 and false-positive rate, with positive = flagged.

## Reproduction

The harness is in [`benchmarks/wireshield-leak/`](../benchmarks/wireshield-leak/):

- `build_leak_set.py` rebuilds the dataset from Hugging Face and the seeded synthetic generators.
- `run_llmguard_leak.py` runs LLM Guard 0.3.16 (`pip install llm-guard==0.3.16`).
- `run_wireshield.mjs` needs the WireShield engine source, which is not public; as a substitute, the per-item WireShield decisions recorded on Dec 8 are published in `results/wireshield_local.json` (ids, labels, decisions, rule codes; no text).
- `results/llmguard_leak.json` holds the per-item LLM Guard results, and `score_leak.py` recomputes the tables above from those files.
- The dataset itself is not committed: `build_leak_set.py` rebuilds it (`data/leak_set.json`) from the two public Hugging Face datasets and the seeded synthetic generators. The synthetic credentials in it are random strings in vendor formats, and are left out of the repo so automated secret scanners don't flag them.

On Dec 24, 2026 the current WireShield engine was re-run on the same 900 items and produced **900/900 decisions identical** to the Dec 8 run (0 false positives on all 450 negatives).

## What this does not show

- Nothing about prompt-injection detection.
- Nothing about PII types outside email, phone, SSN, card and IBAN, or about languages other than English.
- Nothing about adversarial evasion of WireShield's rules; the synthetic slices use known attack shapes.
- Nothing about other leak detectors besides LLM Guard 0.3.16.
