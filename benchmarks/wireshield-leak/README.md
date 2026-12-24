# WireShield leak / exfiltration benchmark harness (Dec 8, 2026)

Results and method: [docs/wireshield-benchmark.md](../../docs/wireshield-benchmark.md).

```bash
python3 build_leak_set.py                 # rebuilds data/leak_set.json (needs internet for Hugging Face)
python3 run_llmguard_leak.py              # LLM Guard 0.3.16 -> results/llmguard_leak.json
WIRESHIELD_ENGINE=/path/to/engine.js node run_wireshield.mjs   # only if you have the WireShield engine source
python3 score_leak.py                     # recomputes the tables from results/*.json
```

`results/wireshield_local.json` and `results/llmguard_leak.json` are the per-item outputs recorded on Dec 8, 2026 (ids, labels, decisions; no text), so `score_leak.py` reproduces the published numbers without re-running either system.
