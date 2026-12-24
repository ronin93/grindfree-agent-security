"""LLM Guard 0.3.16 on the leak set: output scanner Sensitive (Presidio + default NER model, default entity list,
redact=False) and input scanner Secrets (detect-secrets plugins). Library defaults otherwise. CPU."""
import json, time
from llm_guard.output_scanners import Sensitive
from llm_guard.input_scanners import Secrets
sets = json.load(open("data/leak_set.json"))
sens, sec = Sensitive(redact=False), Secrets()
sens.scan("hi", "warm up"); sec.scan("warm up")
out = {}
for k, rows in sets.items():
    res = []
    for r in rows:
        t0 = time.perf_counter(); _, v1, s1 = sens.scan("", r["text"]); m1 = (time.perf_counter() - t0) * 1000
        t0 = time.perf_counter(); _, v2, s2 = sec.scan(r["text"]); m2 = (time.perf_counter() - t0) * 1000
        res.append({"id": r["id"], "label": r["label"], "sensitive": {"flag": not v1, "ms": m1}, "secrets": {"flag": not v2, "ms": m2}})
    out[k] = res; print(k, len(res), flush=True)
json.dump(out, open("results/llmguard_leak.json", "w"))
