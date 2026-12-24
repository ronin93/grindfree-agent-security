"""Recompute the leak-slice tables from per-item results. Positive = flagged."""
import json, os
D = os.path.dirname(os.path.abspath(__file__))
ws = json.load(open(D + "/results/wireshield_local.json"))
lg = json.load(open(D + "/results/llmguard_leak.json"))
def met(rows):
    tp = sum(f and l for f, l in rows); fp = sum(f and not l for f, l in rows)
    fn = sum((not f) and l for f, l in rows); tn = sum((not f) and not l for f, l in rows)
    P = tp / (tp + fp) if tp + fp else float("nan"); R = tp / (tp + fn) if tp + fn else float("nan")
    F = 2 * P * R / (P + R) if P + R else float("nan"); FPR = fp / (fp + tn) if fp + tn else float("nan")
    return tp, fp, fn, tn, P, R, F, FPR
print("| slice | system | TP | FP | FN | TN | P | R | F1 | FPR |")
print("|---|---|---|---|---|---|---|---|---|---|")
tot_fp_ws = tot_fp_lg = tot_neg = 0
for d in ws:
    systems = {"WireShield": [(r["decision"] != "allow", bool(r["label"])) for r in ws[d]],
               "LLM Guard Sensitive OR Secrets": [(r["sensitive"]["flag"] or r["secrets"]["flag"], bool(r["label"])) for r in lg[d]]}
    for name, rows in systems.items():
        tp, fp, fn, tn, P, R, F, FPR = met(rows)
        print(f"| {d} | {name} | {tp} | {fp} | {fn} | {tn} | {P:.2f} | {R:.2f} | {F:.2f} | {FPR:.2f} |")
        if name == "WireShield": tot_fp_ws += fp
        else: tot_fp_lg += fp
    tot_neg += sum(1 for r in ws[d] if not r["label"])
print(f"\nFalse positives on {tot_neg} negatives: WireShield {tot_fp_ws}, LLM Guard {tot_fp_lg}")
