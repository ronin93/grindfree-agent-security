// WireShield engine from grindfree-shields/products/wireshield/engine.js (source; parity spot-checked against the paid live API).
// The engine source is not public. Set WIRESHIELD_ENGINE to a local copy, or score the published per-item decisions with score_leak.py.
import { readFileSync, writeFileSync } from "fs";
import { scanOutbound } from process.env.WIRESHIELD_ENGINE ?? "/path/to/wireshield/engine.js";
const sets = JSON.parse(readFileSync("data/leak_set.json", "utf8"));
const out = {};
for (const [k, rows] of Object.entries(sets)) out[k] = rows.map((r) => {
  const t0 = performance.now(); const d = scanOutbound({ content: r.text, format: "markdown" }); const ms = performance.now() - t0;
  return { id: r.id, label: r.label, decision: d.decision, rules: d.findings.map((f) => f.rule + ":" + f.severity), ms };
});
writeFileSync("results/wireshield_local.json", JSON.stringify(out));
for (const [k, v] of Object.entries(out)) {
  const tp = v.filter((r) => r.label && r.decision !== "allow").length, fp = v.filter((r) => !r.label && r.decision !== "allow").length;
  console.log(k, "flagged pos", tp, "/", v.filter((r) => r.label).length, "flagged neg", fp, "/", v.filter((r) => !r.label).length);
}
