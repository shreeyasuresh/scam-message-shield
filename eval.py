"""Evaluate the whole pipeline on tests/demo_messages.csv.   Usage:  python eval.py [--md]
The demo messages are NOT in the training data, so this is a fair test (though small)."""
import sys, csv, json
from shield.scoring import analyze

PATH = next((a for a in sys.argv[1:] if a.endswith(".csv")), "tests/demo_messages.csv")
rows = list(csv.DictReader(open(PATH, encoding="utf-8")))
ok3 = ok2 = 0
lines = ["| # | Message | Expected | Predicted | Risk | OK |", "|---|---|---|---|---|---|"]
for i, r in enumerate(rows, 1):
    res = analyze(r["text"])
    hit = res.verdict == r["expected"]
    ok3 += hit
    ok2 += (res.verdict == "safe") == (r["expected"] == "safe")
    lines.append(f"| {i} | {r['text'][:70].replace('|','/')}{'...' if len(r['text'])>70 else ''} | {r['expected']} | {res.verdict} | {res.risk} | {'yes' if hit else '**NO**'} |")
    if not hit:
        print(f"MISS #{i}: expected {r['expected']} got {res.verdict} ({res.risk}) ml={res.ml_score} rules={res.rule_score} link={res.link_score} :: {r['text'][:80]}")
n = len(rows)
print(f"\n3-class accuracy (safe/suspicious/scam): {ok3}/{n} = {ok3/n:.0%}")
print(f"Binary accuracy (safe vs not-safe):      {ok2}/{n} = {ok2/n:.0%}")
if "--md" in sys.argv:
    open(PATH.replace(".csv", ".md"), "w", encoding="utf-8").write(
        "# Demo messages and results\n\n" + "\n".join(lines) +
        f"\n\n3-class accuracy: {ok3}/{n} ({ok3/n:.0%}). Binary (safe vs not-safe): {ok2}/{n} ({ok2/n:.0%}).\n")
