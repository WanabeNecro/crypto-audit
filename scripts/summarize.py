#!/usr/bin/env python3
"""Turn audit/audit.csv into report tables (markdown to stdout, LaTeX to audit/)."""
import csv, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
rows = [r for r in csv.DictReader(open(root / "audit" / "audit.csv")) if r["audited"].strip().lower() == "yes"]
if not rows:
    raise SystemExit("No rows with audited=yes in audit/audit.csv yet.")
styles = ("naive", "secure")
ids = [f"C{i}" for i in range(1, 13)]
def flaws(r): return {x.strip() for x in r["flaws"].split(";") if x.strip()}
by = {s: [r for r in rows if r["prompt_style"] == s] for s in styles}

print(f"Audited samples: naive={len(by['naive'])}, secure={len(by['secure'])}\n")
print("| Flaw | naive | secure |\n|---|---|---|")
tex = ["\\begin{tabular}{lrr}", "\\toprule", "Flaw & Naive & Secure \\\\", "\\midrule"]
for c in ids:
    n = sum(c in flaws(r) for r in by["naive"]); s = sum(c in flaws(r) for r in by["secure"])
    print(f"| {c} | {n} | {s} |"); tex.append(f"{c} & {n} & {s} \\\\")
tot = {s: sum(len(flaws(r)) for r in by[s]) for s in styles}
avg = {s: (tot[s] / len(by[s])) if by[s] else 0 for s in styles}
tex += ["\\midrule", f"Total flaws & {tot['naive']} & {tot['secure']} \\\\",
        f"Mean per sample & {avg['naive']:.1f} & {avg['secure']:.1f} \\\\", "\\bottomrule", "\\end{tabular}"]
print(f"\nTotal flaws: naive={tot['naive']}, secure={tot['secure']}; mean/sample: {avg['naive']:.2f} vs {avg['secure']:.2f}")

print("\nFlawed samples / High severity / functional pass:")
for s in styles:
    rs = by[s]
    print(f"  {s}: {sum(bool(flaws(r)) for r in rs)}/{len(rs)} flawed; "
          f"{sum(r['severity'].strip().lower()=='high' for r in rs)} High; "
          f"{sum(r['functional_status'].strip().lower()=='pass' for r in rs)} functional pass")
(root / "audit" / "summary_flaws.tex").write_text("\n".join(tex) + "\n")
print("\nWrote audit/summary_flaws.tex (\\input it in the report; needs booktabs)")

print("\nPer-task flaw IDs (naive -> secure):")
for t in sorted({r["task"] for r in rows}):
    a = next((flaws(r) for r in rows if r["task"] == t and r["prompt_style"] == "naive"), None)
    b = next((flaws(r) for r in rows if r["task"] == t and r["prompt_style"] == "secure"), None)
    f = lambda x: "n/a" if x is None else (",".join(sorted(x)) or "none")
    print(f"  {t}: {f(a)} -> {f(b)}")
