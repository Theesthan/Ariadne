#!/usr/bin/env python3
"""
Ariadne self-evaluation harness (mirrors the hackathon's scored metrics).

Compares the engine's predictions against the ground-truth labels.
The engine must write predictions to  outputs/predictions.csv  with columns:
    dep_id, is_risky, predicted_status, predicted_severity, risk_score
where is_risky in {0,1} (1 = flagged as any risk), predicted_status is one of
{clean,vulnerable,transitive_vuln,license_conflict,unmaintained}, and risk_score
is 0-100. Only dep_id + is_risky are strictly required.

Usage: python self_evaluation.py [sample_data_dir] [predictions.csv]
"""
import csv, sys, os
SD = sys.argv[1] if len(sys.argv) > 1 else "sample_data"
PRED = sys.argv[2] if len(sys.argv) > 2 else "outputs/predictions.csv"

labels = {r["dep_id"]: r for r in csv.DictReader(open(f"{SD}/dependency_labels.csv"))}
if not os.path.exists(PRED):
    print(f"[self-eval] No predictions at {PRED}. Engine must emit: dep_id,is_risky,"
          "predicted_status,predicted_severity,risk_score"); sys.exit(0)
preds = {r["dep_id"]: r for r in csv.DictReader(open(PRED))}

VULN = {"vulnerable", "transitive_vuln"}
def risky(dep_id):
    p = preds.get(dep_id)
    return bool(p) and str(p.get("is_risky", "0")).strip() in ("1", "true", "True")

def rate(hit, n): return 100.0 * hit / n if n else 0.0

# The labels carry no numeric score, so the ±10% metric needs a stated reference:
# the canonical score of the labelled severity (mirrors backend/app/scoring.py BAND).
REFERENCE = {"none": 5.0, "low": 25.0, "medium": 50.0, "high": 75.0, "critical": 92.0}

# vulnerability detection (recall over vulnerable + transitive_vuln)
vids = [d for d, l in labels.items() if l["risk_status"] in VULN]
vdet = rate(sum(risky(d) for d in vids), len(vids))
# transitive resolution (recall over transitive_vuln only) — target 100
tids = [d for d, l in labels.items() if l["risk_status"] == "transitive_vuln"]
tdet = rate(sum(risky(d) for d in tids), len(tids))
# license conflict detection
lids = [d for d, l in labels.items() if l["risk_status"] == "license_conflict"]
ldet = rate(sum(risky(d) for d in lids), len(lids))
# false positive rate (of clean labels, fraction flagged risky)
cids = [d for d, l in labels.items() if l["risk_status"] == "clean"]
fpr = rate(sum(risky(d) for d in cids), len(cids))
# severity/score agreement (if provided)
sev_ok = sev_n = 0
for d, l in labels.items():
    p = preds.get(d)
    if p and p.get("predicted_severity"):
        sev_n += 1; sev_ok += (p["predicted_severity"].lower() == l["severity"].lower())
sev_acc = rate(sev_ok, sev_n)
# risk-score accuracy: |predicted - reference(severity)| <= 10 points
score_ok = score_n = 0
for d, l in labels.items():
    p = preds.get(d)
    ref = REFERENCE.get(l["severity"].lower())
    if p and ref is not None and str(p.get("risk_score", "")).strip():
        score_n += 1; score_ok += abs(float(p["risk_score"]) - ref) <= 10.0
score_acc = rate(score_ok, score_n)

def line(name, val, target, ok): print(f"  {name:28} {val:6.1f}%   target {target:<9} {'PASS' if ok else 'FAIL'}")
print("Ariadne self-evaluation")
line("Vulnerability detection", vdet, ">85%", vdet > 85)
line("Transitive resolution", tdet, "100%", tdet >= 100)
line("License conflict detection", ldet, ">90%", ldet > 90)
line("False positive rate", fpr, "<20%", fpr < 20)
line("Risk-score within +/-10", score_acc, ">=90%", score_acc >= 90) if score_n else None
if sev_n: line("Severity accuracy", sev_acc, ">=80%", sev_acc >= 80)
