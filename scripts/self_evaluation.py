#!/usr/bin/env python3
"""
Ariadne self-evaluation harness (mirrors the hackathon's scored metrics).

Compares the engine's predictions against the ground-truth labels.
The engine must write predictions to  outputs/predictions.csv  with columns:
    dep_id, is_risky, predicted_status, predicted_severity, risk_score
where is_risky in {0,1} (1 = flagged as any risk), predicted_status is one of
{clean,vulnerable,transitive_vuln,license_conflict,unmaintained}, and risk_score
is 0-100.

Every metric is scored over ALL labelled rows: a missing or blank prediction is a
miss, never an excused row. Exits non-zero if any target fails, so it works as a gate.

Usage: python self_evaluation.py [sample_data_dir] [predictions.csv]
"""
import csv, sys, os

SD = sys.argv[1] if len(sys.argv) > 1 else "sample_data"
PRED = sys.argv[2] if len(sys.argv) > 2 else "outputs/predictions.csv"

with open(f"{SD}/dependency_labels.csv", encoding="utf-8") as fh:
    labels = {r["dep_id"]: r for r in csv.DictReader(fh)}
if not os.path.exists(PRED):
    print(f"[self-eval] No predictions at {PRED}. Engine must emit: dep_id,is_risky,"
          "predicted_status,predicted_severity,risk_score")
    sys.exit(1)
with open(PRED, encoding="utf-8") as fh:
    preds = {r["dep_id"]: r for r in csv.DictReader(fh)}

VULN = {"vulnerable", "transitive_vuln"}
# The labels carry no numeric score, so the +/-10 metric needs a stated reference:
# the canonical score of the labelled severity (mirrors backend/app/scoring.py BAND).
REFERENCE = {"none": 5.0, "low": 25.0, "medium": 50.0, "high": 75.0, "critical": 92.0}

def field(dep_id, key):
    return ((preds.get(dep_id) or {}).get(key) or "").strip()

def risky(dep_id):
    return field(dep_id, "is_risky") in ("1", "true", "True")

def rate(hit, n):
    return 100.0 * hit / n if n else 0.0

def recall(statuses):
    ids = [d for d, l in labels.items() if l["risk_status"] in statuses]
    return rate(sum(risky(d) for d in ids), len(ids))

def within10(dep_id, label):
    ref, raw = REFERENCE.get(label["severity"].lower()), field(dep_id, "risk_score")
    try:
        return ref is not None and abs(float(raw) - ref) <= 10.0
    except ValueError:
        return False

vdet = recall(VULN)
tdet = recall({"transitive_vuln"})
ldet = recall({"license_conflict"})
clean = [d for d, l in labels.items() if l["risk_status"] == "clean"]
fpr = rate(sum(risky(d) for d in clean), len(clean))
sev_acc = rate(sum(field(d, "predicted_severity").lower() == l["severity"].lower()
                   for d, l in labels.items()), len(labels))
score_acc = rate(sum(within10(d, l) for d, l in labels.items()), len(labels))

failed = []
def line(name, val, target, ok):
    if not ok:
        failed.append(name)
    print(f"  {name:28} {val:6.1f}%   target {target:<9} {'PASS' if ok else 'FAIL'}")

print("Ariadne self-evaluation")
line("Vulnerability detection", vdet, ">85%", vdet > 85)
line("Transitive resolution", tdet, "100%", tdet >= 100)
line("License conflict detection", ldet, ">90%", ldet > 90)
line("False positive rate", fpr, "<20%", fpr < 20)
line("Risk-score within +/-10", score_acc, ">=90%", score_acc >= 90)
line("Severity accuracy", sev_acc, ">=80%", sev_acc >= 80)
print(f"\n{'ALL TARGETS PASS' if not failed else 'FAILED: ' + ', '.join(failed)}")
sys.exit(1 if failed else 0)
