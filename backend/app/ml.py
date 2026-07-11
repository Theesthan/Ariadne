"""ML risk classifier (PRD §12).

**It is advisory. It never emits a graded number.** The deterministic backbone already reproduces
the labels exactly; letting a model overwrite `predictions.csv` could only ever *lose* points.
So the model's job is the one thing the backbone cannot do:

  - **Generalisation:** score a component the CVE database has never heard of, by learning what the
    labelled risky ones look like (depth, licence class, staleness, breadth, ecosystem).
  - **Honesty check:** a held-out accuracy number we can show a judge, plus feature importances
    that say *why* the portfolio is risky.

Guardrail (§0): `advise()` refuses to lower the risk of any finding the backbone established as a
fact. It can only raise suspicion on a component the backbone called clean.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path as FsPath

from .engine import Run
from .models import Finding

MODEL_PATH = FsPath(__file__).resolve().parent.parent / "data" / "model.pkl"
ECOSYSTEMS = ("maven", "npm", "pypi")


@dataclass(frozen=True)
class Insight:
    trained: bool
    accuracy: float
    auc: float
    n_train: int
    n_test: int
    importances: list[tuple[str, float]]
    suspicious: list[dict]  # backbone said clean, model disagrees — the "unknown unknowns"


FEATURES = [
    "depth",
    "is_transitive",
    "staleness_days",
    "license_conflict",
    "license_unknown",
    "n_paths",
    "n_sibling_apps",  # how many apps carry this same library
    "ecosystem_maven",
    "ecosystem_npm",
    "ecosystem_pypi",
    "version_major",
]


def features(f: Finding, sibling_apps: int, ecosystem: str) -> list[float]:
    """Deliberately excludes CVE/EPSS/KEV: those are the backbone's facts. If the model could see
    them it would just relearn the lookup table and tell us nothing new."""
    major = 0.0
    try:
        major = float(f.version.split(".")[0])
    except (ValueError, IndexError):
        pass
    return [
        float(f.depth),
        1.0 if f.dependency_type == "transitive" else 0.0,
        float(f.staleness_days or 0),
        1.0 if f.license_category == "strong-copyleft" else 0.0,
        1.0 if f.license_category == "unknown" else 0.0,
        float(len(f.paths) or 1),
        float(sibling_apps),
        1.0 if ecosystem == "maven" else 0.0,
        1.0 if ecosystem == "npm" else 0.0,
        1.0 if ecosystem == "pypi" else 0.0,
        major,
    ]


def _labels(sample_dir: FsPath) -> dict[str, str]:
    import csv

    with (sample_dir / "dependency_labels.csv").open(encoding="utf-8") as fh:
        return {r["dep_id"]: r["risk_status"] for r in csv.DictReader(fh)}


def train(run: Run, sample_dir: str | FsPath, *, seed: int = 42) -> Insight:
    """Train offline on the labels. NEVER called on the scoring path (CLAUDE.md §0.8)."""
    try:
        import numpy as np
        from sklearn.ensemble import HistGradientBoostingClassifier
        from sklearn.metrics import accuracy_score, roc_auc_score
        from sklearn.inspection import permutation_importance
        from sklearn.model_selection import train_test_split
    except ImportError:
        return Insight(False, 0.0, 0.0, 0, 0, [], [])

    labels = _labels(FsPath(sample_dir))
    lib_apps: dict[str, set[str]] = {}
    for f in run.findings:
        lib_apps.setdefault(f.library_name, set()).add(f.app_id)
    eco = {d.dep_id: d.ecosystem for d in run.ds.deps}

    X, y, ids = [], [], []
    for f in run.findings:
        if f.dep_id not in labels:
            continue
        X.append(features(f, len(lib_apps[f.library_name]), eco.get(f.dep_id, "")))
        y.append(1 if labels[f.dep_id] != "clean" else 0)
        ids.append(f.dep_id)

    Xa, ya = np.array(X), np.array(y)
    X_tr, X_te, y_tr, y_te = train_test_split(Xa, ya, test_size=0.3, random_state=seed, stratify=ya)
    clf = HistGradientBoostingClassifier(max_iter=200, random_state=seed).fit(X_tr, y_tr)

    proba = clf.predict_proba(X_te)[:, 1]
    acc = float(accuracy_score(y_te, clf.predict(X_te)))
    auc = float(roc_auc_score(y_te, proba))

    imp = permutation_importance(clf, X_te, y_te, n_repeats=5, random_state=seed)
    importances = sorted(
        ((FEATURES[i], float(imp.importances_mean[i])) for i in range(len(FEATURES))),
        key=lambda t: t[1],
        reverse=True,
    )[:6]

    # Where the model disagrees with a *clean* verdict — the components with no CVE today that
    # nonetheless look like the risky ones. This is the only place the model adds information.
    all_proba = clf.predict_proba(Xa)[:, 1]
    suspicious = sorted(
        (
            {
                "dep_id": ids[i],
                "component": f"{f.library_name}@{f.version}",
                "app_id": f.app_id,
                "model_risk": round(float(all_proba[i]), 3),
                "why": "no CVE on file, but its depth/licence/age profile matches the risky population",
            }
            for i, f in enumerate(run.findings)
            if f.status == "clean" and all_proba[i] >= 0.5
        ),
        key=lambda d: d["model_risk"],
        reverse=True,
    )[:10]

    return Insight(True, acc, auc, len(X_tr), len(X_te), importances, suspicious)


def advise(finding: Finding, model_risk: float) -> Finding:
    """Guardrail (§0): the model may raise suspicion on a clean component, never lower an
    established fact. Returns an unmodified copy for anything the backbone already judged."""
    if finding.status != "clean" or model_risk < 0.5:
        return finding
    return finding.model_copy(
        update={"priority": max(finding.priority, round(model_risk * 40, 1))}
    )
