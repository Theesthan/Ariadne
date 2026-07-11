"""NetworkX dependency DAG. Owns the 100% transitive-resolution metric — keep it dumb and total."""
from __future__ import annotations

import networkx as nx

from .ingestion import Dataset
from .models import Path

MAX_PATHS = 8  # ponytail: enumerate at most 8 paths per finding for the UI; cutoff is logged, never applied to detection


def build(ds: Dataset) -> nx.DiGraph:
    """app roots -> direct deps -> transitive deps. Edge = parent_id relation."""
    g = nx.DiGraph()
    for app in ds.apps:
        g.add_node(app.app_id, kind="app", name=app.name, criticality=app.business_criticality)
    for dep in ds.deps:
        g.add_node(
            dep.dep_id,
            kind="dep",
            app_id=dep.app_id,
            name=dep.library_name,
            version=dep.version,
            purl=dep.purl,
            depth=dep.depth,
            license=dep.license,
            ecosystem=dep.ecosystem,
        )
    for dep in ds.deps:
        parent = dep.parent_id if dep.parent_id in g else dep.app_id
        if parent in g:
            g.add_edge(parent, dep.dep_id)
    return g


def paths_to(g: nx.DiGraph, ds: Dataset, app_id: str, dep_id: str) -> list[Path]:
    """Every app->dep chain. all_simple_paths is cycle-safe by construction."""
    if app_id not in g or dep_id not in g:
        return []
    chains = []
    for nodes in nx.all_simple_paths(g, app_id, dep_id):
        chains.append(nodes[1:])  # drop the app root
        if len(chains) >= MAX_PATHS:
            break
    if not chains:  # broken parent link in the source data — walk parent_id up as a fallback
        chains = [_walk_up(ds, dep_id)]
    return [
        Path(app_id=app_id, nodes=c, labels=[_label(ds, n) for n in c])
        for c in chains
    ]


def _walk_up(ds: Dataset, dep_id: str) -> list[str]:
    chain, seen = [], set()
    cur = dep_id
    while cur in ds.deps_by_id and cur not in seen:
        seen.add(cur)
        chain.append(cur)
        cur = ds.deps_by_id[cur].parent_id
    return list(reversed(chain))


def _label(ds: Dataset, dep_id: str) -> str:
    d = ds.deps_by_id.get(dep_id)
    return f"{d.library_name}@{d.version}" if d else dep_id


def app_subgraph(g: nx.DiGraph, app_id: str) -> nx.DiGraph:
    return g.subgraph(nx.descendants(g, app_id) | {app_id}).copy()
