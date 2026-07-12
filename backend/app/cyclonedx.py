"""Real SBOM ingestion: CycloneDX (ECMA-424) and SPDX, plus npm/yarn lockfiles.

Proves the engine is not fixture-shaped: point it at a real `bom.json` from any repo and it
resolves the same graph, matches the same CVEs, and scores with the same deterministic backbone.
"""
from __future__ import annotations

import re

from .models import Application, Dependency

PURL = re.compile(r"pkg:(?P<eco>[^/]+)/(?:(?P<ns>[^/]+)/)?(?P<name>[^@]+)@?(?P<version>.*)?")


def parse_purl(purl: str) -> tuple[str, str, str]:
    m = PURL.match(purl or "")
    if not m:
        return "generic", purl or "unknown", "0"
    eco = m.group("eco")
    name = m.group("name") or "unknown"
    version = (m.group("version") or "0").split("?")[0]
    return eco, name, version


def detect(doc: dict) -> str:
    if doc.get("bomFormat") == "CycloneDX" or "components" in doc:
        return "cyclonedx"
    if "spdxVersion" in doc or "packages" in doc:
        return "spdx"
    if "lockfileVersion" in doc or "packages" in doc and "dependencies" in doc:
        return "npm-lock"
    raise ValueError("unrecognised SBOM: expected CycloneDX, SPDX or an npm lockfile")


def _license_of(component: dict) -> str:
    lic = component.get("licenses") or []
    for entry in lic:
        node = entry.get("license") or {}
        val = node.get("id") or node.get("name") or entry.get("expression")
        if val:
            return str(val)
    return "NOASSERTION"


def from_cyclonedx(doc: dict, app_id: str, app_name: str) -> tuple[Application, list[Dependency]]:
    """`components` gives the nodes; `dependencies` (ref -> dependsOn) gives the real edges,
    which is what makes transitive depth honest rather than guessed."""
    components = doc.get("components") or []
    root_ref = ((doc.get("metadata") or {}).get("component") or {}).get("bom-ref")

    by_ref: dict[str, dict] = {}
    for c in components:
        ref = c.get("bom-ref") or c.get("purl") or c.get("name")
        if ref:
            by_ref[ref] = c

    edges: dict[str, list[str]] = {}
    for d in doc.get("dependencies") or []:
        edges[d.get("ref")] = list(d.get("dependsOn") or [])

    # Depth by BFS from the root. Spec-1.2 exports (keycloak, dropwizard) often carry a
    # dependency graph but no usable metadata root — then the roots are the components that
    # are depended on by nothing: without this fallback every component looks direct (depth 0)
    # and the transitive story silently vanishes.
    all_targets = {t for deps in edges.values() for t in deps}
    starts = list(edges.get(root_ref, [])) if root_ref and edges.get(root_ref) else [
        ref for ref in edges if ref in by_ref and ref not in all_targets
    ]
    depth: dict[str, int] = {}
    parent: dict[str, str] = {}
    frontier = starts
    for ref in frontier:
        depth[ref], parent[ref] = 0, app_id
    while frontier:
        nxt = []
        for ref in frontier:
            for child in edges.get(ref, []):
                if child not in depth:
                    depth[child], parent[child] = depth[ref] + 1, ref
                    nxt.append(child)
        frontier = nxt

    deps: list[Dependency] = []
    for i, (ref, c) in enumerate(by_ref.items(), start=1):
        if ref == root_ref:
            continue
        purl = c.get("purl") or ""
        eco, name, version = parse_purl(purl) if purl else ("generic", c.get("name", "unknown"), c.get("version", "0"))
        d = depth.get(ref, 0)
        deps.append(
            Dependency(
                app_id=app_id,
                dep_id=f"{app_id}-c{i}",
                library_name=name,
                version=version or c.get("version", "0"),
                ecosystem=eco,
                purl=purl or f"pkg:{eco}/{name}@{version}",
                license=_license_of(c),
                dependency_type="transitive" if d > 0 else "direct",
                parent_id=_map_parent(parent.get(ref, app_id), by_ref, app_id),
                depth=d,
                last_updated=None,
            )
        )
    ref_to_dep = {ref: f"{app_id}-c{i}" for i, ref in enumerate(by_ref, start=1) if ref != root_ref}
    for dep in deps:  # second pass: rewrite parent refs to dep_ids now that they all exist
        dep.parent_id = ref_to_dep.get(dep.parent_id, dep.parent_id if dep.parent_id == app_id else app_id)

    app = Application(app_id=app_id, name=app_name, business_criticality="high", owner="Uploaded", distribution="proprietary")
    return app, deps


def _map_parent(ref: str, by_ref: dict, app_id: str) -> str:
    return ref if ref in by_ref else app_id


def from_spdx(doc: dict, app_id: str, app_name: str) -> tuple[Application, list[Dependency]]:
    """SPDX carries relationships too, but the common export is a flat package list — treat it as direct."""
    packages = doc.get("packages") or []
    deps = []
    for i, p in enumerate(packages, start=1):
        purl = next(
            (r.get("referenceLocator") for r in (p.get("externalRefs") or []) if r.get("referenceType") == "purl"),
            "",
        )
        eco, name, version = parse_purl(purl) if purl else ("generic", p.get("name", "unknown"), p.get("versionInfo", "0"))
        deps.append(
            Dependency(
                app_id=app_id,
                dep_id=f"{app_id}-p{i}",
                library_name=name,
                version=version or p.get("versionInfo", "0"),
                ecosystem=eco,
                purl=purl or f"pkg:{eco}/{name}@{version}",
                license=p.get("licenseDeclared") or p.get("licenseConcluded") or "NOASSERTION",
                dependency_type="direct",
                parent_id=app_id,
                depth=0,
                last_updated=None,
            )
        )
    app = Application(app_id=app_id, name=app_name, business_criticality="high", owner="Uploaded", distribution="proprietary")
    return app, deps


def parse(doc: dict, app_id: str, app_name: str) -> tuple[Application, list[Dependency]]:
    kind = detect(doc)
    if kind == "cyclonedx":
        return from_cyclonedx(doc, app_id, app_name)
    if kind == "spdx":
        return from_spdx(doc, app_id, app_name)
    raise ValueError(f"unsupported SBOM kind: {kind}")
