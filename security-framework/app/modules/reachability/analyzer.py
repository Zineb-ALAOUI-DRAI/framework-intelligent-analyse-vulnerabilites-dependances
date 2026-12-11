from __future__ import annotations

import re
from collections import deque

from .call_graph import (
    CallGraph,
    FatJarWorld,
    _node,
    build_call_graph_from_classes,
)
from .schemas import (
    INCOMPLETE,
    NOT_REACHED,
    REACHABLE,
    ReachabilityResult,
)
from .vulnerable_methods import CATALOG, DYNAMIC_SINKS, VulnerableMethod, sink_index

_DEFAULT_ENTRY_RE = re.compile(r"\.controller\.", re.IGNORECASE)

def _split_node(node: str) -> tuple[str, str]:
    owner, _, method = node.rpartition(".")
    return owner, method

def _entry_points(graph: CallGraph, entry_re: re.Pattern = _DEFAULT_ENTRY_RE) -> list[str]:
    return sorted(n for n in graph.app_methods if entry_re.search(n))

def _bfs_parents(graph: CallGraph, entries: list[str]) -> dict[str, str | None]:
    parents: dict[str, str | None] = {e: None for e in entries}
    q = deque(entries)
    while q:
        node = q.popleft()
        for callee in graph.callees(node):
            if callee in graph.app_methods and callee not in parents:
                parents[callee] = node
                q.append(callee)
    return parents

def _path_to(parents: dict[str, str | None], node: str) -> list[str]:
    path = []
    cur: str | None = node
    while cur is not None:
        path.append(cur)
        cur = parents.get(cur)
    return list(reversed(path))

def analyze(
    graph: CallGraph,
    present_coordinates: set[str] | None = None,
    entry_re: re.Pattern = _DEFAULT_ENTRY_RE,
) -> list[ReachabilityResult]:
    idx = sink_index()
    entries = _entry_points(graph, entry_re)
    parents = _bfs_parents(graph, entries)
    reachable_app = set(parents.keys())

    best: dict[str, ReachabilityResult] = {}
    for node in reachable_app:
        for callee in graph.callees(node):
            owner, method = _split_node(callee)
            vm = idx.get((owner, method))
            if not vm:
                continue
            state = INCOMPLETE if vm.cve in DYNAMIC_SINKS else REACHABLE
            path = _path_to(parents, node) + [callee]
            entry = path[0] if path else None

            if vm.cve not in best or len(path) < len(best[vm.cve].call_path):
                best[vm.cve] = ReachabilityResult(
                    cve=vm.cve, purl_coordinates=vm.purl_coordinates, state=state,
                    sink_class=owner, sink_method=method, entry_point=entry,
                    call_path=path, note=vm.note,
                )

    results = list(best.values())

    if present_coordinates is not None:
        reached_cves = set(best.keys())
        for vm in CATALOG:
            if vm.purl_coordinates in present_coordinates and vm.cve not in reached_cves:
                results.append(ReachabilityResult(
                    cve=vm.cve, purl_coordinates=vm.purl_coordinates, state=NOT_REACHED,
                    sink_class=vm.sink_class, note="Aucun chemin trouvé dans le modèle analysé "
                    "(≠ preuve d'innocuité : appels dynamiques/réflexifs non couverts).",
                ))
    return results

def analyze_classes_dir(
    classes_dir: str,
    present_coordinates: set[str] | None = None,
    package_prefix: str = "com.vulnshop",
) -> list[ReachabilityResult]:
    graph = build_call_graph_from_classes(classes_dir, package_prefix=package_prefix)
    return analyze(graph, present_coordinates=present_coordinates)

def analyze_jar_transitive(
    jar_path: str,
    present_coordinates: set[str] | None = None,
    package_prefix: str = "com.vulnshop",
    entry_re: re.Pattern = _DEFAULT_ENTRY_RE,
    max_classes: int = 2500,
) -> tuple[list[ReachabilityResult], CallGraph]:
    with FatJarWorld(jar_path, package_prefix) as world:
        graph = build_call_graph_from_classes(world.app_root, package_prefix=package_prefix)
        return search_transitive(
            graph, world.lib_classes, world.disassemble,
            present_coordinates=present_coordinates, package_prefix=package_prefix,
            entry_re=entry_re, max_classes=max_classes,
        )

def search_transitive(
    graph: CallGraph,
    lib_classes: set[str],
    disassemble,
    present_coordinates: set[str] | None = None,
    package_prefix: str = "com.vulnshop",
    entry_re: re.Pattern = _DEFAULT_ENTRY_RE,
    max_classes: int = 2500,
) -> tuple[list[ReachabilityResult], CallGraph]:
    idx = sink_index()
    entries = _entry_points(graph, entry_re)
    parents: dict[str, str | None] = {e: None for e in entries}
    frontier = list(entries)
    expanded: set[str] = set()
    best: dict[str, ReachabilityResult] = {}
    truncated = False

    while frontier:
        to_expand = {
            _split_node(n)[0] for n in frontier
            if _split_node(n)[0] in lib_classes
            and _split_node(n)[0] not in expanded
            and not _split_node(n)[0].startswith(package_prefix)
        }
        if to_expand:
            room = max_classes - len(expanded)
            if len(to_expand) > room:
                to_expand = set(sorted(to_expand)[:max(room, 0)])
                truncated = True
            for caller_class, caller_method, callee in disassemble(sorted(to_expand)):
                graph.add_edge(_node(caller_class, caller_method), callee)
                owner = callee.rpartition(".")[0]
                if owner and not owner.startswith(package_prefix):
                    graph.external_classes.add(owner)
            expanded |= to_expand

        nxt: list[str] = []
        for node in frontier:
            owner, method = _split_node(node)
            vm = idx.get((owner, method))
            if vm:
                state = INCOMPLETE if vm.cve in DYNAMIC_SINKS else REACHABLE
                path = _path_to(parents, node)
                if vm.cve not in best or len(path) < len(best[vm.cve].call_path):
                    best[vm.cve] = ReachabilityResult(
                        cve=vm.cve, purl_coordinates=vm.purl_coordinates, state=state,
                        sink_class=owner, sink_method=method,
                        entry_point=path[0] if path else None, call_path=path,
                        tool="javap-cha-transitive", note=vm.note,
                    )
                continue
            for callee in graph.callees(node):
                if callee not in parents:
                    parents[callee] = node
                    nxt.append(callee)
        frontier = nxt
        if len(expanded) >= max_classes:
            truncated = True
            break

    results = list(best.values())
    if present_coordinates is not None:
        reached = set(best.keys())
        for vm in CATALOG:
            if vm.purl_coordinates in present_coordinates and vm.cve not in reached:
                state = INCOMPLETE if truncated else NOT_REACHED
                note = (
                    "Analyse transitive bornée (limite de classes atteinte) : indéterminé."
                    if truncated else
                    "Aucun chemin d'appel (direct ou transitif) trouvé vers le sink dans le modèle analysé "
                    "(≠ preuve d'innocuité : appels dynamiques/réflexifs non couverts)."
                )
                results.append(ReachabilityResult(
                    cve=vm.cve, purl_coordinates=vm.purl_coordinates, state=state,
                    sink_class=vm.sink_class, tool="javap-cha-transitive", note=note,
                ))
    return results, graph
