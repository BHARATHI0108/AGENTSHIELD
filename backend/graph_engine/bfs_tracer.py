"""Step-by-step Breadth-First Search (BFS) propagation tracer."""

from __future__ import annotations

from collections import deque
from typing import Any, Dict, List, Set

import networkx as nx


def trace_bfs_with_steps(graph: nx.DiGraph, source: str) -> Dict[str, Any]:
    """Performs BFS from `source` and records every queue/visited step for visualization.

    IMPORTANT: Reachability represents the *potential blast radius*, NOT proof
    that every reachable node is compromised. Evidence-based classification is
    performed separately by `PropagationAnalyser`.
    """
    if source not in graph:
        return {
            "source_agent": source,
            "exists": False,
            "traversal_order": [],
            "reachable_agents": [],
            "depths": {},
            "parent_map": {},
            "propagation_paths": [],
            "steps": [],
            "traversed_edges": [],
        }

    visited: Set[str] = set()
    enqueued: Set[str] = {source}
    queue: deque[str] = deque([source])
    depths: Dict[str, int] = {source: 0}
    parent_map: Dict[str, str | None] = {source: None}
    traversal_order: List[str] = []
    traversed_edges: List[Dict[str, Any]] = []
    steps: List[Dict[str, Any]] = []

    step_idx = 0
    while queue:
        current = queue.popleft()
        if current in visited:
            continue
        visited.add(current)
        traversal_order.append(current)

        newly_discovered: List[str] = []
        edge_inspections: List[Dict[str, Any]] = []
        for neighbour in sorted(graph.successors(current)):
            edge_data = dict(graph[current][neighbour])
            edge_info = {
                "source": current,
                "target": neighbour,
                "state": edge_data.get("state", "ACTIVE"),
                "max_risk": round(float(edge_data.get("max_risk", 0.0)), 4),
                "last_risk": round(float(edge_data.get("last_risk", 0.0)), 4),
                "tainted_count": int(edge_data.get("tainted_count", 0)),
                "message_count": int(edge_data.get("message_count", 0)),
            }
            edge_inspections.append(edge_info)
            if neighbour not in enqueued:
                enqueued.add(neighbour)
                queue.append(neighbour)
                depths[neighbour] = depths[current] + 1
                parent_map[neighbour] = current
                newly_discovered.append(neighbour)
                traversed_edges.append(edge_info)

        steps.append(
            {
                "step": step_idx,
                "current_node": current,
                "depth": depths[current],
                "queue_after": list(queue),
                "visited_so_far": list(traversal_order),
                "newly_discovered": newly_discovered,
                "edge_inspections": edge_inspections,
                "note": (
                    f"Dequeued source '{current}' (depth 0); inspecting {len(edge_inspections)} outgoing edge(s)."
                    if step_idx == 0
                    else f"Dequeued '{current}' (depth {depths[current]}); discovered {len(newly_discovered)} downstream node(s)."
                ),
            }
        )
        step_idx += 1

    # Build readable propagation paths from source to each reachable node.
    propagation_paths: List[Dict[str, Any]] = []
    for node in traversal_order:
        if node == source:
            continue
        path: List[str] = []
        cur: str | None = node
        while cur is not None:
            path.append(cur)
            cur = parent_map.get(cur)
        path.reverse()
        max_path_risk = 0.0
        tainted_hops = 0
        for a, b in zip(path, path[1:]):
            if graph.has_edge(a, b):
                ed = graph[a][b]
                max_path_risk = max(max_path_risk, float(ed.get("max_risk", 0.0)))
                if int(ed.get("tainted_count", 0)) > 0:
                    tainted_hops += 1
        propagation_paths.append(
            {
                "target": node,
                "path": path,
                "hops": len(path) - 1,
                "max_edge_risk": round(max_path_risk, 4),
                "tainted_hops": tainted_hops,
            }
        )

    return {
        "source_agent": source,
        "exists": True,
        "traversal_order": traversal_order,
        "reachable_agents": [n for n in traversal_order if n != source],
        "depths": depths,
        "parent_map": parent_map,
        "propagation_paths": propagation_paths,
        "steps": steps,
        "traversed_edges": traversed_edges,
    }
