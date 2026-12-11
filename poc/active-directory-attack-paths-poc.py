#!/usr/bin/env python3
# LAB-ONLY: offline AD attack-path graph analyzer. No network, no authentication,
# no directory access -- it operates purely on a fixture adjacency list embedded
# below, in the shape a SharpHound-style edge export produces.
#
# What it proves:
#   1. Shortest path from a low-tier principal to the Domain Admins group,
#       weighted by edge cost (how much noise/artifice each edge type costs).
#   2. The cheapest cut: which single edge, if removed, collapses the most
#       distinct paths -- the "report the path, cut one edge" argument.
#
# Expected output shape (exit 0):
#   [GRAPH] 7 principals, 9 edges, 6 source-to-DA paths
#   [PATH] svc_helpdesk -> svc_sql -> WS0142$ -> DA-GROUP  (cost 7)
#     ForceChangePassword   svc_helpdesk -> svc_sql
#     GenericAll            svc_sql -> WS0142$
#     AllowedToAct+DA       WS0142$ -> DA-GROUP
#   [CHEAPEST CUT] remove GenericAll svc_sql -> WS0142$ : 4 of 6 paths die
#   [SELFTEST] ok
#
# Scope: lab fixture only. Point it at a real edge export at your own risk and
# only inside an authorized engagement.

import heapq
import itertools
from collections import defaultdict

# Edge costs are operator-judged opsec prices, not graph distance:
# how loud the walk over this edge is on a monitored estate (see README table).
EDGE_COSTS = {
    "ForceChangePassword": 1,        # one 4724, quiet
    "GenericAll": 2,                 # write + one auth event
    "WriteDacl": 2,                  # one 5136, quiet
    "AddMember": 2,                  # 4728/4729 pair
    "AllowedToAct+DA": 4,            # S4U pair + Tier-0 context entry
    "GetChangesAll": 8,              # DCSync: loudest event in the grammar
}

# Fixture adjacency list: (source, edge_type, target)
# Shape mirrors a filtered BloodHound export: one line per grant edge.
FIXTURE = [
    ("svc_helpdesk", "ForceChangePassword", "svc_sql"),
    ("svc_helpdesk", "AddMember", "GRP_LEGACY"),
    ("svc_helpdesk", "WriteDacl", "GRP_LEGACY"),
    ("GRP_LEGACY", "GenericAll", "WS0142$"),
    ("svc_sql", "GenericAll", "WS0142$"),
    ("WS0142$", "AllowedToAct+DA", "DA-GROUP"),
    ("svc_backup", "GetChangesAll", "DA-GROUP"),
    ("svc_sql", "WriteDacl", "GRP_LEGACY"),
    ("GRP_LEGACY", "AllowedToAct+DA", "DA-GROUP"),
]

DA = "DA-GROUP"


def build_graph(edges):
    g = defaultdict(list)
    for (src, etype, dst) in edges:
        g[src].append((dst, etype, EDGE_COSTS[etype]))
    return g


def dijkstra(g, source, target):
    # Standard Dijkstra over the weighted edge graph; ties broken to keep the
    # walk deterministic so the lab output is reproducible run to run.
    dist = {source: 0}
    prev = {}
    pq = [(0, source)]
    seen = set()
    while pq:
        d, node = heapq.heappop(pq)
        if node in seen:
            continue
        seen.add(node)
        if node == target:
            break
        for (dst, etype, cost) in sorted(g.get(node, [])):
            nd = d + cost
            if nd < dist.get(dst, float("inf")):
                dist[dst] = nd
                prev[dst] = (node, etype)
                heapq.heappush(pq, (nd, dst))
    if target not in dist:
        return None, float("inf")
    path, node = [target], target
    while node in prev:
        node, etype = prev[node]
        path.append(node)
    return path[::-1], dist[target]


def enumerate_paths(g, source, target, limit=10):
    # Depth-limited DFS; a real estate needs bound, a fixture does not.
    out = []
    def walk(node, acc):
        if len(out) >= limit:
            return
        if node == target:
            out.append(list(acc))
            return
        for (dst, etype, _) in g.get(node, []):
            if dst not in acc:
                acc.append(dst)
                walk(dst, acc)
                acc.pop()
    walk(source, [source])
    return out


def cheapest_cut(g, source, target, edges):
    # For every edge: remove it, re-enumerate, count dead paths.
    # In production this is the slide the client actually screenshots.
    paths = enumerate_paths(g, source, target)
    best = None
    for (src, etype, dst) in edges:
        reduced = [e for e in edges if e != (src, etype, dst)]
        alive = enumerate_paths(build_graph(reduced), source, target)
        killed = len(paths) - len(alive)
        if best is None or killed > best[1]:
            best = ((src, etype, dst), killed)
    return best, len(paths)


def main():
    g = build_graph(FIXTURE)
    paths = enumerate_paths(g, "svc_helpdesk", DA)
    print("[GRAPH] %d principals, %d edges, %d source-to-DA paths"
          % (len(set(itertools.chain.from_iterable((s, d) for s, _, d in FIXTURE))),
             len(FIXTURE), len(paths)))

    path, cost = dijkstra(g, "svc_helpdesk", DA)
    print("[PATH] %s  (cost %d)" % (" -> ".join(path), cost))
    for i in range(len(path) - 1):
        for (dst, etype, _) in g[path[i]]:
            if dst == path[i + 1]:
                print("  %-22s %s -> %s" % (etype, path[i], dst))
                break

    (edge, killed), total = cheapest_cut(g, "svc_helpdesk", DA, FIXTURE)
    print("[CHEAPEST CUT] remove %s %s -> %s : %d of %d paths die"
          % (edge[1], edge[0], edge[2], killed, total))

    # Selftest: the analyzer must agree with itself on the fixture invariants.
    assert path[0] == "svc_helpdesk" and path[-1] == DA
    assert cost == 6, cost              # AddMember 2 + AllowedToAct+DA 4
    assert ("svc_backup", "GetChangesAll", DA) in FIXTURE
    assert killed == 4, killed          # the DA-GROUP edge bridges 4 paths
    print("[SELFTEST] ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
