"""Routing algorithms.

baseline : AODV-like minimum hop-count routing. Malicious (black/gray hole)
           nodes advertise fake short routes, so they attract traffic.
adaptive : AI-driven multi-metric routing. The cost of every edge combines
           latency, packet loss, congestion, residual energy, trust and the
           ML-predicted failure risk; weights depend on message priority.
"""
import networkx as nx

from .priority import CRITICAL, HIGH, LOW

TRUST_THRESHOLD = 0.4     # nodes below this trust value are isolated
RISK_THRESHOLD = 0.85     # nodes above this failure risk are avoided

# (latency, loss, congestion, energy, trust, risk) weights per priority
PRIORITY_WEIGHTS = {
    CRITICAL: (1.5, 2.0, 1.0, 0.5, 1.5, 2.0),
    HIGH:     (1.2, 1.5, 1.0, 0.8, 1.5, 1.5),
    2:        (1.0, 1.0, 1.0, 1.0, 1.5, 1.0),
    LOW:      (0.5, 1.0, 1.2, 1.5, 1.5, 1.0),
}


def _path_or_none(graph, src, dst, weight):
    try:
        return nx.dijkstra_path(graph, src, dst, weight=weight)
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return None


def hop_count_route(net, src, dst):
    """Baseline AODV-style route: fewest hops. A malicious node replies to the
    route request with a fake short route, so its links look cheaper."""
    nodes = net.nodes

    def weight(u, v, _):
        fake = (nodes[u].is_malicious and u not in (src, dst)) + \
               (nodes[v].is_malicious and v not in (src, dst))
        return 1.0 - 0.3 * fake

    return _path_or_none(net.graph, src, dst, weight)


def adaptive_route(net, src, dst, trust, risk, priority=2, exclude=()):
    """Multi-metric adaptive route. Untrusted nodes are always isolated.
    High-risk nodes are excluded too, unless that disconnects src from dst,
    in which case they are only penalised."""
    nodes = net.nodes
    wl, wloss, wc, we, wt, wr = PRIORITY_WEIGHTS.get(priority, PRIORITY_WEIGHTS[2])
    exclude = set(exclude) - {src, dst}

    def node_cost(n):
        node = nodes[n]
        if node.is_gateway or n in (src, dst):
            return 0.0
        cost = (wc * node.load
                + we * (1 - node.energy / 100) ** 2
                + wt * 3 * (1 - trust.get(n, 0.8))
                + wr * 3 * risk.get(n, 0.0))
        if node.is_malicious:          # fake advertisement of an attractive route
            cost *= 0.5
        return cost

    def make_weight(strict):
        def weight(u, v, d):
            if u in exclude or v in exclude:
                return None
            for n in (u, v):
                if n in (src, dst):
                    continue
                if trust.get(n, 0.8) < TRUST_THRESHOLD:
                    return None
                if strict and risk.get(n, 0.0) > RISK_THRESHOLD:
                    return None
            link = 0.3 + wl * d["latency"] / 50 + wloss * d["loss"] * 4
            return link + 0.5 * (node_cost(u) + node_cost(v))
        return weight

    path = _path_or_none(net.graph, src, dst, make_weight(True))
    if path is None:
        path = _path_or_none(net.graph, src, dst, make_weight(False))
    return path


def backup_route(net, primary, trust, risk, priority=2):
    """Node-disjoint backup path used for instant self-healing."""
    if not primary or len(primary) < 3:
        return None
    return adaptive_route(net, primary[0], primary[-1], trust, risk,
                          priority, exclude=primary[1:-1])


def route_valid(net, path):
    if not path:
        return False
    g = net.graph
    for n in path:
        if n not in g or not net.nodes[n].alive:
            return False
    return all(g.has_edge(a, b) for a, b in zip(path, path[1:]))


def path_latency(net, path):
    return sum(net.graph[a][b]["latency"] for a, b in zip(path, path[1:]))
