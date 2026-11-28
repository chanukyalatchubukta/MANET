"""Wireless mesh network model of a disaster area.

Nodes are placed over a square deployment area. Two nodes share a radio link
when they are within COMM_RANGE. Every link carries measurable QoS attributes
(quality, packet loss, latency, bandwidth) that degrade with distance, local
congestion and proximity to a disaster hazard zone. Nodes consume battery
energy, can move (rescue responders) and can fail.
"""
import math
import random

import networkx as nx

AREA_SIZE = 1000.0           # metres, side of the square deployment area
COMM_RANGE = 260.0           # metres, maximum radio range of a mesh node
LINK_BANDWIDTH_KBPS = 2000   # nominal link capacity
STEP_MS = 1000               # one simulation step = 1 second

# Features used by the ML failure predictor (order matters)
FEATURES = ["energy", "energy_drop", "link_quality", "degree",
            "load", "packet_loss", "hazard", "speed"]

GATEWAY_POSITIONS = [(70, 500), (930, 500), (500, 70), (500, 930)]


def sigmoid(z):
    return 1.0 / (1.0 + math.exp(-z))


def poisson(rng, lam):
    """Draw a Poisson random number using the given random.Random instance."""
    if lam <= 0:
        return 0
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


class Node:
    """A mesh node: gateway (connected to the coordination centre),
    static relay, or mobile responder device."""

    def __init__(self, nid, x, y, kind, energy):
        self.id = nid
        self.x = x
        self.y = y
        self.kind = kind                # 'gateway' | 'relay' | 'responder'
        self.energy = energy            # battery level 0..100 %
        self.alive = True
        self.behavior = "honest"        # 'honest' | 'blackhole' | 'grayhole'
        self.load = 0.0                 # congestion level 0..1
        self.traffic = 0                # packets handled during current step
        self.tx_energy = 0.0            # energy spent on transmissions this step
        self.energy_hist = [energy]
        self.speed = 0.0
        self.target = None
        self.failed_at = None
        self.fail_reason = None
        self.health = 1.0               # radio/hardware health, drops while degrading
        self.degrading = 0              # steps left until a degrading node fails
        self.degrade_reason = None

    @property
    def is_gateway(self):
        return self.kind == "gateway"

    @property
    def is_malicious(self):
        return self.behavior != "honest"

    def to_dict(self):
        return {
            "id": self.id, "x": round(self.x, 1), "y": round(self.y, 1),
            "kind": self.kind, "energy": round(self.energy, 1),
            "alive": self.alive, "behavior": self.behavior,
            "load": round(self.load, 3), "fail_reason": self.fail_reason,
        }


class MeshNetwork:
    def __init__(self, n_nodes=40, n_gateways=2, malicious_ratio=0.1,
                 mobile_ratio=0.3, seed=None):
        self.rng = random.Random(seed)
        self.time = 0
        self.nodes = {}
        self.hazards = []
        self.graph = nx.Graph()
        self._place_nodes(n_nodes, max(1, min(n_gateways, 4)),
                          malicious_ratio, mobile_ratio)
        self.rebuild_links()

    # ------------------------------------------------------------------ setup
    def _place_nodes(self, n_nodes, n_gateways, malicious_ratio, mobile_ratio):
        rng = self.rng
        for gid in range(n_gateways):
            x, y = GATEWAY_POSITIONS[gid]
            self.nodes[gid] = Node(gid, x, y, "gateway", 100.0)

        n_mesh = n_nodes - n_gateways
        cols = math.ceil(math.sqrt(n_mesh))
        rows = math.ceil(n_mesh / cols)
        sx, sy = AREA_SIZE / cols, AREA_SIZE / rows
        slots = [(c, r) for r in range(rows) for c in range(cols)][:n_mesh]
        rng.shuffle(slots)

        n_mobile = int(round(n_mesh * mobile_ratio))
        for i, (c, r) in enumerate(slots):
            nid = n_gateways + i
            x = min(AREA_SIZE - 20, max(20, (c + 0.5) * sx + rng.uniform(-0.3, 0.3) * sx))
            y = min(AREA_SIZE - 20, max(20, (r + 0.5) * sy + rng.uniform(-0.3, 0.3) * sy))
            kind = "responder" if i < n_mobile else "relay"
            node = Node(nid, x, y, kind, rng.uniform(45, 100))
            if kind == "responder":
                node.speed = rng.uniform(2, 8)
            self.nodes[nid] = node

        relays = [n for n in self.nodes.values() if n.kind == "relay"]
        n_mal = int(round(n_mesh * malicious_ratio))
        for i, node in enumerate(rng.sample(relays, min(n_mal, len(relays)))):
            node.behavior = "blackhole" if i % 2 == 0 else "grayhole"

    # ------------------------------------------------------------------ links
    @staticmethod
    def distance(a, b):
        return math.hypot(a.x - b.x, a.y - b.y)

    def hazard_at(self, x, y):
        total = 0.0
        for h in self.hazards:
            d = math.hypot(x - h["x"], y - h["y"])
            if d < h["radius"]:
                total += h["intensity"] * (1 - d / h["radius"])
        return min(1.0, total)

    def _link_metrics(self, a, b, d):
        hz = self.hazard_at((a.x + b.x) / 2, (a.y + b.y) / 2)
        quality = max(0.05, (1 - (d / COMM_RANGE) ** 2) * (1 - 0.5 * hz)
                      * min(a.health, b.health))
        load = max(a.load, b.load)
        return {
            "distance": d,
            "quality": quality,
            "loss": min(0.95, 0.01 + 0.25 * (1 - quality) + 0.15 * load),
            "latency": 2 + 8 * d / COMM_RANGE + 35 * load,          # ms
            "bandwidth": LINK_BANDWIDTH_KBPS * quality * (1 - 0.5 * load),
        }

    def rebuild_links(self):
        g = nx.Graph()
        alive = [n for n in self.nodes.values() if n.alive]
        g.add_nodes_from(n.id for n in alive)
        for i, a in enumerate(alive):
            for b in alive[i + 1:]:
                d = self.distance(a, b)
                if d <= COMM_RANGE:
                    g.add_edge(a.id, b.id, **self._link_metrics(a, b, d))
        self.graph = g

    def alive_nodes(self, include_gateways=True):
        return [n for n in self.nodes.values()
                if n.alive and (include_gateways or not n.is_gateway)]

    def gateways(self):
        return [n for n in self.nodes.values() if n.is_gateway and n.alive]

    # --------------------------------------------------------------- features
    def avg_link(self, nid, attr):
        if nid not in self.graph or self.graph.degree(nid) == 0:
            return None
        vals = [d[attr] for _, _, d in self.graph.edges(nid, data=True)]
        return sum(vals) / len(vals)

    def features(self, node):
        hist = node.energy_hist[-6:]
        drop = (hist[0] - hist[-1]) / max(1, len(hist) - 1)
        q = self.avg_link(node.id, "quality")
        loss = self.avg_link(node.id, "loss")
        return [
            node.energy,
            drop,
            q if q is not None else 0.0,
            self.graph.degree(node.id) if node.id in self.graph else 0,
            node.load,
            loss if loss is not None else 1.0,
            self.hazard_at(node.x, node.y),
            node.speed,
        ]

    def failure_probability(self, node):
        """Ground-truth per-step probability that a node starts degrading
        (unknown to the routing layer; the ML model has to learn failure
        precursors from observable features)."""
        q = self.avg_link(node.id, "quality") or 0.0
        hz = self.hazard_at(node.x, node.y)
        z = (-8.8 + 5.5 * (1 - node.energy / 100) ** 3 + 4.0 * hz
             + 1.6 * node.load + 1.2 * (1 - q))
        return sigmoid(z)

    # --------------------------------------------------------------- dynamics
    def fail_node(self, nid, reason="manual shutdown"):
        node = self.nodes[nid]
        if node.alive:
            node.alive = False
            node.failed_at = self.time
            node.fail_reason = reason
        return node

    def revive_node(self, nid):
        node = self.nodes[nid]
        node.alive = True
        node.failed_at = None
        node.fail_reason = None
        node.health = 1.0
        node.degrading = 0
        node.energy = max(node.energy, 60.0)
        node.energy_hist = [node.energy]
        return node

    def add_disaster(self, x, y, radius=300, intensity=0.9):
        """A disaster (earthquake / flood) strikes: nodes near the epicentre may
        be destroyed immediately and the zone remains hazardous for a while."""
        self.hazards.append({"x": x, "y": y, "radius": radius, "intensity": intensity})
        events = []
        for node in self.alive_nodes(include_gateways=False):
            d = math.hypot(node.x - x, node.y - y)
            if d < radius and self.rng.random() < intensity * 0.35 * (1 - d / radius):
                self.fail_node(node.id, "destroyed by disaster")
                events.append(f"Node {node.id} destroyed by disaster")
        self.rebuild_links()
        return events

    def _move(self, node):
        if node.target is None or math.hypot(node.x - node.target[0], node.y - node.target[1]) < node.speed:
            node.target = (self.rng.uniform(30, AREA_SIZE - 30), self.rng.uniform(30, AREA_SIZE - 30))
        dx, dy = node.target[0] - node.x, node.target[1] - node.y
        dist = math.hypot(dx, dy) or 1
        node.x += node.speed * dx / dist
        node.y += node.speed * dy / dist

    def step(self):
        """Advance the network by one time step. Returns a list of event strings."""
        self.time += 1
        events = []
        alive = self.alive_nodes()

        for node in alive:
            if node.kind == "responder":
                self._move(node)
            if not node.is_gateway:
                # background traffic: survivors near hazards call for help
                lam = 0.8 + 6 * self.hazard_at(node.x, node.y)
                node.traffic += poisson(self.rng, lam)

        for node in alive:
            node.load = min(1.0, 0.6 * node.load + 0.4 * min(1.0, node.traffic / 12))
            if not node.is_gateway:
                drain = 0.05 + 0.4 * node.load + (0.05 if node.kind == "responder" else 0)
                if node.degrading:
                    drain += 1.5                  # damaged hardware draws extra current
                    node.health *= 0.85
                node.energy = max(0.0, node.energy - drain - node.tx_energy)
            node.traffic = 0
            node.tx_energy = 0.0
            node.energy_hist.append(node.energy)
            del node.energy_hist[:-10]

        for node in alive:
            if node.is_gateway:
                continue
            if node.energy <= 0:
                self.fail_node(node.id, "battery depleted")
                events.append(f"Node {node.id} failed: battery depleted")
            elif node.degrading:
                node.degrading -= 1
                if node.degrading == 0:
                    self.fail_node(node.id, node.degrade_reason)
                    events.append(f"Node {node.id} failed: {node.degrade_reason}")
            elif self.rng.random() < self.failure_probability(node):
                hz = self.hazard_at(node.x, node.y)
                node.degrading = self.rng.randint(3, 10)
                node.degrade_reason = "structural damage" if hz > 0.3 else "hardware fault"
            elif self.rng.random() < 0.0003:
                self.fail_node(node.id, "sudden failure")
                events.append(f"Node {node.id} failed: sudden failure")

        for h in self.hazards:
            h["intensity"] *= 0.985
        self.hazards = [h for h in self.hazards if h["intensity"] > 0.05]

        self.rebuild_links()
        return events

    # ------------------------------------------------------------- reporting
    def to_dict(self):
        return {
            "time": self.time,
            "area": AREA_SIZE,
            "range": COMM_RANGE,
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "links": [{"a": a, "b": b, "quality": round(d["quality"], 3),
                       "loss": round(d["loss"], 3), "latency": round(d["latency"], 1)}
                      for a, b, d in self.graph.edges(data=True)],
            "hazards": [{k: round(v, 2) for k, v in h.items()} for h in self.hazards],
        }
