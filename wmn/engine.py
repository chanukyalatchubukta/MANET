"""The complete disaster-response communication system.

mode='proposed' : adaptive multi-metric routing + ML failure prediction +
                  self-healing (backup paths, proactive rerouting, packet
                  salvaging) + trust-based security + emergency prioritisation
                  + AES-GCM encryption + congestion-aware traffic management.
mode='baseline' : conventional MANET/WMN behaviour - AODV-like hop-count
                  routing, reactive route rediscovery, FIFO drop-tail queue,
                  no trust, no prediction, no prioritisation.
"""
import itertools
import random
from collections import Counter, deque
from dataclasses import dataclass

from . import routing
from .network import MeshNetwork, STEP_MS, poisson
from .priority import (CRITICAL, HIGH, NORMAL, DEADLINE_MS, PRIORITY_NAMES,
                       TEMPLATES, MessageQueue, classify)
from .security import SecureChannel
from .trust import TrustManager

MSG_BITS = 512 * 8               # payload size of one emergency message
CAPACITY_PER_STEP = 30           # messages the mesh can inject per second
QUEUE_TIMEOUT_STEPS = 30         # messages older than this expire
ROUTE_LIFETIME = 30              # cached routes are refreshed after this
RISK_REROUTE = 0.6               # proactive reroute when predicted risk exceeds this
HELLO_DETECT_MS = 300            # baseline: break detected after 3 missed HELLOs
LINK_DETECT_MS = 20              # proposed: link-layer ACK failure feedback
MAX_SALVAGE = 2
CUSTODY_STEPS = 5                # store-and-forward: how long to hold an unroutable message
CUSTODY_SIZE = 60
LINK_STATE_COST = 0.5            # proposed: ctrl packets per node per step (topology + trust updates)
PRIORITY_MIX = [0.15, 0.25, 0.35, 0.25]
DISASTER_MIX = [0.30, 0.30, 0.25, 0.15]
QUEUE_FACTOR = {0: 0.05, 1: 0.3, 2: 1.0, 3: 1.6}   # per-hop queueing delay factor

METRIC_INFO = [
    # key, label, unit, higher_is_better
    ("pdr", "Packet Delivery Ratio", "%", True),
    ("critical_pdr", "Critical Message Delivery", "%", True),
    ("reliability", "Network Reliability (on-time delivery)", "%", True),
    ("avg_delay", "Average End-to-End Delay", "ms", False),
    ("critical_delay", "Critical Message Delay", "ms", False),
    ("throughput", "Throughput", "kbps", True),
    ("overhead", "Routing Overhead (ctrl pkts / data pkt)", "", False),
    ("recovery_time", "Average Recovery Time", "ms", False),
    ("energy", "Energy Consumed", "units", False),
    ("energy_per_packet", "Energy per Delivered Packet", "units", False),
    ("malicious_drops", "Packets Lost to Malicious Nodes", "", False),
    ("alive_end", "Nodes Alive at End", "", True),
]


@dataclass
class Message:
    mid: int
    src: int
    dst: int
    text: str
    true_priority: int
    priority: int
    created: int
    cipher: str = ""
    header: str = ""
    user: str = "auto"
    deferred_at: int = 0


class Metrics:
    def __init__(self):
        self.generated = 0
        self.delivered = 0
        self.on_time = 0
        self.gen_by_p = [0, 0, 0, 0]
        self.del_by_p = [0, 0, 0, 0]
        self.delays = []            # (true priority, delay ms)
        self.drops = Counter()
        self.control = 0.0
        self.recoveries = []
        self.route_breaks = 0
        self.proactive = 0
        self.salvaged = 0
        self.bits = 0
        self.class_total = 0
        self.class_correct = 0
        self.timeline = []


class DisasterCommSystem:
    def __init__(self, mode="proposed", predictor=None, n_nodes=40, n_gateways=2,
                 malicious_ratio=0.1, mobile_ratio=0.3, seed=42, traffic_rate=14):
        self.mode = mode
        self.params = {"n_nodes": n_nodes, "n_gateways": n_gateways,
                       "malicious_ratio": malicious_ratio, "mobile_ratio": mobile_ratio,
                       "seed": seed, "traffic_rate": traffic_rate}
        self.net = MeshNetwork(n_nodes, n_gateways, malicious_ratio, mobile_ratio, seed)
        self.rng = random.Random(seed + 1)           # channel randomness
        self.traffic_rng = random.Random(seed + 2)   # traffic generator
        self.trust = TrustManager(self.net.nodes.keys())
        self.channel = SecureChannel()
        self.predictor = predictor if mode == "proposed" else None
        self.risk_threshold = max(RISK_REROUTE, getattr(predictor, "threshold", RISK_REROUTE))
        self.queue = MessageQueue(prioritised=self.proposed, max_size=3 * CAPACITY_PER_STEP)
        self.routes = {}
        self.custody = []
        self.risk = {}
        self.metrics = Metrics()
        self.initial_energy = sum(n.energy for n in self.net.nodes.values() if not n.is_gateway)
        self.events = deque(maxlen=300)
        self.recent = deque(maxlen=60)
        self._ids = itertools.count(1)
        self.boost_until = -1
        self.update_risk()

    @property
    def proposed(self):
        return self.mode == "proposed"

    def log(self, text, kind="info"):
        self.events.appendleft({"t": self.net.time, "text": text, "kind": kind})

    def update_risk(self):
        self.risk = self.predictor.predict(self.net) if self.predictor else {}

    # ================================================================ routing
    def _compute(self, src, dst, priority, exclude=()):
        if not self.proposed:
            return routing.hop_count_route(self.net, src, dst), None
        trust = self.trust.all_trust()
        primary = routing.adaptive_route(self.net, src, dst, trust, self.risk, priority, exclude)
        return primary, routing.backup_route(self.net, primary, trust, self.risk, priority)

    def _store(self, key, primary, backup, priority):
        if primary:
            old = self.routes.get(key, {})
            self.routes[key] = {"primary": primary, "backup": backup, "priority": priority,
                                "born": old.get("born", self.net.time),
                                "used": old.get("used", self.net.time)}
        else:
            self.routes.pop(key, None)

    def _repair(self, key, entry):
        """Self-healing after a route break. Returns (path, recovery_ms)."""
        src, dst = key
        n_alive = len(self.net.graph)
        self.metrics.route_breaks += 1
        if self.proposed and routing.route_valid(self.net, entry["backup"]):
            path = entry["backup"]
            trust = self.trust.all_trust()
            backup = routing.backup_route(self.net, path, trust, self.risk, entry["priority"])
            recovery = LINK_DETECT_MS + 5
            self.metrics.control += 1                      # route-error notification
            how = "switched to backup path"
        elif self.proposed:
            path, backup = self._compute(src, dst, entry["priority"])
            recovery = LINK_DETECT_MS + (2 * routing.path_latency(self.net, path) if path else 0)
            self.metrics.control += 2 * len(path) if path else 0
            how = "local route repair"
        else:
            path, backup = self._compute(src, dst, entry["priority"])
            recovery = HELLO_DETECT_MS + (2 * routing.path_latency(self.net, path) if path else 0)
            self.metrics.control += n_alive + (len(path) if path else 0)   # RREQ flood + RREP
            how = "route rediscovery (flooding)"
        self._store(key, path, backup, entry["priority"])
        if path:
            self.metrics.recoveries.append(recovery)
            self.log(f"Route {src}->{dst} broken: {how} in {recovery:.0f} ms", "heal")
        return path, (recovery if path else 0.0)

    def get_route(self, src, dst, priority):
        key = (src, dst)
        entry = self.routes.get(key)
        if entry is None or self.net.time - entry["born"] > ROUTE_LIFETIME:
            self.routes.pop(key, None)
            primary, backup = self._compute(src, dst, priority)
            setup = len(primary) if primary else 0
            # baseline floods a route request; proposed computes the route from
            # its link-state table (dissemination cost is charged every step)
            self.metrics.control += setup if self.proposed else len(self.net.graph) + setup
            self._store(key, primary, backup, priority)
            return primary, 0.0
        entry["used"] = self.net.time
        if routing.route_valid(self.net, entry["primary"]):
            return entry["primary"], 0.0
        return self._repair(key, entry)

    def _maintain_routes(self):
        """Proposed only: heal broken routes immediately and proactively move
        traffic away from nodes predicted to fail or found untrustworthy."""
        trust = self.trust.all_trust()
        for key, entry in list(self.routes.items()):
            if self.net.time - entry["used"] > 10:        # inactive route: let it expire
                del self.routes[key]
                continue
            path = entry["primary"]
            if not routing.route_valid(self.net, path):
                self._repair(key, entry)
                continue
            inter = path[1:-1]
            risky = [n for n in inter if self.risk.get(n, 0) > self.risk_threshold]
            untrusted = [n for n in inter if trust[n] < routing.TRUST_THRESHOLD]
            if risky or untrusted:
                new, backup = self._compute(key[0], key[1], entry["priority"])
                if new and new != path:
                    self._store(key, new, backup, entry["priority"])
                    self.metrics.proactive += 1
                    self.metrics.control += len(new)
                    why = (f"untrusted node(s) {untrusted}" if untrusted
                           else f"predicted failure of node(s) {risky}")
                    self.log(f"Proactive reroute {key[0]}->{key[1]} avoiding {why}", "predict")

    # ================================================================ traffic
    def submit(self, src, dst, text, true_priority=None, priority=None, user="auto"):
        detected = classify(text)
        true_p = detected if true_priority is None else true_priority
        if self.proposed:
            prio = detected if priority is None else priority
            if user == "auto":
                self.metrics.class_total += 1
                self.metrics.class_correct += int(detected == true_p)
        else:
            prio = NORMAL
        msg = Message(next(self._ids), src, dst, text, true_p, prio, self.net.time, user=user)
        msg.header = f"{msg.mid}|{src}|{dst}|{prio}"
        msg.cipher = self.channel.encrypt(text, msg.header)
        self.metrics.generated += 1
        self.metrics.gen_by_p[true_p] += 1
        return msg

    def enqueue(self, msg):
        dropped = self.queue.push(msg)
        if dropped is not None:
            self._drop(dropped, "queue overflow (congestion)", [])

    def generate_traffic(self):
        boosted = self.net.time <= self.boost_until
        rate = self.params["traffic_rate"] * (2.5 if boosted else 1)
        sources = [n.id for n in self.net.alive_nodes(include_gateways=False)]
        gws = [g.id for g in self.net.gateways()]
        if len(sources) < 2:
            return
        for _ in range(poisson(self.traffic_rng, rate)):
            src = self.traffic_rng.choice(sources)
            if gws and self.traffic_rng.random() < 0.7:
                dst = self.traffic_rng.choice(gws)
            else:
                dst = self.traffic_rng.choice([s for s in sources if s != src])
            p = self.traffic_rng.choices(range(4), DISASTER_MIX if boosted else PRIORITY_MIX)[0]
            text = self.traffic_rng.choice(TEMPLATES[p])
            self.enqueue(self.submit(src, dst, text, true_priority=p))

    def _process_queue(self):
        served = 0
        # store-and-forward: retry messages held in custody (no safe route earlier)
        retry, self.custody = self.custody, []
        for msg in retry:
            if self.transmit(msg, defer=True) is None:
                if self.net.time - msg.deferred_at >= CUSTODY_STEPS:
                    self._drop(msg, "no route to destination", [])
                else:
                    self.custody.append(msg)
            else:
                served += 1
        while served < CAPACITY_PER_STEP and len(self.queue):
            msg = self.queue.pop()
            if self.net.time - msg.created > QUEUE_TIMEOUT_STEPS:
                self._drop(msg, "expired in queue", [])
                continue
            if self.transmit(msg, defer=self.proposed) is None:
                if len(self.custody) < CUSTODY_SIZE:
                    msg.deferred_at = self.net.time
                    self.custody.append(msg)
                else:
                    self._drop(msg, "no route to destination", [])
                continue
            served += 1

    # =========================================================== transmission
    def _drop(self, msg, reason, path):
        self.metrics.drops[reason.split(" node")[0] if "malicious" in reason else reason] += 1
        result = self._result(msg, False, reason, path, None)
        self.recent.appendleft(result)
        return result

    def _result(self, msg, delivered, reason, path, delay, recovery=0.0, decrypted=None):
        return {
            "mid": msg.mid, "src": msg.src, "dst": msg.dst, "user": msg.user,
            "text": msg.text, "priority": PRIORITY_NAMES[msg.true_priority],
            "assigned_priority": PRIORITY_NAMES[msg.priority],
            "delivered": delivered, "reason": reason, "path": list(path or []),
            "hops": max(0, len(path or []) - 1),
            "delay_ms": round(delay, 1) if delay is not None else None,
            "recovery_ms": round(recovery, 1), "cipher": msg.cipher,
            "decrypted": decrypted, "time": self.net.time,
        }

    def _salvage(self, path, i, bad, msg):
        """Proposed only: the node before a failure point finds a detour."""
        start = path[i]
        exclude = set(path[:i]) | {bad}
        alt, _ = self._compute(start, msg.dst, msg.priority, exclude=exclude)
        if not alt:
            return None
        self.metrics.salvaged += 1
        self.metrics.control += len(alt)
        return path[:i] + alt

    def transmit(self, msg, defer=False):
        """Deliver msg over the mesh. Returns a result dict, or None when the
        message was deferred (no safe route yet, store-and-forward)."""
        net = self.net
        if not net.nodes[msg.src].alive:
            return self._drop(msg, "source node failed", [])
        if not net.nodes[msg.dst].alive:
            return self._drop(msg, "destination node failed", [])
        path, recovery = self.get_route(msg.src, msg.dst, msg.priority)
        if not path:
            if defer:
                return None
            return self._drop(msg, "no route to destination", [])

        path = list(path)
        delay = (net.time - msg.created) * STEP_MS + recovery
        salvages = 0
        i = 0
        while i < len(path) - 1:
            u, v = path[i], path[i + 1]
            nu = net.nodes[u]

            # ---- packet-dropping attack at an intermediate node
            if i > 0 and nu.is_malicious:
                drop_p = 1.0 if nu.behavior == "blackhole" else 0.5
                if self.rng.random() < drop_p:
                    if self.proposed:
                        self.trust.observe(u, False)          # watchdog at path[i-1]
                        new = self._salvage(path, i - 1, u, msg) if salvages < MAX_SALVAGE else None
                        if new:
                            salvages += 1
                            path = new
                            i -= 1
                            delay += LINK_DETECT_MS
                            continue
                    return self._drop(msg, f"dropped by malicious node {u}", path[:i + 1])
            if i > 0 and self.proposed:
                self.trust.observe(u, True)

            # ---- wireless transmission with ARQ retries
            link = net.graph[u][v]
            max_tx = (3 if msg.priority <= HIGH else 2) if self.proposed else 2
            sent = False
            attempts = 0
            while attempts < max_tx and not sent:
                attempts += 1
                delay += link["latency"]
                sent = self.rng.random() > link["loss"]
            nu.tx_energy += 0.02 * attempts
            nu.traffic += attempts
            if not sent:
                new = self._salvage(path, i, v, msg) if self.proposed and salvages < MAX_SALVAGE else None
                if new:
                    salvages += 1
                    path = new
                    delay += LINK_DETECT_MS
                    continue
                return self._drop(msg, "link failure / packet loss", path[:i + 1])

            # ---- congestion at the receiving node
            nv = net.nodes[v]
            nv.traffic += 1
            if not nv.is_gateway:
                overflow = max(0.0, nv.load - 0.8) * 2
                protected = self.proposed and msg.priority <= HIGH
                if overflow and not protected and self.rng.random() < overflow:
                    return self._drop(msg, "buffer overflow (congestion)", path[:i + 2])
                delay += 60 * nv.load * (QUEUE_FACTOR[msg.priority] if self.proposed else 1.0)
            i += 1

        # ---- delivered: verify & decrypt at destination
        plain = self.channel.decrypt(msg.cipher, msg.header)
        m = self.metrics
        m.delivered += 1
        m.del_by_p[msg.true_priority] += 1
        m.delays.append((msg.true_priority, delay))
        m.bits += MSG_BITS
        if delay <= DEADLINE_MS[msg.true_priority]:
            m.on_time += 1
        result = self._result(msg, True, "delivered", path, delay, recovery, plain)
        self.recent.appendleft(result)
        return result

    def send_now(self, src, dst, text, priority=None, user="operator"):
        """Send a single message immediately (used by the web dashboard)."""
        msg = self.submit(src, dst, text, priority=priority, user=user)
        result = self.transmit(msg)
        result["backup"] = (self.routes.get((src, dst)) or {}).get("backup") or []
        return result

    # ============================================================== simulation
    def _probe_trust(self):
        """Periodic watchdog probes that expose packet-dropping nodes."""
        nodes = self.net.alive_nodes(include_gateways=False)
        for node in self.rng.sample(nodes, min(6, len(nodes))):
            if node.behavior == "blackhole":
                ok = self.rng.random() > 0.9
            elif node.behavior == "grayhole":
                ok = self.rng.random() > 0.5
            else:
                ok = self.rng.random() > 0.03
            self.trust.observe(node.id, ok)
            self.metrics.control += 2

    def trigger_disaster(self, x, y, radius=300, intensity=0.9):
        events = self.net.add_disaster(x, y, radius, intensity)
        self.boost_until = self.net.time + 25
        self.log(f"DISASTER at ({x:.0f},{y:.0f}) r={radius:.0f} m, intensity {intensity:.2f}", "disaster")
        for e in events:
            self.log(e, "fail")
        if self.proposed:
            self.update_risk()
            self._maintain_routes()
        return events

    def step(self, auto_traffic=True):
        events = self.net.step()
        for e in events:
            self.log(e, "fail")
        if self.proposed:
            self.trust.age()
            self.update_risk()
            self._probe_trust()
            self._maintain_routes()
            self.metrics.control += LINK_STATE_COST * len(self.net.graph)
        if auto_traffic:
            self.generate_traffic()
        self._process_queue()
        m = self.metrics
        m.timeline.append({
            "t": self.net.time,
            "pdr": round(100 * m.delivered / m.generated, 2) if m.generated else 100.0,
            "alive": len(self.net.alive_nodes()),
            "queue": len(self.queue),
        })
        return events

    # ================================================================ reports
    def summary(self):
        m = self.metrics
        seconds = max(1, self.net.time) * STEP_MS / 1000
        delays = [d for _, d in m.delays]
        crit = [d for p, d in m.delays if p == CRITICAL]
        final_energy = sum(n.energy for n in self.net.nodes.values() if not n.is_gateway)
        consumed = self.initial_energy - final_energy
        return {
            "pdr": 100 * m.delivered / m.generated if m.generated else 0.0,
            "critical_pdr": 100 * m.del_by_p[CRITICAL] / m.gen_by_p[CRITICAL] if m.gen_by_p[CRITICAL] else 0.0,
            "reliability": 100 * m.on_time / m.generated if m.generated else 0.0,
            "avg_delay": sum(delays) / len(delays) if delays else 0.0,
            "critical_delay": sum(crit) / len(crit) if crit else 0.0,
            "throughput": m.bits / seconds / 1000,
            "overhead": m.control / m.delivered if m.delivered else 0.0,
            "recovery_time": sum(m.recoveries) / len(m.recoveries) if m.recoveries else 0.0,
            "energy": consumed,
            "energy_per_packet": consumed / m.delivered if m.delivered else 0.0,
            "malicious_drops": m.drops.get("dropped by malicious", 0),
            "alive_end": len(self.net.alive_nodes()),
            # extra details
            "generated": m.generated,
            "delivered": m.delivered,
            "route_breaks": m.route_breaks,
            "proactive_reroutes": m.proactive,
            "salvaged": m.salvaged,
            "drops": dict(m.drops),
            "pdr_by_priority": [round(100 * d / g, 2) if g else 0.0
                                for d, g in zip(m.del_by_p, m.gen_by_p)],
            "classification_accuracy": (100 * m.class_correct / m.class_total
                                        if m.class_total else None),
        }

    def state(self):
        data = self.net.to_dict()
        trust = self.trust.all_trust()
        for node in data["nodes"]:
            nid = node["id"]
            node["trust"] = round(trust[nid], 3)
            node["trust_status"] = self.trust.status(nid)
            node["risk"] = round(self.risk.get(nid, 0.0), 3)
        s = self.summary()
        data["summary"] = {k: (round(v, 2) if isinstance(v, float) else v) for k, v in s.items()}
        data["mode"] = self.mode
        data["queue"] = len(self.queue)
        data["events"] = list(self.events)[:40]
        data["recent"] = list(self.recent)[:15]
        data["timeline"] = self.metrics.timeline[-120:]
        data["params"] = self.params
        data["key_fingerprint"] = self.channel.fingerprint
        data["risk_threshold"] = round(self.risk_threshold, 3)
        return data
