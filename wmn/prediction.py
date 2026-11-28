"""ML-based proactive failure prediction.

A classifier trained on simulated disaster-network traces estimates, for every
mesh node, the probability that it fails within the next HORIZON steps, using
only features a node can observe/report (battery, drain rate, link quality,
degree, congestion, packet loss, hazard level, mobility).
"""
import os
import random

import joblib
import pandas as pd

from .network import FEATURES, MeshNetwork, AREA_SIZE

HORIZON = 5
UNPREDICTABLE = {"destroyed by disaster", "sudden failure", "manual shutdown"}
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "models", "failure_model.pkl")


def generate_dataset(runs=40, steps=150, seed=7):
    """Run many randomised disaster simulations and record node features with
    the label 'node fails within the next HORIZON steps'."""
    rng = random.Random(seed)
    rows = []
    for run in range(runs):
        net = MeshNetwork(n_nodes=rng.randint(25, 50), n_gateways=2,
                          malicious_ratio=0.0, mobile_ratio=rng.uniform(0.1, 0.5),
                          seed=rng.randint(0, 10 ** 6))
        disasters = {rng.randint(10, steps - 20): None for _ in range(rng.randint(1, 3))}
        records = []
        for _ in range(steps):
            if net.time in disasters:
                net.add_disaster(rng.uniform(100, AREA_SIZE - 100), rng.uniform(100, AREA_SIZE - 100),
                                 radius=rng.uniform(200, 400), intensity=rng.uniform(0.5, 1.0))
            for node in net.alive_nodes(include_gateways=False):
                records.append((node.id, net.time, net.features(node)))
            net.step()
        for nid, t, feats in records:
            node = net.nodes[nid]
            label = int(node.failed_at is not None and t < node.failed_at <= t + HORIZON)
            if label and node.fail_reason in UNPREDICTABLE:
                continue      # instantaneous events have no precursors to learn from
            rows.append([run] + feats + [label])
    return pd.DataFrame(rows, columns=["run"] + FEATURES + ["will_fail"])


class FailurePredictor:
    def __init__(self, model_path=MODEL_PATH):
        self.model_path = model_path
        self.model = None
        self.name = None
        self.threshold = 0.6       # decision threshold tuned during training
        self.load()

    def load(self):
        if os.path.exists(self.model_path):
            bundle = joblib.load(self.model_path)
            self.model = bundle["model"]
            self.name = bundle.get("name", type(self.model).__name__)
            self.threshold = bundle.get("threshold", 0.6)
            if hasattr(self.model, "n_jobs"):
                self.model.n_jobs = 1     # small per-step batches: threads only add overhead
        return self.model is not None

    @property
    def available(self):
        return self.model is not None

    def predict(self, net):
        """Returns {node_id: failure probability} for alive non-gateway nodes."""
        if self.model is None:
            return {}
        nodes = net.alive_nodes(include_gateways=False)
        if not nodes:
            return {}
        X = pd.DataFrame([net.features(n) for n in nodes], columns=FEATURES)
        probs = self.model.predict_proba(X)[:, 1]
        return {n.id: float(p) for n, p in zip(nodes, probs)}
