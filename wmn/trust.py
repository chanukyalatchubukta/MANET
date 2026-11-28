"""Trust-based security using a Beta reputation model.

Each node's neighbours act as watchdogs: they overhear whether a packet handed
to the node is forwarded (positive evidence, alpha) or silently dropped
(negative evidence, beta). Trust = alpha / (alpha + beta). Evidence ages over
time so that nodes can recover from transient faults, while persistent packet
droppers (black-hole / gray-hole attackers) fall below the isolation threshold.
"""

PRIOR_ALPHA = 4.0
PRIOR_BETA = 1.0
DROP_PENALTY = 3.0      # a dropped packet weighs more than a forwarded one
TRUSTED = 0.6
SUSPICIOUS = 0.4


class TrustManager:
    def __init__(self, node_ids, decay=0.99):
        self.decay = decay
        self.alpha = {n: PRIOR_ALPHA for n in node_ids}
        self.beta = {n: PRIOR_BETA for n in node_ids}
        self.forwarded = {n: 0 for n in node_ids}
        self.dropped = {n: 0 for n in node_ids}

    def observe(self, nid, forwarded, weight=1.0):
        if forwarded:
            self.alpha[nid] += weight
            self.forwarded[nid] += 1
        else:
            self.beta[nid] += DROP_PENALTY * weight
            self.dropped[nid] += 1

    def age(self):
        """Old evidence slowly decays back towards the prior."""
        for n in self.alpha:
            self.alpha[n] = PRIOR_ALPHA + self.decay * (self.alpha[n] - PRIOR_ALPHA)
            self.beta[n] = PRIOR_BETA + self.decay * (self.beta[n] - PRIOR_BETA)

    def trust(self, nid):
        a, b = self.alpha[nid], self.beta[nid]
        return a / (a + b)

    def all_trust(self):
        return {n: self.trust(n) for n in self.alpha}

    def status(self, nid):
        t = self.trust(nid)
        if t >= TRUSTED:
            return "trusted"
        if t >= SUSPICIOUS:
            return "suspicious"
        return "malicious"

    def detection_report(self, nodes):
        """Compare trust classification against ground truth behaviour."""
        tp = fp = fn = tn = 0
        for nid, node in nodes.items():
            if node.is_gateway:
                continue
            flagged = self.status(nid) == "malicious"
            if node.is_malicious and flagged:
                tp += 1
            elif node.is_malicious:
                fn += 1
            elif flagged:
                fp += 1
            else:
                tn += 1
        return {
            "true_positive": tp, "false_positive": fp,
            "false_negative": fn, "true_negative": tn,
            "detection_rate": 100.0 * tp / (tp + fn) if tp + fn else 100.0,
            "false_positive_rate": 100.0 * fp / (fp + tn) if fp + tn else 0.0,
        }
