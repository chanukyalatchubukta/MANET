"""End-to-end tests: core modules and every Flask page / API endpoint.

Run:  python -m pytest tests -q      (or: python tests/test_app.py)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wmn.evaluation import compare                     # noqa: E402
from wmn.priority import CRITICAL, HIGH, LOW, NORMAL, MessageQueue, classify  # noqa: E402
from wmn.security import SecureChannel                 # noqa: E402
from wmn.trust import TrustManager                     # noqa: E402


def test_priority_classifier():
    assert classify("SOS trapped under building") == CRITICAL
    assert classify("Need medical supplies at camp") == HIGH
    assert classify("Routine check-in") == LOW
    assert classify("Team reached the sector") == NORMAL


def test_priority_queue_order_and_eviction():
    class M:
        def __init__(self, p):
            self.priority = p
    q = MessageQueue(prioritised=True, max_size=2)
    q.push(M(LOW))
    q.push(M(NORMAL))
    dropped = q.push(M(CRITICAL))          # full: lowest priority is evicted
    assert dropped.priority == LOW
    assert q.pop().priority == CRITICAL


def test_encryption_detects_tampering():
    ch = SecureChannel()
    token = ch.encrypt("SOS", "1|2|3|0")
    assert ch.decrypt(token, "1|2|3|0") == "SOS"
    assert ch.decrypt(token, "1|2|3|3") is None     # header (priority) modified


def test_trust_isolates_packet_dropper():
    tm = TrustManager([1, 2])
    for _ in range(10):
        tm.observe(1, False)
        tm.observe(2, True)
    assert tm.status(1) == "malicious"
    assert tm.status(2) == "trusted"


def test_proposed_beats_baseline():
    from wmn.prediction import FailurePredictor
    res = compare({"steps": 80, "seed": 3}, FailurePredictor())
    r = res["results"]
    assert r["proposed"]["pdr"] > r["baseline"]["pdr"]
    assert r["proposed"]["critical_delay"] < r["baseline"]["critical_delay"]


def test_web_app_end_to_end():
    import app as webapp
    c = webapp.app.test_client()
    assert c.get("/").status_code == 302                         # login required
    r = c.post("/login", data={"username": "admin", "password": "admin123"})
    assert r.status_code == 302
    for page in ("/", "/trust", "/prediction", "/evaluation", "/history", "/about"):
        assert c.get(page).status_code == 200, page

    state = c.get("/api/state").get_json()
    assert state["nodes"] and "summary" in state
    state = c.post("/api/step", json={"steps": 5}).get_json()
    assert state["time"] >= 5

    res = c.post("/api/send", json={"src": 5, "dst": 0, "text": "SOS trapped", "priority": "auto"}).get_json()
    assert res["result"]["assigned_priority"] == "CRITICAL"
    assert res["result"]["cipher"]

    assert c.post("/api/disaster", json={"x": 500, "y": 500}).status_code == 200
    assert c.post("/api/node/6/attack").status_code == 200
    assert c.post("/api/node/6/toggle").status_code == 200
    assert c.post("/api/node/0/toggle").status_code == 400          # gateways protected
    assert c.post("/api/classify", json={"text": "evacuate now"}).get_json()["name"] == "HIGH"
    assert c.post("/api/reset", json={"n_nodes": 20}).status_code == 200

    r = c.post("/evaluation", data={"n_nodes": 25, "malicious_ratio": 10, "mobile_ratio": 30,
                                    "steps": 40, "traffic_rate": 8, "disasters": 1,
                                    "intensity": 0.8, "seed": 1})
    assert r.status_code == 200 and b"Download CSV" in r.data
    assert c.get("/history").status_code == 200


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
