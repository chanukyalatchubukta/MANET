"""Performance evaluation: conventional (baseline) vs proposed system under an
identical disaster scenario (same topology, same disasters, same traffic)."""
import base64
import io
import random

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from .engine import METRIC_INFO, DisasterCommSystem
from .network import AREA_SIZE

DEFAULT_PARAMS = {
    "n_nodes": 40, "n_gateways": 2, "malicious_ratio": 0.15, "mobile_ratio": 0.3,
    "steps": 150, "traffic_rate": 14, "disasters": 2, "intensity": 0.9, "seed": 42,
}
COLORS = {"baseline": "#9aa5b1", "proposed": "#2b6cb0"}
LABELS = {"baseline": "Conventional WMN (AODV)", "proposed": "Proposed Intelligent WMN"}


def disaster_schedule(p):
    rng = random.Random(p["seed"] + 99)
    steps = p["steps"]
    sched = {}
    for i in range(p["disasters"]):
        t = int(steps * (0.2 + 0.6 * i / max(1, p["disasters"])))
        sched[t] = (rng.uniform(200, AREA_SIZE - 200), rng.uniform(200, AREA_SIZE - 200),
                    rng.uniform(250, 350), p["intensity"] * (1.0 if i == 0 else 0.7))
    return sched


def run_scenario(mode, params, predictor=None):
    p = {**DEFAULT_PARAMS, **params}
    system = DisasterCommSystem(mode, predictor, p["n_nodes"], p["n_gateways"],
                                p["malicious_ratio"], p["mobile_ratio"], p["seed"],
                                p["traffic_rate"])
    sched = disaster_schedule(p)
    for t in range(p["steps"]):
        if t in sched:
            system.trigger_disaster(*sched[t])
        system.step()
    summary = system.summary()
    summary["trust_detection"] = system.trust.detection_report(system.net.nodes) if mode == "proposed" else None
    return summary, system.metrics.timeline


def compare(params, predictor=None):
    p = {**DEFAULT_PARAMS, **params}
    out = {"params": p, "results": {}, "timeline": {}}
    for mode in ("baseline", "proposed"):
        summary, timeline = run_scenario(mode, p, predictor)
        out["results"][mode] = summary
        out["timeline"][mode] = timeline
    table = []
    for key, label, unit, higher in METRIC_INFO:
        b, pr = out["results"]["baseline"][key], out["results"]["proposed"][key]
        change = (pr - b) / abs(b) * 100 if b else 0.0
        better = (pr > b) if higher else (pr < b)
        table.append({"key": key, "label": label, "unit": unit, "baseline": b,
                      "proposed": pr, "change": change, "better": better or pr == b})
    out["table"] = table
    return out


def sweep(param, values, params, predictor=None):
    """Run the comparison across a range of one parameter (e.g. malicious_ratio)."""
    rows = []
    for v in values:
        res = compare({**params, param: v}, predictor)
        rows.append({"value": v,
                     "baseline": res["results"]["baseline"],
                     "proposed": res["results"]["proposed"]})
    return rows


# ------------------------------------------------------------------ charts
def _fig_to_b64(fig):
    buf = io.BytesIO()
    fig.tight_layout()
    fig.savefig(buf, format="png", dpi=110)
    plt.close(fig)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _style(ax):
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=0.3)


def comparison_charts(result):
    res = result["results"]
    charts = {}

    groups = [("Delivery & reliability (%)", ["pdr", "critical_pdr", "reliability"],
               ["PDR", "Critical PDR", "Reliability"]),
              ("Delay (ms)", ["avg_delay", "critical_delay", "recovery_time"],
               ["Avg delay", "Critical delay", "Recovery time"]),
              ("Throughput (kbps)", ["throughput"], ["Throughput"]),
              ("Overhead & energy", ["overhead", "energy_per_packet"],
               ["Ctrl pkts / data pkt", "Energy / packet"])]
    for title, keys, names in groups:
        fig, ax = plt.subplots(figsize=(5.2, 3.4))
        x = range(len(keys))
        w = 0.38
        for j, mode in enumerate(("baseline", "proposed")):
            vals = [res[mode][k] for k in keys]
            bars = ax.bar([i + (j - 0.5) * w for i in x], vals, w,
                          label=LABELS[mode], color=COLORS[mode])
            ax.bar_label(bars, fmt="%.1f", fontsize=7, padding=2)
        top = max(max(res[m][k] for k in keys) for m in ("baseline", "proposed"))
        ax.set_ylim(0, (top or 1) * 1.3)
        ax.set_xticks(list(x), names)
        ax.set_title(title, fontsize=11)
        ax.legend(fontsize=7, frameon=False)
        _style(ax)
        charts[title] = _fig_to_b64(fig)

    fig, ax = plt.subplots(figsize=(5.2, 3.4))
    x = range(4)
    w = 0.38
    for j, mode in enumerate(("baseline", "proposed")):
        bars = ax.bar([i + (j - 0.5) * w for i in x], res[mode]["pdr_by_priority"], w,
                      label=LABELS[mode], color=COLORS[mode])
        ax.bar_label(bars, fmt="%.0f", fontsize=7, padding=2)
    ax.set_xticks(list(x), ["Critical", "High", "Normal", "Low"])
    ax.set_ylim(0, 130)
    ax.set_title("Delivery ratio by message priority (%)", fontsize=11)
    ax.legend(fontsize=7, frameon=False)
    _style(ax)
    charts["Delivery by priority"] = _fig_to_b64(fig)

    fig, ax = plt.subplots(figsize=(5.2, 3.4))
    for mode in ("baseline", "proposed"):
        tl = result["timeline"][mode]
        ax.plot([r["t"] for r in tl], [r["pdr"] for r in tl], label=LABELS[mode],
                color=COLORS[mode], lw=2)
    for t in disaster_schedule(result["params"]):
        ax.axvline(t, color="#c53030", ls="--", lw=1)
    ax.set_xlabel("Time (s)  -  red lines: disaster events")
    ax.set_ylabel("Cumulative PDR (%)")
    ax.set_title("Packet delivery ratio over time", fontsize=11)
    ax.legend(fontsize=7, frameon=False)
    _style(ax)
    charts["PDR over time"] = _fig_to_b64(fig)
    return charts


def sweep_chart(rows, param, label):
    charts = {}
    for key, title in (("pdr", "Packet Delivery Ratio (%)"), ("avg_delay", "Average Delay (ms)")):
        fig, ax = plt.subplots(figsize=(5.2, 3.4))
        for mode in ("baseline", "proposed"):
            ax.plot([r["value"] for r in rows], [r[mode][key] for r in rows], "o-",
                    color=COLORS[mode], label=LABELS[mode], lw=2)
        ax.set_xlabel(label)
        ax.set_title(f"{title} vs {label}", fontsize=11)
        ax.legend(fontsize=7, frameon=False)
        _style(ax)
        charts[f"{title} vs {label}"] = _fig_to_b64(fig)
    return charts
