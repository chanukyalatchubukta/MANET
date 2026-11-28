"""Command-line experiment runner: baseline vs proposed, results saved for the report.

Usage:  python run_experiments.py [--seeds 5] [--steps 150]

Outputs (static/results/):
  comparison_table.csv   mean ± std of every metric over all seeds
  chart_*.png            comparison charts of the first seed
  sweep_malicious.png    PDR/delay vs malicious ratio
"""
import argparse
import base64
import csv
import os
import statistics

from wmn.engine import METRIC_INFO
from wmn.evaluation import DEFAULT_PARAMS, compare, comparison_charts, sweep, sweep_chart
from wmn.prediction import FailurePredictor

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "results")


def save_png(b64, name):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(base64.b64decode(b64))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--steps", type=int, default=DEFAULT_PARAMS["steps"])
    args = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    predictor = FailurePredictor()

    runs = []
    for i in range(args.seeds):
        seed = 42 + i * 17
        print(f"Running scenario with seed {seed} ...")
        res = compare({"seed": seed, "steps": args.steps}, predictor)
        runs.append(res)
        if i == 0:
            for j, (title, img) in enumerate(comparison_charts(res).items()):
                save_png(img, f"chart_{j + 1}.png")

    path = os.path.join(OUT, "comparison_table.csv")
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["metric", "unit", "conventional_mean", "conventional_std",
                    "proposed_mean", "proposed_std", "change_percent"])
        print(f"\n{'Metric':45s} {'Conventional':>14s} {'Proposed':>14s} {'Change':>8s}")
        for key, label, unit, _ in METRIC_INFO:
            b = [r["results"]["baseline"][key] for r in runs]
            p = [r["results"]["proposed"][key] for r in runs]
            bm, pm = statistics.mean(b), statistics.mean(p)
            bs = statistics.stdev(b) if len(b) > 1 else 0.0
            ps = statistics.stdev(p) if len(p) > 1 else 0.0
            change = (pm - bm) / abs(bm) * 100 if bm else 0.0
            w.writerow([label, unit, round(bm, 3), round(bs, 3), round(pm, 3), round(ps, 3), round(change, 2)])
            print(f"{label:45s} {bm:9.2f}±{bs:<5.1f}{pm:9.2f}±{ps:<5.1f}{change:+7.1f}%")

    print("\nSweeping malicious-node ratio ...")
    rows = sweep("malicious_ratio", [0.0, 0.1, 0.2, 0.3, 0.4], {"steps": args.steps}, predictor)
    for j, img in enumerate(sweep_chart(rows, "malicious_ratio", "Malicious node ratio").values()):
        save_png(img, f"sweep_malicious_{j + 1}.png")
    print(f"\nResults written to {OUT}")


if __name__ == "__main__":
    main()
