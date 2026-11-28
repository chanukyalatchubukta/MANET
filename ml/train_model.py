"""Train the node-failure prediction model.

Usage:  python -m ml.train_model            (full training)
        python -m ml.train_model --quick    (smaller dataset, faster)

Outputs
  data/failure_dataset.csv          generated training data
  models/failure_model.pkl          best model (used by the web app)
  models/metrics.json               comparison of all models
  static/results/*.png              confusion matrix, ROC curve, feature importance
"""
import argparse
import json
import os
import sys

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from wmn.network import FEATURES                      # noqa: E402
from wmn.prediction import MODEL_PATH, generate_dataset  # noqa: E402

DATA_PATH = os.path.join(BASE_DIR, "data", "failure_dataset.csv")
METRICS_PATH = os.path.join(BASE_DIR, "models", "metrics.json")
RESULTS_DIR = os.path.join(BASE_DIR, "static", "results")


def build_models():
    return {
        "Logistic Regression": make_pipeline(
            StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=1000)),
        "Random Forest": RandomForestClassifier(
            n_estimators=150, max_depth=12, min_samples_leaf=5,
            class_weight="balanced_subsample", n_jobs=-1, random_state=42),
        "Gradient Boosting": GradientBoostingClassifier(
            n_estimators=150, max_depth=3, learning_rate=0.1, random_state=42),
    }


def best_threshold(y, prob):
    """Decision threshold that maximises F1 (models are imbalanced-aware)."""
    best_t, best_f = 0.5, -1
    for t in np.linspace(0.05, 0.95, 91):
        f = f1_score(y, prob >= t, zero_division=0)
        if f > best_f:
            best_t, best_f = t, f
    return float(best_t)


def train(quick=False, verbose=True):
    say = print if verbose else (lambda *a, **k: None)
    os.makedirs(os.path.dirname(DATA_PATH), exist_ok=True)
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    os.makedirs(RESULTS_DIR, exist_ok=True)

    say("[1/4] Generating dataset from disaster simulations ...")
    df = generate_dataset(runs=15 if quick else 40, steps=120 if quick else 150)
    df.to_csv(DATA_PATH, index=False)
    say(f"      {len(df)} samples, failure rate {df.will_fail.mean() * 100:.2f}%")

    X, y, groups = df[FEATURES], df["will_fail"].values, df["run"].values
    split = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42)
    tr, te = next(split.split(X, y, groups))
    X_tr, X_te, y_tr, y_te = X.iloc[tr], X.iloc[te], y[tr], y[te]
    # keep a validation part of the training runs for threshold tuning
    vsplit = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=1)
    fit_i, val_i = next(vsplit.split(X_tr, y_tr, groups[tr]))

    say("[2/4] Training and comparing models ...")
    results, fitted = {}, {}
    for name, model in build_models().items():
        if name == "Gradient Boosting":       # no class_weight: use sample weights
            w = np.where(y_tr[fit_i] == 1, (y_tr == 0).sum() / max(1, (y_tr == 1).sum()), 1.0)
            model.fit(X_tr.iloc[fit_i], y_tr[fit_i], sample_weight=w)
        else:
            model.fit(X_tr.iloc[fit_i], y_tr[fit_i])
        thr = best_threshold(y_tr[val_i], model.predict_proba(X_tr.iloc[val_i])[:, 1])
        prob = model.predict_proba(X_te)[:, 1]
        pred = prob >= thr
        results[name] = {
            "accuracy": accuracy_score(y_te, pred),
            "precision": precision_score(y_te, pred, zero_division=0),
            "recall": recall_score(y_te, pred, zero_division=0),
            "f1": f1_score(y_te, pred, zero_division=0),
            "roc_auc": roc_auc_score(y_te, prob),
            "threshold": thr,
        }
        fitted[name] = (model, prob, pred)
        r = results[name]
        say(f"      {name:20s} acc={r['accuracy']:.3f} prec={r['precision']:.3f} "
            f"rec={r['recall']:.3f} f1={r['f1']:.3f} auc={r['roc_auc']:.3f}")

    best = max(results, key=lambda n: (results[n]["roc_auc"] + results[n]["f1"]))
    say(f"[3/4] Best model: {best}")
    model, prob, pred = fitted[best]
    joblib.dump({"model": model, "name": best, "features": FEATURES,
                 "threshold": results[best]["threshold"]}, MODEL_PATH)
    with open(METRICS_PATH, "w") as f:
        json.dump({"best": best, "models": results, "samples": int(len(df)),
                   "positive_rate": float(df.will_fail.mean()),
                   "features": FEATURES}, f, indent=2)

    say("[4/4] Saving plots ...")
    _plots(best, model, fitted, y_te)
    say(f"Model saved to {MODEL_PATH}")
    return results


def _plots(best, model, fitted, y_te):
    cm = confusion_matrix(y_te, fitted[best][2])
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    ax.imshow(cm, cmap="Blues")
    for (r, c), v in np.ndenumerate(cm):
        ax.text(c, r, str(v), ha="center", va="center",
                color="white" if v > cm.max() / 2 else "black", fontsize=12)
    ax.set_xticks([0, 1], ["Stays up", "Fails"])
    ax.set_yticks([0, 1], ["Stays up", "Fails"])
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(f"Confusion Matrix - {best}")
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS_DIR, "confusion_matrix.png"), dpi=120)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(4.8, 3.8))
    for name, (_, prob, _) in fitted.items():
        fpr, tpr, _ = roc_curve(y_te, prob)
        ax.plot(fpr, tpr, label=f"{name} (AUC {roc_auc_score(y_te, prob):.3f})")
    ax.plot([0, 1], [0, 1], "k--", lw=0.8)
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title("ROC Curve - Failure Prediction")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS_DIR, "roc_curve.png"), dpi=120)
    plt.close(fig)

    est = model[-1] if hasattr(model, "steps") else model
    if hasattr(est, "feature_importances_"):
        imp = est.feature_importances_
    else:
        imp = np.abs(est.coef_[0])
        imp = imp / imp.sum()
    order = np.argsort(imp)
    fig, ax = plt.subplots(figsize=(5, 3.6))
    ax.barh([FEATURES[i] for i in order], imp[order], color="#2b6cb0")
    ax.set_title(f"Feature Importance - {best}")
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS_DIR, "feature_importance.png"), dpi=120)
    plt.close(fig)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true", help="smaller dataset")
    train(quick=parser.parse_args().quick)
