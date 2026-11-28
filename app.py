"""Flask web application:
Optimization of Wireless Mesh Networks for Disaster Response Communication.

Run:  python app.py      then open http://127.0.0.1:5000
"""
import csv
import io
import json
import os
import threading
from functools import wraps

from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import database as db
from wmn.engine import METRIC_INFO, DisasterCommSystem
from wmn.evaluation import DEFAULT_PARAMS, compare, comparison_charts, sweep, sweep_chart
from wmn.network import FEATURES
from wmn.prediction import MODEL_PATH, FailurePredictor
from wmn.priority import PRIORITY_DESC, PRIORITY_NAMES, TEMPLATES, classify

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
METRICS_PATH = os.path.join(BASE_DIR, "models", "metrics.json")


def _secret_key():
    path = os.path.join(BASE_DIR, "data", "secret.key")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(os.urandom(32))
    with open(path, "rb") as f:
        return f.read()


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or _secret_key()

db.init_db()
if db.get_user("admin") is None:
    db.create_user("admin", generate_password_hash("admin123"), "coordinator")

if not os.path.exists(MODEL_PATH):
    print("No trained model found - training a quick model (about 30 s) ...")
    from ml.train_model import train
    train(quick=True)
predictor = FailurePredictor()

LIVE_DEFAULTS = {"n_nodes": 36, "n_gateways": 2, "malicious_ratio": 0.12,
                 "mobile_ratio": 0.3, "seed": 42, "traffic_rate": 8}
lock = threading.Lock()
live = DisasterCommSystem("proposed", predictor, **LIVE_DEFAULTS)


# ------------------------------------------------------------------ auth
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "login required"}), 401
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


@app.context_processor
def inject_globals():
    return {"current_user": session.get("user"), "role": session.get("role")}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = db.get_user(request.form.get("username", "").strip())
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session["user"], session["role"] = user["username"], user["role"]
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
        flash("Invalid username or password", "error")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "responder")
        if role not in ("responder", "coordinator"):
            role = "responder"
        if len(username) < 3 or len(password) < 6:
            flash("Username needs 3+ characters and password 6+ characters", "error")
        elif db.get_user(username):
            flash("Username already exists", "error")
        else:
            db.create_user(username, generate_password_hash(password), role)
            flash("Account created - please log in", "success")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ------------------------------------------------------------------ pages
@app.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html", priorities=PRIORITY_NAMES,
                           templates=TEMPLATES, params=live.params)


@app.route("/trust")
@login_required
def trust_page():
    with lock:
        nodes = []
        for n in live.net.nodes.values():
            if n.is_gateway:
                continue
            nodes.append({
                "id": n.id, "kind": n.kind, "alive": n.alive,
                "trust": live.trust.trust(n.id), "status": live.trust.status(n.id),
                "forwarded": live.trust.forwarded[n.id], "dropped": live.trust.dropped[n.id],
                "behavior": n.behavior,
            })
        report = live.trust.detection_report(live.net.nodes)
        time = live.net.time
    nodes.sort(key=lambda r: r["trust"])
    return render_template("trust.html", nodes=nodes, report=report, time=time)


@app.route("/prediction")
@login_required
def prediction_page():
    metrics = None
    if os.path.exists(METRICS_PATH):
        with open(METRICS_PATH) as f:
            metrics = json.load(f)
    with lock:
        rows = []
        for nid, risk in sorted(live.risk.items(), key=lambda kv: -kv[1]):
            n = live.net.nodes[nid]
            feats = dict(zip(FEATURES, live.net.features(n)))
            rows.append({"id": nid, "risk": risk, "kind": n.kind, **feats})
        threshold = live.risk_threshold
    return render_template("prediction.html", metrics=metrics, rows=rows,
                           threshold=threshold, model_name=predictor.name, features=FEATURES)


@app.route("/evaluation", methods=["GET", "POST"])
@login_required
def evaluation_page():
    params = dict(DEFAULT_PARAMS)
    if request.method == "GET":
        return render_template("evaluation.html", params=params, result=None,
                               experiments=db.recent_experiments())
    try:
        params.update({
            "n_nodes": max(15, min(80, int(request.form["n_nodes"]))),
            "malicious_ratio": max(0.0, min(0.5, float(request.form["malicious_ratio"]) / 100)),
            "mobile_ratio": max(0.0, min(1.0, float(request.form["mobile_ratio"]) / 100)),
            "steps": max(30, min(400, int(request.form["steps"]))),
            "traffic_rate": max(1, min(40, int(request.form["traffic_rate"]))),
            "disasters": max(0, min(4, int(request.form["disasters"]))),
            "intensity": max(0.1, min(1.0, float(request.form["intensity"]))),
            "seed": int(request.form["seed"]),
        })
    except (KeyError, ValueError):
        flash("Invalid experiment parameters", "error")
        return redirect(url_for("evaluation_page"))

    result = compare(params, predictor)
    charts = comparison_charts(result)
    sweep_rows = None
    if request.form.get("sweep"):
        values = [0.0, 0.1, 0.2, 0.3, 0.4]
        sweep_rows = sweep("malicious_ratio", values, params, predictor)
        charts.update(sweep_chart(sweep_rows, "malicious_ratio", "Malicious node ratio"))
    exp_id = db.save_experiment(session["user"], params,
                                {"table": result["table"], "results": result["results"]})
    return render_template("evaluation.html", params=params, result=result, charts=charts,
                           exp_id=exp_id, sweep_rows=sweep_rows,
                           experiments=db.recent_experiments())


@app.route("/evaluation/<int:exp_id>/csv")
@login_required
def experiment_csv(exp_id):
    exp = db.get_experiment(exp_id)
    if exp is None:
        abort(404)
    data = json.loads(exp["results"])
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["metric", "unit", "conventional_wmn", "proposed_wmn", "change_percent"])
    for row in data["table"]:
        w.writerow([row["label"], row["unit"], round(row["baseline"], 3),
                    round(row["proposed"], 3), round(row["change"], 2)])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=experiment_{exp_id}.csv"})


@app.route("/history")
@login_required
def history_page():
    return render_template("history.html", messages=db.recent_messages(),
                           experiments=db.recent_experiments())


@app.route("/about")
@login_required
def about_page():
    return render_template("about.html", metric_info=METRIC_INFO, priority_desc=PRIORITY_DESC,
                           priority_names=PRIORITY_NAMES)


# ------------------------------------------------------------------ JSON API
@app.route("/api/state")
@login_required
def api_state():
    with lock:
        return jsonify(live.state())


@app.route("/api/step", methods=["POST"])
@login_required
def api_step():
    data = request.get_json(silent=True) or {}
    n = max(1, min(50, int(data.get("steps", 1))))
    with lock:
        for _ in range(n):
            live.step(auto_traffic=bool(data.get("traffic", True)))
        return jsonify(live.state())


@app.route("/api/reset", methods=["POST"])
@login_required
def api_reset():
    global live
    data = request.get_json(silent=True) or {}
    try:
        params = {
            "n_nodes": max(10, min(80, int(data.get("n_nodes", LIVE_DEFAULTS["n_nodes"])))),
            "n_gateways": max(1, min(4, int(data.get("n_gateways", LIVE_DEFAULTS["n_gateways"])))),
            "malicious_ratio": max(0.0, min(0.5, float(data.get("malicious_ratio", LIVE_DEFAULTS["malicious_ratio"])))),
            "mobile_ratio": max(0.0, min(1.0, float(data.get("mobile_ratio", LIVE_DEFAULTS["mobile_ratio"])))),
            "seed": int(data.get("seed", LIVE_DEFAULTS["seed"])),
            "traffic_rate": max(0, min(40, int(data.get("traffic_rate", LIVE_DEFAULTS["traffic_rate"])))),
        }
    except ValueError:
        return jsonify({"error": "invalid parameters"}), 400
    with lock:
        live = DisasterCommSystem("proposed", predictor, **params)
        live.log("Network reset", "info")
        return jsonify(live.state())


@app.route("/api/node/<int:nid>/<action>", methods=["POST"])
@login_required
def api_node(nid, action):
    with lock:
        if nid not in live.net.nodes:
            return jsonify({"error": "unknown node"}), 404
        node = live.net.nodes[nid]
        if action == "toggle":
            if node.is_gateway:
                return jsonify({"error": "gateways cannot be disabled"}), 400
            if node.alive:
                live.net.fail_node(nid, "manual shutdown")
                live.log(f"Node {nid} shut down by operator", "fail")
            else:
                live.net.revive_node(nid)
                live.log(f"Node {nid} restored by operator", "heal")
            live.net.rebuild_links()
            live.update_risk()
        elif action == "attack":
            if node.is_gateway:
                return jsonify({"error": "gateways cannot be compromised"}), 400
            cycle = {"honest": "blackhole", "blackhole": "grayhole", "grayhole": "honest"}
            node.behavior = cycle[node.behavior]
            live.log(f"Node {nid} behaviour set to {node.behavior}", "attack")
        else:
            return jsonify({"error": "unknown action"}), 400
        return jsonify(live.state())


@app.route("/api/disaster", methods=["POST"])
@login_required
def api_disaster():
    data = request.get_json(silent=True) or {}
    try:
        x, y = float(data["x"]), float(data["y"])
        radius = max(50.0, min(600.0, float(data.get("radius", 300))))
        intensity = max(0.1, min(1.0, float(data.get("intensity", 0.9))))
    except (KeyError, ValueError):
        return jsonify({"error": "x and y are required"}), 400
    with lock:
        live.trigger_disaster(x, y, radius, intensity)
        return jsonify(live.state())


@app.route("/api/send", methods=["POST"])
@login_required
def api_send():
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", "")).strip()[:500]
    if not text:
        return jsonify({"error": "message text is required"}), 400
    priority = data.get("priority")
    priority = None if priority in (None, "", "auto") else int(priority)
    if priority is not None and priority not in PRIORITY_NAMES:
        return jsonify({"error": "invalid priority"}), 400
    with lock:
        try:
            src, dst = int(data["src"]), int(data["dst"])
        except (KeyError, ValueError):
            return jsonify({"error": "src and dst are required"}), 400
        if src not in live.net.nodes or dst not in live.net.nodes or src == dst:
            return jsonify({"error": "choose two different, existing nodes"}), 400
        result = live.send_now(src, dst, text, priority, user=session["user"])
        state = live.state()
    db.log_message(session["user"], result)
    return jsonify({"result": result, "state": state})


@app.route("/api/classify", methods=["POST"])
@login_required
def api_classify():
    text = (request.get_json(silent=True) or {}).get("text", "")
    level = classify(text)
    return jsonify({"level": level, "name": PRIORITY_NAMES[level]})


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", host="127.0.0.1", port=5000, threaded=True)
