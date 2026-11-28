# MANET: Disaster-response mesh network simulator

A Python and Flask simulator for studying how emergency messages move through a wireless mesh when parts of the network fail. The dashboard lets you disrupt nodes, send priority messages, and compare the results with a conventional routing baseline.

**Scope:** This project simulates nodes and links using synthetic network traces. It does not discover or connect physical devices, and its results are not field measurements.

## Run locally on Windows

Requires Python 3.10 or later.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Open http://127.0.0.1:5000 and sign in with the local demo account: `admin` / `admin123`. The first launch creates a local database and session key and trains a starter failure model; these files are not included in Git. The demo credentials are intentionally public. Do not expose the development server to other machines.

Try sending an SOS on **Live Network**, then fail a relay and inspect the primary and backup paths. Use **Performance Evaluation** to compare the baseline and proposed approaches with matching settings.

## What it implements

- **Adaptive routing:** combines latency, loss, congestion, energy, trust and estimated failure risk, with different weights by message priority.
- **Failure prediction:** compares classifiers trained on synthetic scenarios to estimate whether a node may fail in the next five simulation steps.
- **Recovery and trust:** tries backup paths and store-and-forward delivery; simulated forwarding observations inform relay trust scores.
- **Message handling:** classifies four priority levels and demonstrates authenticated AES-GCM payload encryption.
- **Evaluation:** compares with an AODV-like baseline on delivery rate, delay, recovery time, throughput and routing overhead.

## Reproduce the checks and charts

```powershell
.\.venv\Scripts\python.exe tests\test_app.py
.\.venv\Scripts\python.exe -m ml.train_model
.\.venv\Scripts\python.exe run_experiments.py
```

The experiment runner regenerates charts and CSVs in `static/results/`. Tests cover priority and queue behavior, payload integrity, simulated relay trust, a baseline comparison, and Flask pages and API flows.

`app.py` and `database.py` contain the web app and storage; `wmn/` holds the simulation; `ml/` handles model training; `templates/` and `static/` power the dashboard.

Background reading: O. Pinarer and O. Komili, *Humanity Lifeline: A Resilient Communication and Sensor Network Framework for Disaster Response*, IEEE Access (2025).
