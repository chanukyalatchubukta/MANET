"""SQLite persistence: users, message log and saved experiments."""
import json
import os
import sqlite3
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "wmn.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'responder',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    username TEXT,
    src INTEGER, dst INTEGER,
    priority TEXT, text TEXT, cipher TEXT,
    delivered INTEGER, reason TEXT,
    delay_ms REAL, hops INTEGER, path TEXT
);
CREATE TABLE IF NOT EXISTS experiments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    username TEXT,
    params TEXT, results TEXT
);
"""


def connect():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as conn:
        conn.executescript(SCHEMA)


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------------------ users
def create_user(username, password_hash, role="responder"):
    with connect() as conn:
        conn.execute("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                     (username, password_hash, role, now()))


def get_user(username):
    with connect() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


# --------------------------------------------------------------- messages
def log_message(username, r):
    with connect() as conn:
        conn.execute(
            "INSERT INTO messages (created_at, username, src, dst, priority, text, cipher, delivered,"
            " reason, delay_ms, hops, path) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (now(), username, r["src"], r["dst"], r["assigned_priority"], r["text"], r["cipher"],
             int(r["delivered"]), r["reason"], r["delay_ms"], r["hops"], json.dumps(r["path"])))


def recent_messages(limit=100):
    with connect() as conn:
        return conn.execute("SELECT * FROM messages ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


# ------------------------------------------------------------ experiments
def save_experiment(username, params, results):
    with connect() as conn:
        cur = conn.execute("INSERT INTO experiments (created_at, username, params, results) VALUES (?,?,?,?)",
                           (now(), username, json.dumps(params), json.dumps(results)))
        return cur.lastrowid


def get_experiment(exp_id):
    with connect() as conn:
        return conn.execute("SELECT * FROM experiments WHERE id = ?", (exp_id,)).fetchone()


def recent_experiments(limit=20):
    with connect() as conn:
        return conn.execute("SELECT * FROM experiments ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
