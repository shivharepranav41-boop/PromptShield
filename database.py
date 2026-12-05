import sqlite3
import json
import os
from datetime import datetime, timezone

DB_PATH = os.getenv("DATABASE_PATH", "promptshield.db")

def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with connect() as conn:
        conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            source TEXT,
            original_text TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            attack_types TEXT,
            action TEXT,
            details TEXT
        )""")
        conn.execute("""
        CREATE TABLE IF NOT EXISTS policies (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            action TEXT NOT NULL,
            block_threshold INTEGER NOT NULL,
            warn_threshold INTEGER NOT NULL,
            output_masking INTEGER NOT NULL
        )""")
        conn.execute("""INSERT OR IGNORE INTO policies
            (id, action, block_threshold, warn_threshold, output_masking)
            VALUES (1, 'block', 70, 35, 1)""")

def save_scan(scan_type, source, original_text, risk_score, risk_level, attack_types, action, details):
    with connect() as conn:
        cur = conn.execute("""
        INSERT INTO scans (created_at, scan_type, source, original_text, risk_score,
                           risk_level, attack_types, action, details)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (datetime.now(timezone.utc).isoformat(), scan_type, source, original_text,
              risk_score, risk_level, json.dumps(attack_types), action, json.dumps(details)))
        return cur.lastrowid

def get_scans(limit=50, scan_type=None):
    with connect() as conn:
        if scan_type:
            rows = conn.execute("SELECT * FROM scans WHERE scan_type=? ORDER BY id DESC LIMIT ?",
                                (scan_type, limit)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item["attack_types"] = json.loads(item["attack_types"] or "[]")
        item["details"] = json.loads(item["details"] or "[]")
        # Do not return full stored prompt text in the log list by default.
        item.pop("original_text", None)
        items.append(item)
    return items

def dashboard_stats():
    with connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        blocked = conn.execute("SELECT COUNT(*) FROM scans WHERE action='block'").fetchone()[0]
        safe = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_level='Safe'").fetchone()[0]
        suspicious = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_level='Suspicious'").fetchone()[0]
        malicious = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_level='Malicious'").fetchone()[0]
        rows = conn.execute("SELECT attack_types FROM scans").fetchall()
    attack_counts = {}
    for row in rows:
        for name in json.loads(row["attack_types"] or "[]"):
            attack_counts[name] = attack_counts.get(name, 0) + 1
    return {
        "total_requests": total,
        "blocked_attacks": blocked,
        "safe_requests": safe,
        "suspicious_requests": suspicious,
        "malicious_requests": malicious,
        "block_rate": round((blocked / total) * 100, 2) if total else 0,
        "attack_types": [{"type": k, "count": v} for k, v in sorted(attack_counts.items(), key=lambda x: x[1], reverse=True)]
    }

def get_policy():
    with connect() as conn:
        row = conn.execute("SELECT * FROM policies WHERE id=1").fetchone()
    if not row:
        return {"action": "block", "block_threshold": 70, "warn_threshold": 35, "output_masking": True}
    return {"action": row["action"], "block_threshold": row["block_threshold"],
            "warn_threshold": row["warn_threshold"], "output_masking": bool(row["output_masking"])}

def save_policy(policy):
    with connect() as conn:
        conn.execute("""UPDATE policies SET action=?, block_threshold=?, warn_threshold=?,
                        output_masking=? WHERE id=1""",
                     (policy["action"], policy["block_threshold"], policy["warn_threshold"],
                      1 if policy["output_masking"] else 0))
