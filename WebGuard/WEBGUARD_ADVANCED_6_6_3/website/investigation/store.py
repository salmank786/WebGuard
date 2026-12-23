# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Investigation case storage. Adds two NEW tables to WebGuard's shared history database and never alters existing ones."""
import json
import sqlite3
import uuid

from .core import utc

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS investigation_cases (
        case_id TEXT PRIMARY KEY, created_utc TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
        authorized INTEGER NOT NULL DEFAULT 0, highest_severity TEXT, findings INTEGER NOT NULL DEFAULT 0,
        case_json TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_inv_cases_created ON investigation_cases(created_utc DESC)",
)
MAX_CASES = 200


def _db(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    for stmt in SCHEMA:
        db.execute(stmt)
    return db


def save_case(path, case):
    case_id = uuid.uuid4().hex[:12]
    case["case_id"], case["created_utc"] = case_id, utc()
    summary = case["summary"]
    with _db(path) as db:
        db.execute("INSERT INTO investigation_cases VALUES (?,?,?,?,?,?,?,?)",
                   (case_id, case["created_utc"], case["target"]["value"], case["target"]["kind"],
                    int(case["authorized"]), summary["highest_severity"], summary["findings"],
                    json.dumps(case, separators=(",", ":"))))
        db.execute("""DELETE FROM investigation_cases WHERE case_id NOT IN
                      (SELECT case_id FROM investigation_cases ORDER BY created_utc DESC, rowid DESC LIMIT ?)""", (MAX_CASES,))
    return case


def list_cases(path, limit=50):
    with _db(path) as db:
        rows = db.execute("""SELECT case_id, created_utc, target, kind, authorized, highest_severity, findings
                             FROM investigation_cases ORDER BY created_utc DESC, rowid DESC LIMIT ?""", (limit,)).fetchall()
    return [dict(r) | {"authorized": bool(r["authorized"])} for r in rows]


def get_case(path, case_id):
    with _db(path) as db:
        row = db.execute("SELECT case_json FROM investigation_cases WHERE case_id=?", (case_id,)).fetchone()
    return json.loads(row["case_json"]) if row else None


def delete_case(path, case_id):
    with _db(path) as db:
        return db.execute("DELETE FROM investigation_cases WHERE case_id=?", (case_id,)).rowcount > 0
