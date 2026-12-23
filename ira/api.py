"""Local-first, analyst-controlled investigative case API."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, Field

DB_PATH = Path(os.getenv("IRA_DB_PATH", "data/ira.sqlite3"))
MAX_BYTES = int(os.getenv("IRA_MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes(id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id),body TEXT NOT NULL,actor TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id),filename TEXT NOT NULL,mime_type TEXT NOT NULL,sha256 TEXT NOT NULL,data BLOB NOT NULL,actor TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hypotheses(id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id),statement TEXT NOT NULL,confidence REAL NOT NULL,supporting TEXT NOT NULL,contradicting TEXT NOT NULL,actor TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,created_at TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,case_id TEXT,payload TEXT NOT NULL,previous_hash TEXT NOT NULL,event_hash TEXT NOT NULL);
"""
app = FastAPI(title="IRA Investigator Intelligence and Reasoning Assistant", version="0.1.0")


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


connect = db


def record(conn: sqlite3.Connection, who: str, action: str, case_id: str, detail: dict) -> None:
    previous = conn.execute("SELECT event_hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    previous_hash = previous[0] if previous else "0" * 64
    when = stamp()
    body = json.dumps({"created_at": when, "actor": who, "action": action, "case_id": case_id, "detail": detail}, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256((previous_hash + body).encode()).hexdigest()
    conn.execute("INSERT INTO audit(created_at,actor,action,case_id,payload,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?)", (when, who, action, case_id, body, previous_hash, digest))


def auth(x_ira_api_key: str | None = Header(default=None), x_ira_actor: str = Header(default="analyst")) -> str:
    expected = os.getenv("IRA_API_KEY", "")
    if len(expected) < 32:
        raise HTTPException(503, "IRA_API_KEY must contain at least 32 characters")
    if not x_ira_api_key or not hmac.compare_digest(x_ira_api_key, expected):
        raise HTTPException(401, "Invalid API key")
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,80}", x_ira_actor):
        raise HTTPException(400, "Invalid analyst label")
    return x_ira_actor


def case(conn: sqlite3.Connection, case_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Case not found")
    return row


class CaseIn(BaseModel):
    title: str = Field(min_length=3, max_length=160)
    description: str = Field(default="", max_length=4000)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=8000)


class EvidenceIn(BaseModel):
    filename: str = Field(min_length=1, max_length=180)
    mime_type: str = Field(default="application/octet-stream", max_length=120)
    data_base64: str = Field(min_length=4, max_length=int(MAX_BYTES * 4 / 3) + 16)


class HypothesisIn(BaseModel):
    statement: str = Field(min_length=3, max_length=2000)
    confidence: float = Field(ge=0, le=1)
    supporting_evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    contradicting_evidence_ids: list[str] = Field(default_factory=list, max_length=50)


class StatusIn(BaseModel):
    status: str


@app.get("/")
def root() -> dict:
    return {"name": "IRA", "version": app.version, "docs": "/docs"}


@app.get("/health")
def health() -> dict:
    try:
        with db() as conn:
            conn.execute("SELECT 1")
        return {"status": "ok"}
    except sqlite3.Error as exc:
        raise HTTPException(503, "Database unavailable") from exc


@app.post("/api/v1/cases", status_code=201)
def create_case(data: CaseIn, who: str = Depends(auth)) -> dict:
    ident, when = str(uuid.uuid4()), stamp()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO cases VALUES(?,?,?,?,?,?)", (ident, data.title, data.description, "open", when, when))
        record(conn, who, "case.created", ident, {"title": data.title})
    return {"id": ident, "title": data.title, "description": data.description, "status": "open", "created_at": when, "updated_at": when}


@app.get("/api/v1/cases")
def list_cases(who: str = Depends(auth)) -> list[dict]:
    with db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM cases ORDER BY created_at DESC")]


@app.get("/api/v1/cases/{case_id}")
def read_case(case_id: str, who: str = Depends(auth)) -> dict:
    with db() as conn:
        return dict(case(conn, case_id))


@app.patch("/api/v1/cases/{case_id}")
def update_case(case_id: str, data: StatusIn, who: str = Depends(auth)) -> dict:
    if data.status not in {"open", "under_review", "closed"}:
        raise HTTPException(422, "Invalid case status")
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        case(conn, case_id)
        conn.execute("UPDATE cases SET status=?,updated_at=? WHERE id=?", (data.status, stamp(), case_id))
        record(conn, who, "case.status_changed", case_id, {"status": data.status})
        return dict(case(conn, case_id))


@app.post("/api/v1/cases/{case_id}/notes", status_code=201)
def add_note(case_id: str, data: NoteIn, who: str = Depends(auth)) -> dict:
    ident, when = str(uuid.uuid4()), stamp()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        case(conn, case_id)
        conn.execute("INSERT INTO notes VALUES(?,?,?,?,?)", (ident, case_id, data.body, who, when))
        record(conn, who, "note.added", case_id, {"note_id": ident})
    return {"id": ident, "case_id": case_id, "body": data.body, "actor": who, "created_at": when}


@app.get("/api/v1/cases/{case_id}/notes")
def list_notes(case_id: str, who: str = Depends(auth)) -> list[dict]:
    with db() as conn:
        case(conn, case_id)
        return [dict(r) for r in conn.execute("SELECT * FROM notes WHERE case_id=? ORDER BY created_at", (case_id,))]


@app.post("/api/v1/cases/{case_id}/evidence", status_code=201)
def add_evidence(case_id: str, data: EvidenceIn, who: str = Depends(auth)) -> dict:
    name = Path(data.filename.replace("\\", "/")).name
    if name in {"", ".", ".."} or any(ord(c) < 32 for c in name):
        raise HTTPException(422, "Invalid filename")
    if not re.fullmatch(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+", data.mime_type):
        raise HTTPException(422, "Invalid MIME type")
    try:
        content = base64.b64decode(data.data_base64, validate=True)
    except ValueError as exc:
        raise HTTPException(422, "Invalid base64 content") from exc
    if not content or len(content) > MAX_BYTES:
        raise HTTPException(413, "Evidence size is outside the permitted range")
    ident, when = str(uuid.uuid4()), stamp()
    digest = hashlib.sha256(content).hexdigest()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        case(conn, case_id)
        conn.execute("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", (ident, case_id, name, data.mime_type, digest, content, who, when))
        record(conn, who, "evidence.added", case_id, {"evidence_id": ident, "sha256": digest, "size": len(content)})
    return {"id": ident, "case_id": case_id, "filename": name, "mime_type": data.mime_type, "sha256": digest, "size": len(content), "created_at": when}


@app.get("/api/v1/cases/{case_id}/evidence")
def list_evidence(case_id: str, who: str = Depends(auth)) -> list[dict]:
    with db() as conn:
        case(conn, case_id)
        return [dict(r) for r in conn.execute("SELECT id,case_id,filename,mime_type,sha256,length(data) AS size,actor,created_at FROM evidence WHERE case_id=?", (case_id,))]


@app.get("/api/v1/cases/{case_id}/evidence/{evidence_id}")
def download_evidence(case_id: str, evidence_id: str, who: str = Depends(auth)) -> Response:
    with db() as conn:
        row = conn.execute("SELECT * FROM evidence WHERE id=? AND case_id=?", (evidence_id, case_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Evidence not found")
    content = bytes(row["data"])
    if not hmac.compare_digest(hashlib.sha256(content).hexdigest(), row["sha256"]):
        raise HTTPException(409, "Evidence integrity check failed")
    return Response(content, media_type=row["mime_type"], headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Content-Disposition": f"attachment; filename*=UTF-8''{quote(row['filename'])}"})


@app.post("/api/v1/cases/{case_id}/hypotheses", status_code=201)
def add_hypothesis(case_id: str, data: HypothesisIn, who: str = Depends(auth)) -> dict:
    ident, when = str(uuid.uuid4()), stamp()
    support, oppose = sorted(set(data.supporting_evidence_ids)), sorted(set(data.contradicting_evidence_ids))
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        case(conn, case_id)
        refs = support + oppose
        if refs:
            marks = ",".join("?" for _ in refs)
            found = {r[0] for r in conn.execute(f"SELECT id FROM evidence WHERE case_id=? AND id IN ({marks})", [case_id, *refs])}
            if found != set(refs):
                raise HTTPException(422, "Evidence references must belong to this case")
        conn.execute("INSERT INTO hypotheses VALUES(?,?,?,?,?,?,?,?)", (ident, case_id, data.statement, data.confidence, json.dumps(support), json.dumps(oppose), who, when))
        record(conn, who, "hypothesis.added", case_id, {"hypothesis_id": ident})
    return {"id": ident, "case_id": case_id, "statement": data.statement, "confidence": data.confidence, "supporting_evidence_ids": support, "contradicting_evidence_ids": oppose, "actor": who, "created_at": when}


@app.get("/api/v1/cases/{case_id}/hypotheses")
def list_hypotheses(case_id: str, who: str = Depends(auth)) -> list[dict]:
    with db() as conn:
        case(conn, case_id)
        rows = conn.execute("SELECT * FROM hypotheses WHERE case_id=? ORDER BY created_at", (case_id,)).fetchall()
    return [{"id": r["id"], "case_id": r["case_id"], "statement": r["statement"], "confidence": r["confidence"], "supporting_evidence_ids": json.loads(r["supporting"]), "contradicting_evidence_ids": json.loads(r["contradicting"]), "actor": r["actor"], "created_at": r["created_at"]} for r in rows]


@app.get("/api/v1/audit/verify")
def verify_audit(who: str = Depends(auth)) -> dict:
    previous = "0" * 64
    with db() as conn:
        rows = conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
    for row in rows:
        if not hmac.compare_digest(row["previous_hash"], previous):
            return {"valid": False, "events_checked": row["seq"] - 1, "first_invalid_sequence": row["seq"]}
        digest = hashlib.sha256((previous + row["payload"]).encode()).hexdigest()
        if not hmac.compare_digest(row["event_hash"], digest):
            return {"valid": False, "events_checked": row["seq"] - 1, "first_invalid_sequence": row["seq"]}
        previous = digest
    return {"valid": True, "events_checked": len(rows), "first_invalid_sequence": None}
