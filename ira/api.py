"""Local-first, analyst-controlled investigative case API."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import unicodedata
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from collections.abc import Iterator
from typing import Literal
from urllib.parse import quote

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field

DB_PATH = Path(os.getenv("IRA_DB_PATH", "data/ira.sqlite3"))
MAX_BYTES = int(os.getenv("IRA_MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
if MAX_BYTES < 1:
    raise RuntimeError("IRA_MAX_UPLOAD_BYTES must be a positive integer")
MAX_REQUEST_BYTES = (MAX_BYTES * 4 // 3) + 8192

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes(
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    body TEXT NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence(
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    data BLOB NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hypotheses(
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    statement TEXT NOT NULL,
    confidence REAL NOT NULL,
    supporting TEXT NOT NULL,
    contradicting TEXT NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit(
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    case_id TEXT,
    payload TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_notes_case_created ON notes(case_id, created_at, id);
CREATE INDEX IF NOT EXISTS idx_evidence_case_created ON evidence(case_id, created_at, id);
CREATE INDEX IF NOT EXISTS idx_hypotheses_case_created ON hypotheses(case_id, created_at, id);
"""

app = FastAPI(title="IRA Investigator Intelligence and Reasoning Assistant", version="0.1.0")


class RequestBodyLimitMiddleware:
    """Reject oversized request bodies before FastAPI buffers or parses them."""

    def __init__(self, app, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        declared = headers.get(b"content-length")
        if declared is not None:
            try:
                declared_size = int(declared)
            except ValueError:
                await self._reject(send, 400, "Invalid Content-Length")
                return
            if declared_size < 0:
                await self._reject(send, 400, "Invalid Content-Length")
                return
            if declared_size > self.max_bytes:
                await self._reject(send, 413, "Request body is too large")
                return

        messages = []
        received = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            received += len(message.get("body", b""))
            if received > self.max_bytes:
                await self._reject(send, 413, "Request body is too large")
                return
            messages.append(message)
            if not message.get("more_body", False):
                break

        position = 0

        async def replay_receive():
            nonlocal position
            if position < len(messages):
                current = messages[position]
                position += 1
                return current
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _reject(send, status: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


app.add_middleware(RequestBodyLimitMiddleware, max_bytes=MAX_REQUEST_BYTES)


def stamp() -> str:
    return datetime.now(UTC).isoformat()


@contextmanager
def db() -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection and always commit/rollback and close it."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


connect = db


def record(
    conn: sqlite3.Connection,
    who: str,
    action: str,
    case_id: str,
    detail: dict[str, object],
) -> None:
    previous = conn.execute("SELECT event_hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    previous_hash = previous[0] if previous else "0" * 64
    when = stamp()
    body = json.dumps(
        {
            "created_at": when,
            "actor": who,
            "action": action,
            "case_id": case_id,
            "detail": detail,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256((previous_hash + body).encode("utf-8")).hexdigest()
    conn.execute(
        """
        INSERT INTO audit(created_at,actor,action,case_id,payload,previous_hash,event_hash)
        VALUES(?,?,?,?,?,?,?)
        """,
        (when, who, action, case_id, body, previous_hash, digest),
    )


def auth(
    x_ira_api_key: str | None = Header(default=None),
    x_ira_actor: str = Header(default="analyst"),
) -> str:
    expected = os.getenv("IRA_API_KEY", "")
    if len(expected) < 32:
        raise HTTPException(503, "IRA_API_KEY must contain at least 32 characters")
    if not x_ira_api_key or not hmac.compare_digest(x_ira_api_key, expected):
        raise HTTPException(401, "Invalid API key")
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,80}", x_ira_actor):
        raise HTTPException(400, "Invalid analyst label")
    return x_ira_actor


def get_case(conn: sqlite3.Connection, case_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Case not found")
    return row


class InputModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CaseIn(InputModel):
    title: str = Field(min_length=3, max_length=160)
    description: str = Field(default="", max_length=4000)


class NoteIn(InputModel):
    body: str = Field(min_length=1, max_length=8000)


class EvidenceIn(InputModel):
    filename: str = Field(min_length=1, max_length=180)
    mime_type: str = Field(default="application/octet-stream", max_length=120)
    data_base64: str = Field(min_length=4, max_length=(MAX_BYTES * 4 // 3) + 16)


class HypothesisIn(InputModel):
    statement: str = Field(min_length=3, max_length=2000)
    confidence: float = Field(ge=0, le=1)
    supporting_evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    contradicting_evidence_ids: list[str] = Field(default_factory=list, max_length=50)


class StatusIn(InputModel):
    status: Literal["open", "under_review", "closed"]


def clean_filename(value: str) -> str:
    name = Path(value.replace("\\", "/")).name.strip()
    if name in {"", ".", ".."} or any(unicodedata.category(char).startswith("C") for char in name):
        raise HTTPException(422, "Invalid filename")
    return name


def audit_failure(sequence: int, checked: int) -> dict:
    return {"valid": False, "events_checked": checked, "first_invalid_sequence": sequence}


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
        conn.execute(
            "INSERT INTO cases VALUES(?,?,?,?,?,?)",
            (ident, data.title, data.description, "open", when, when),
        )
        record(conn, who, "case.created", ident, {"title": data.title})
    return {
        "id": ident,
        "title": data.title,
        "description": data.description,
        "status": "open",
        "created_at": when,
        "updated_at": when,
    }


@app.get("/api/v1/cases")
def list_cases(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    who: str = Depends(auth),
) -> list[dict]:
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM cases ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return [dict(row) for row in rows]


@app.get("/api/v1/cases/{case_id}")
def read_case(case_id: str, who: str = Depends(auth)) -> dict:
    with db() as conn:
        return dict(get_case(conn, case_id))


@app.patch("/api/v1/cases/{case_id}")
def update_case(case_id: str, data: StatusIn, who: str = Depends(auth)) -> dict:
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        get_case(conn, case_id)
        conn.execute(
            "UPDATE cases SET status=?,updated_at=? WHERE id=?",
            (data.status, stamp(), case_id),
        )
        record(conn, who, "case.status_changed", case_id, {"status": data.status})
        return dict(get_case(conn, case_id))


@app.post("/api/v1/cases/{case_id}/notes", status_code=201)
def add_note(case_id: str, data: NoteIn, who: str = Depends(auth)) -> dict:
    ident, when = str(uuid.uuid4()), stamp()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        get_case(conn, case_id)
        conn.execute(
            "INSERT INTO notes VALUES(?,?,?,?,?)",
            (ident, case_id, data.body, who, when),
        )
        record(conn, who, "note.added", case_id, {"note_id": ident})
    return {"id": ident, "case_id": case_id, "body": data.body, "actor": who, "created_at": when}


@app.get("/api/v1/cases/{case_id}/notes")
def list_notes(
    case_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    who: str = Depends(auth),
) -> list[dict]:
    with db() as conn:
        get_case(conn, case_id)
        rows = conn.execute(
            "SELECT * FROM notes WHERE case_id=? ORDER BY created_at, id LIMIT ? OFFSET ?",
            (case_id, limit, offset),
        )
        return [dict(row) for row in rows]


@app.post("/api/v1/cases/{case_id}/evidence", status_code=201)
def add_evidence(case_id: str, data: EvidenceIn, who: str = Depends(auth)) -> dict:
    name = clean_filename(data.filename)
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
        get_case(conn, case_id)
        conn.execute(
            "INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)",
            (ident, case_id, name, data.mime_type, digest, content, who, when),
        )
        record(
            conn,
            who,
            "evidence.added",
            case_id,
            {"evidence_id": ident, "sha256": digest, "size": len(content)},
        )
    return {
        "id": ident,
        "case_id": case_id,
        "filename": name,
        "mime_type": data.mime_type,
        "sha256": digest,
        "size": len(content),
        "created_at": when,
    }


@app.get("/api/v1/cases/{case_id}/evidence")
def list_evidence(
    case_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    who: str = Depends(auth),
) -> list[dict]:
    with db() as conn:
        get_case(conn, case_id)
        rows = conn.execute(
            """
            SELECT id,case_id,filename,mime_type,sha256,length(data) AS size,actor,created_at
            FROM evidence WHERE case_id=? ORDER BY created_at, id LIMIT ? OFFSET ?
            """,
            (case_id, limit, offset),
        )
        return [dict(row) for row in rows]


@app.get("/api/v1/cases/{case_id}/evidence/{evidence_id}")
def download_evidence(case_id: str, evidence_id: str, who: str = Depends(auth)) -> Response:
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM evidence WHERE id=? AND case_id=?",
            (evidence_id, case_id),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Evidence not found")
    content = bytes(row["data"])
    if not hmac.compare_digest(hashlib.sha256(content).hexdigest(), row["sha256"]):
        raise HTTPException(409, "Evidence integrity check failed")
    return Response(
        content,
        media_type=row["mime_type"],
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(row['filename'])}",
        },
    )


@app.post("/api/v1/cases/{case_id}/hypotheses", status_code=201)
def add_hypothesis(case_id: str, data: HypothesisIn, who: str = Depends(auth)) -> dict:
    ident, when = str(uuid.uuid4()), stamp()
    support = sorted(set(data.supporting_evidence_ids))
    oppose = sorted(set(data.contradicting_evidence_ids))
    if set(support) & set(oppose):
        raise HTTPException(422, "An evidence item cannot support and contradict the same hypothesis")
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        get_case(conn, case_id)
        refs = support + oppose
        if refs:
            marks = ",".join("?" for _ in refs)
            found = {
                row[0]
                for row in conn.execute(
                    f"SELECT id FROM evidence WHERE case_id=? AND id IN ({marks})",
                    [case_id, *refs],
                )
            }
            if found != set(refs):
                raise HTTPException(422, "Evidence references must belong to this case")
        conn.execute(
            "INSERT INTO hypotheses VALUES(?,?,?,?,?,?,?,?)",
            (
                ident,
                case_id,
                data.statement,
                data.confidence,
                json.dumps(support),
                json.dumps(oppose),
                who,
                when,
            ),
        )
        record(conn, who, "hypothesis.added", case_id, {"hypothesis_id": ident})
    return {
        "id": ident,
        "case_id": case_id,
        "statement": data.statement,
        "confidence": data.confidence,
        "supporting_evidence_ids": support,
        "contradicting_evidence_ids": oppose,
        "actor": who,
        "created_at": when,
    }


@app.get("/api/v1/cases/{case_id}/hypotheses")
def list_hypotheses(
    case_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    who: str = Depends(auth),
) -> list[dict]:
    with db() as conn:
        get_case(conn, case_id)
        rows = conn.execute(
            """
            SELECT * FROM hypotheses WHERE case_id=?
            ORDER BY created_at, id LIMIT ? OFFSET ?
            """,
            (case_id, limit, offset),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "case_id": row["case_id"],
            "statement": row["statement"],
            "confidence": row["confidence"],
            "supporting_evidence_ids": json.loads(row["supporting"]),
            "contradicting_evidence_ids": json.loads(row["contradicting"]),
            "actor": row["actor"],
            "created_at": row["created_at"],
        }
        for row in rows
    ]


@app.get("/api/v1/audit/verify")
def verify_audit(who: str = Depends(auth)) -> dict:
    previous = "0" * 64
    with db() as conn:
        rows = conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()

    for row in rows:
        stored_previous = row["previous_hash"]
        stored_digest = row["event_hash"]
        if (
            not isinstance(stored_previous, str)
            or not re.fullmatch(r"[0-9a-f]{64}", stored_previous)
            or not hmac.compare_digest(stored_previous, previous)
        ):
            return audit_failure(row["seq"], row["seq"] - 1)

        try:
            event = json.loads(row["payload"])
        except (TypeError, json.JSONDecodeError):
            return audit_failure(row["seq"], row["seq"] - 1)

        if not isinstance(event, dict):
            return audit_failure(row["seq"], row["seq"] - 1)
        metadata = {
            "created_at": row["created_at"],
            "actor": row["actor"],
            "action": row["action"],
            "case_id": row["case_id"],
        }
        if any(event.get(key) != value for key, value in metadata.items()):
            return audit_failure(row["seq"], row["seq"] - 1)

        digest = hashlib.sha256((previous + row["payload"]).encode("utf-8")).hexdigest()
        if (
            not isinstance(stored_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", stored_digest)
            or not hmac.compare_digest(stored_digest, digest)
        ):
            return audit_failure(row["seq"], row["seq"] - 1)
        previous = digest

    return {"valid": True, "events_checked": len(rows), "first_invalid_sequence": None}
