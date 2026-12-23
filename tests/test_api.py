from __future__ import annotations

import base64
import hashlib
import sqlite3

import pytest
from fastapi.testclient import TestClient

from ira import api


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", tmp_path / "test.sqlite3")
    monkeypatch.setenv("IRA_API_KEY", "test-key-0123456789-abcdefghijklmnopqrstuvwxyz")
    return TestClient(api.app)


def headers(key="test-key-0123456789-abcdefghijklmnopqrstuvwxyz"):
    return {"X-IRA-API-Key": key, "X-IRA-Actor": "test.analyst"}


def make_case(client, title="Evidence review"):
    response = client.post("/api/v1/cases", headers=headers(), json={"title": title})
    assert response.status_code == 201
    return response.json()["id"]


def add_evidence(client, case_id, data=b"forensic sample"):
    response = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers(),
        json={"filename": "sample.txt", "data_base64": base64.b64encode(data).decode()},
    )
    assert response.status_code == 201
    return response.json()


def test_health_and_root_are_public(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/").json()["name"] == "IRA"


def test_authentication_is_required(client):
    assert client.get("/api/v1/cases").status_code == 401
    assert client.get("/api/v1/cases", headers=headers("wrong-key")).status_code == 401


def test_missing_server_key_fails_closed(client, monkeypatch):
    monkeypatch.setenv("IRA_API_KEY", "")
    assert client.get("/api/v1/cases", headers=headers()).status_code == 503


def test_case_lifecycle_and_status_validation(client):
    case_id = make_case(client)
    assert client.get(f"/api/v1/cases/{case_id}", headers=headers()).json()["status"] == "open"
    changed = client.patch(
        f"/api/v1/cases/{case_id}",
        headers=headers(),
        json={"status": "under_review"},
    )
    assert changed.status_code == 200 and changed.json()["status"] == "under_review"
    assert client.patch(
        f"/api/v1/cases/{case_id}",
        headers=headers(),
        json={"status": "deleted"},
    ).status_code == 422


def test_unknown_case_returns_404(client):
    assert client.get("/api/v1/cases/missing", headers=headers()).status_code == 404


def test_input_models_reject_unknown_fields(client):
    response = client.post(
        "/api/v1/cases",
        headers=headers(),
        json={"title": "Evidence review", "admin": True},
    )
    assert response.status_code == 422


def test_case_lists_are_paginated_with_stable_order(client):
    make_case(client, "First review")
    make_case(client, "Second review")
    page = client.get("/api/v1/cases?limit=1&offset=0", headers=headers())
    assert page.status_code == 200
    assert len(page.json()) == 1
    assert page.json()[0]["title"] == "Second review"
    assert client.get("/api/v1/cases?limit=501", headers=headers()).status_code == 422


def test_notes_are_case_scoped_and_paginated(client):
    case_id = make_case(client)
    for body in ("first note", "second note"):
        created = client.post(
            f"/api/v1/cases/{case_id}/notes",
            headers=headers(),
            json={"body": body},
        )
        assert created.status_code == 201
    page = client.get(f"/api/v1/cases/{case_id}/notes?limit=1", headers=headers())
    assert page.status_code == 200
    assert len(page.json()) == 1
    assert page.json()[0]["body"] == "first note"


def test_evidence_is_validated_hashed_and_downloadable(client):
    case_id = make_case(client)
    data = b"forensic sample"
    item = add_evidence(client, case_id, data)
    assert item["sha256"] == hashlib.sha256(data).hexdigest()
    downloaded = client.get(
        f"/api/v1/cases/{case_id}/evidence/{item['id']}",
        headers=headers(),
    )
    assert downloaded.content == data
    assert downloaded.headers["x-content-type-options"] == "nosniff"
    assert downloaded.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("filename", ["../secret.txt", "folder/../../secret.txt"])
def test_evidence_filename_is_sanitized(client, filename):
    case_id = make_case(client)
    created = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers(),
        json={"filename": filename, "data_base64": base64.b64encode(b"x").decode()},
    )
    assert created.status_code == 201
    assert created.json()["filename"] == "secret.txt"


def test_parent_path_filename_is_rejected(client):
    case_id = make_case(client)
    response = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers(),
        json={"filename": "..", "data_base64": base64.b64encode(b"x").decode()},
    )
    assert response.status_code == 422


def test_control_characters_in_filename_are_rejected(client):
    case_id = make_case(client)
    response = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers(),
        json={"filename": "bad\u202efile.txt", "data_base64": base64.b64encode(b"x").decode()},
    )
    assert response.status_code == 422


def test_invalid_mime_type_is_rejected(client):
    case_id = make_case(client)
    response = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers(),
        json={
            "filename": "sample.txt",
            "mime_type": "text/plain\r\nX-Evil: yes",
            "data_base64": base64.b64encode(b"x").decode(),
        },
    )
    assert response.status_code == 422


def test_invalid_evidence_base64_rejected(client):
    case_id = make_case(client)
    response = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers(),
        json={"filename": "x.bin", "data_base64": "!!!!"},
    )
    assert response.status_code == 422


def test_request_body_limit_rejects_oversized_content_length(client):
    payload = b"{}"
    response = client.post(
        "/api/v1/cases",
        content=payload,
        headers={
            "content-type": "application/json",
            "content-length": str(api.MAX_REQUEST_BYTES + 1),
        },
    )
    assert response.status_code == 413


def test_hypothesis_must_link_evidence_from_same_case(client):
    first, second = make_case(client), make_case(client)
    evidence = add_evidence(client, first, b"x")
    bad = client.post(
        f"/api/v1/cases/{second}/hypotheses",
        headers=headers(),
        json={
            "statement": "Cross-case link",
            "confidence": 0.5,
            "supporting_evidence_ids": [evidence["id"]],
        },
    )
    assert bad.status_code == 422
    good = client.post(
        f"/api/v1/cases/{first}/hypotheses",
        headers=headers(),
        json={
            "statement": "Analyst hypothesis",
            "confidence": 0.5,
            "supporting_evidence_ids": [evidence["id"]],
        },
    )
    assert good.status_code == 201


def test_evidence_cannot_support_and_contradict_same_hypothesis(client):
    case_id = make_case(client)
    evidence = add_evidence(client, case_id, b"x")
    response = client.post(
        f"/api/v1/cases/{case_id}/hypotheses",
        headers=headers(),
        json={
            "statement": "Contradictory evidence mapping",
            "confidence": 0.5,
            "supporting_evidence_ids": [evidence["id"]],
            "contradicting_evidence_ids": [evidence["id"]],
        },
    )
    assert response.status_code == 422


def test_evidence_list_is_paginated(client):
    case_id = make_case(client)
    add_evidence(client, case_id, b"first")
    add_evidence(client, case_id, b"second")
    page = client.get(f"/api/v1/cases/{case_id}/evidence?limit=1", headers=headers())
    assert page.status_code == 200 and len(page.json()) == 1


def test_database_connection_is_closed_after_context(client):
    with api.db() as conn:
        conn.execute("SELECT 1")
        saved = conn
    with pytest.raises(sqlite3.ProgrammingError):
        saved.execute("SELECT 1")


def test_database_transaction_rolls_back_on_error(client):
    with pytest.raises(RuntimeError):
        with api.db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO cases VALUES(?,?,?,?,?,?)",
                ("rollback-id", "Rollback review", "", "open", "now", "now"),
            )
            raise RuntimeError("force rollback")
    with api.db() as conn:
        count = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    assert count == 0


def test_audit_chain_verifies(client):
    make_case(client)
    result = client.get("/api/v1/audit/verify", headers=headers()).json()
    assert result == {"valid": True, "events_checked": 1, "first_invalid_sequence": None}


def test_audit_chain_detects_payload_tampering(client):
    make_case(client)
    with api.connect() as conn:
        conn.execute("UPDATE audit SET payload='{}' WHERE seq=1")
    result = client.get("/api/v1/audit/verify", headers=headers()).json()
    assert result["valid"] is False and result["first_invalid_sequence"] == 1


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("actor", "tampered.actor"),
        ("action", "tampered.action"),
        ("case_id", "tampered-case"),
        ("created_at", "tampered-time"),
    ],
)
def test_audit_chain_detects_metadata_tampering(client, column, value):
    make_case(client)
    assert column in {"actor", "action", "case_id", "created_at"}
    with api.connect() as conn:
        conn.execute(f"UPDATE audit SET {column}=? WHERE seq=1", (value,))
    result = client.get("/api/v1/audit/verify", headers=headers()).json()
    assert result["valid"] is False and result["first_invalid_sequence"] == 1
