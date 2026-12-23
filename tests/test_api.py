from __future__ import annotations

import base64
import hashlib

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


def make_case(client):
    response = client.post("/api/v1/cases", headers=headers(), json={"title": "Evidence review"})
    assert response.status_code == 201
    return response.json()["id"]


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
    changed = client.patch(f"/api/v1/cases/{case_id}", headers=headers(), json={"status": "under_review"})
    assert changed.status_code == 200 and changed.json()["status"] == "under_review"
    assert client.patch(f"/api/v1/cases/{case_id}", headers=headers(), json={"status": "deleted"}).status_code == 422


def test_unknown_case_returns_404(client):
    assert client.get("/api/v1/cases/missing", headers=headers()).status_code == 404


def test_notes_are_case_scoped(client):
    case_id = make_case(client)
    created = client.post(f"/api/v1/cases/{case_id}/notes", headers=headers(), json={"body": "Chain of custody reviewed."})
    assert created.status_code == 201
    assert client.get(f"/api/v1/cases/{case_id}/notes", headers=headers()).json()[0]["body"].startswith("Chain")


def test_evidence_is_validated_hashed_and_downloadable(client):
    case_id = make_case(client)
    data = b"forensic sample"
    created = client.post(f"/api/v1/cases/{case_id}/evidence", headers=headers(), json={"filename": "sample.txt", "data_base64": base64.b64encode(data).decode()})
    assert created.status_code == 201
    item = created.json()
    assert item["sha256"] == hashlib.sha256(data).hexdigest()
    downloaded = client.get(f"/api/v1/cases/{case_id}/evidence/{item['id']}", headers=headers())
    assert downloaded.content == data
    assert downloaded.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("filename", ["../secret.txt", "folder/../../secret.txt"])
def test_evidence_filename_is_sanitized(client, filename):
    case_id = make_case(client)
    created = client.post(f"/api/v1/cases/{case_id}/evidence", headers=headers(), json={"filename": filename, "data_base64": base64.b64encode(b"x").decode()})
    assert created.status_code == 201
    assert created.json()["filename"] == "secret.txt"


def test_parent_path_filename_is_rejected(client):
    case_id = make_case(client)
    response = client.post(f"/api/v1/cases/{case_id}/evidence", headers=headers(), json={"filename": "..", "data_base64": base64.b64encode(b"x").decode()})
    assert response.status_code == 422


def test_invalid_evidence_base64_rejected(client):
    case_id = make_case(client)
    assert client.post(f"/api/v1/cases/{case_id}/evidence", headers=headers(), json={"filename": "x.bin", "data_base64": "!!!!"}).status_code == 422


def test_hypothesis_must_link_evidence_from_same_case(client):
    first, second = make_case(client), make_case(client)
    evidence = client.post(f"/api/v1/cases/{first}/evidence", headers=headers(), json={"filename": "x", "data_base64": base64.b64encode(b"x").decode()}).json()
    bad = client.post(f"/api/v1/cases/{second}/hypotheses", headers=headers(), json={"statement": "Cross-case link", "confidence": 0.5, "supporting_evidence_ids": [evidence["id"]]})
    assert bad.status_code == 422
    good = client.post(f"/api/v1/cases/{first}/hypotheses", headers=headers(), json={"statement": "Analyst hypothesis", "confidence": 0.5, "supporting_evidence_ids": [evidence["id"]]})
    assert good.status_code == 201


def test_audit_chain_verifies(client):
    make_case(client)
    assert client.get("/api/v1/audit/verify", headers=headers()).json()["valid"] is True


def test_audit_chain_detects_payload_tampering(client):
    make_case(client)
    with api.connect() as db:
        db.execute("UPDATE audit SET payload='{}' WHERE seq=1")
    result = client.get("/api/v1/audit/verify", headers=headers()).json()
    assert result["valid"] is False and result["first_invalid_sequence"] == 1
