# IRA | Investigator Intelligence and Reasoning Assistant

IRA is a local-first API workspace for organizing investigative case records, analyst notes, evidence files, and competing hypotheses. Evidence is stored as bytes, fingerprinted with SHA-256, and checked again on download. Writes are recorded in a hash-linked audit log.

IRA is an analyst aid, not an autonomous investigator. It does not identify suspects, infer guilt, score people, scrape services, conduct surveillance, or recommend enforcement action. Hypotheses and confidence values are entered by analysts. Caller-supplied analyst labels do not verify identity.

## Features

- Create, list, read, and update cases.
- Add and retrieve analyst notes.
- Upload and retrieve bounded evidence with filename and MIME validation, SHA-256 fingerprints, and safe download headers.
- Reject oversized HTTP request bodies before FastAPI buffers or parses them.
- Record analyst hypotheses with supporting and contradicting evidence references scoped to one case.
- Require a strong API key for all case and audit routes.
- Verify a hash-linked audit trail, including the audit columns that mirror the hashed event payload.
- Paginate case, note, evidence, and hypothesis lists with stable ordering.

## Requirements

Python 3.11 or later. Docker Engine and Docker Compose are optional for container deployment.

## Local setup

PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
$env:IRA_API_KEY = (python -c "import secrets; print(secrets.token_urlsafe(32))")
python main.py
```

Linux/macOS:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
export IRA_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python main.py
```

The API listens at `http://127.0.0.1:8000`. Interactive OpenAPI documentation is at `/docs`. SQLite creates `data/ira.sqlite3` and its schema on first use.

## Quick start

Use the same shell where `IRA_API_KEY` is set:

```bash
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/api/v1/cases \
  -H "Content-Type: application/json" \
  -H "X-IRA-API-Key: $IRA_API_KEY" \
  -H "X-IRA-Actor: analyst-01" \
  -d '{"title":"Sample evidence review","description":"Synthetic demonstration only"}'
```

On PowerShell, use `curl.exe` or `Invoke-RestMethod`; the `curl` alias behaves differently.

## API overview

All case and audit routes require `X-IRA-API-Key`. Configure `IRA_API_KEY` with at least 32 characters. `X-IRA-Actor` is an optional caller-supplied label restricted to letters, digits, `_`, `.`, `@`, and `-`.

| Method | Route | Purpose |
|---|---|---|
| GET | `/` | Service metadata |
| GET | `/health` | Database availability |
| POST, GET | `/api/v1/cases` | Create and list cases |
| GET, PATCH | `/api/v1/cases/{case_id}` | Read case and update status |
| POST, GET | `/api/v1/cases/{case_id}/notes` | Create and list notes |
| POST, GET | `/api/v1/cases/{case_id}/evidence` | Upload and list evidence metadata |
| GET | `/api/v1/cases/{case_id}/evidence/{evidence_id}` | Integrity-check and download evidence |
| POST, GET | `/api/v1/cases/{case_id}/hypotheses` | Create and list analyst hypotheses |
| GET | `/api/v1/audit/verify` | Verify the audit hash chain |

Case status is one of `open`, `under_review`, or `closed`. List endpoints accept `limit` (default 100, maximum 500) and `offset` (default 0). Ordering includes a unique ID tie-breaker so adjacent pages remain deterministic. Evidence upload uses JSON field `data_base64`; the default decoded size limit is 10 MiB. The HTTP middleware also caps complete request bodies before JSON parsing, using a limit sized for the Base64 representation plus a small JSON allowance. Each upload returns a SHA-256 digest and download recomputes it before returning bytes. Evidence is never included in metadata or audit payloads. Hypothesis confidence is a human-entered value between 0 and 1, not a model probability. Evidence references must belong to the same case and cannot be assigned to both the supporting and contradicting lists for one hypothesis.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `IRA_API_KEY` | unset | Required key for protected routes; minimum 32 characters |
| `IRA_DB_PATH` | `data/ira.sqlite3` | SQLite database path |
| `IRA_MAX_UPLOAD_BYTES` | `10485760` | Maximum decoded upload size |
| `IRA_HOST` | `127.0.0.1` | Bind host for `python main.py` |
| `IRA_PORT` | `8000` | Bind port for `python main.py` |
| `IRA_PUBLISHED_PORT` | `8000` | Host loopback port published by Docker Compose |

The Python application does not automatically load `.env`. Export variables in the shell or configure them in your process manager. Docker Compose reads `.env` for variable substitution.

## Architecture and data

```text
main.py              Local Uvicorn entry point
ira/api.py           FastAPI routes, SQLite schema, evidence and audit logic
tests/               API and entry-point tests
.github/workflows/   GitHub Actions CI
```

SQLite uses foreign keys, WAL journaling, indexed case-scoped list queries, and immediate transactions for writes. Connections are closed after each operation. The audit verifier checks the event hash chain and confirms that the actor, action, case ID, and timestamp columns agree with their hashed event payload. The audit chain is tamper-evident while its trusted head remains intact; it is not immutable against an administrator with database access. For higher assurance, export checkpoints to independently controlled immutable storage, restrict database access, encrypt storage and backups, and follow approved acquisition and custody procedures.

## Docker deployment

Copy `.env.example` to `.env`, set a newly generated `IRA_API_KEY`, then run:

```bash
docker compose up --build -d
docker compose logs -f ira
```

Compose binds the host port to loopback (configurable with `IRA_PUBLISHED_PORT`), uses a non-root user, a persistent volume, a read-only filesystem, dropped Linux capabilities, and `no-new-privileges`. CI builds the image and runs a Compose smoke test that checks health, authenticated case creation, evidence upload/download, and audit verification. Do not expose the API to an untrusted network without TLS, firewall restrictions, secret management, monitoring, backups, and an access-control review.

## Tests and CI

```bash
python -m compileall -q ira main.py tests
python -m pytest -q
ruff check .
```

GitHub Actions runs Ruff, compilation, and tests on Python 3.11, 3.12, and 3.13. Dependabot checks pip and GitHub Actions dependencies weekly.

## Security and limitations

- A shared API key is not multi-user authentication, MFA, or role-based access control.
- Analyst labels are metadata, not verified identities or proof of authorship.
- Evidence is stored unencrypted by the application in SQLite. Protect the host, database, and backups.
- SHA-256 detects byte changes relative to the stored digest; it does not certify authenticity or legal chain of custody.
- Request bodies are capped before application parsing. The default body cap is sized to accommodate the 10 MiB decoded evidence limit encoded as Base64 plus JSON overhead.
- A database administrator can rewrite the audit database and recompute the chain.
- Do not use IRA to automatically decide guilt, rank people, or recommend coercive action.

See [SECURITY.md](SECURITY.md) for security notes.

## Troubleshooting

**Protected route returns 503:** Set `IRA_API_KEY` to at least 32 characters and restart the service.

**Protected route returns 401:** Ensure the `X-IRA-API-Key` value matches the configured environment variable.

**Evidence upload returns 413:** Reduce the decoded size or deliberately raise `IRA_MAX_UPLOAD_BYTES` after reviewing storage capacity.

**Database cannot be opened:** Check write access to the database parent directory and ensure no process holds an incompatible lock.

**Port is unavailable:** Set `IRA_PORT` to an unused port.

## Project status

IRA is an early, local-first API release. It has no web UI, no external intelligence feeds, and no enterprise identity provider. Review `PLAN.md` and `PROGRESS.md` before operational deployment.
