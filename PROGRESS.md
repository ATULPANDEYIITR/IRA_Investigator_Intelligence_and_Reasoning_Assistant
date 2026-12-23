# IRA progress log

Last updated: 2026-12-23

## Completed
- [x] Confirmed GitHub account ATULPANDEYIITR has admin and push permissions.
- [x] Confirmed default branch main and original head `059183448b874b887880b0aec7f5797727a28465`.
- [x] Created `backup-before-agent` branch at the original head; rechecked that it remains unchanged.
- [x] Inspected the original tree, source, requirements, tests, history, issues, pull requests, workflows, branches, and releases.
- [x] Replaced the print-only scaffold with an analyst-controlled FastAPI and SQLite API for cases, notes, evidence, and hypotheses.
- [x] Added shared-key authorization, strict request models, same-case evidence references, validated filenames/MIME types, bounded evidence storage, SHA-256 download verification, and safe response headers.
- [x] Added an ASGI request-body cap that rejects oversized requests before JSON parsing, including chunked uploads without a declared Content-Length.
- [x] Added explicit SQLite connection lifecycle management, rollback on exceptions, WAL/busy-timeout settings, and indexes for case-scoped list queries.
- [x] Added bounded pagination with stable ordering for case, note, evidence, and hypothesis lists.
- [x] Strengthened audit verification to detect tampering in payloads, hash links, and mirrored actor/action/case/timestamp columns.
- [x] Rejected unknown request fields, unsafe filename control characters, and use of one evidence item as both supporting and contradicting the same hypothesis.
- [x] Expanded the API and entry-point suite to 29 test cases.
- [x] Added Docker `.dockerignore`, configurable loopback-published Compose port, non-root/read-only Compose runtime, and Docker Compose CI smoke verification.
- [x] Updated README, SECURITY, CHANGELOG, PLAN, and PROGRESS documentation.
- [x] GitHub Actions run `51233966950` passed: Python 3.11, 3.12, and 3.13 each passed dependency installation, Ruff lint, compilation, and all 29 tests. The Docker Compose job also passed health, authenticated case creation, evidence upload/download, and audit verification.
- [x] Upgraded GitHub Actions to `actions/checkout@v7` and `actions/setup-python@v7`.
- [x] Replaced deprecated Starlette httpx test-client compatibility with `httpx2`.

## Current remote state
- Default branch: `main`.
- Latest verified code and workflow commit: `44073993f4e49946f7016489e1e2b40861df4e27`.
- Full CI run: [51234622302](https://github.com/ATULPANDEYIITR/IRA_Investigator_Intelligence_and_Reasoning_Assistant/actions/runs/51234622302), including the Python matrix, Docker Compose smoke test, and clean README setup test.
- Original backup branch: `backup-before-agent` at `059183448b874b887880b0aec7f5797727a28465`.

## Pending
- [x] GitHub Actions run 51234622302 checked out a clean repository, created a virtual environment, installed the README development setup, started `python main.py`, and passed health, case, note, and audit checks.
- [ ] Create a backup tag and a release tag. The connected GitHub actions expose branch updates and read-only release/tag inspection, but not tag/release creation.

## Environment limitations
- Local container cannot resolve github.com. Repository access and writes use the authenticated GitHub connection.
- Docker is unavailable in this local environment. The Docker image and hardened Compose runtime were built and smoke-tested successfully on a GitHub-hosted Docker runner.
- Ruff is not installed locally and package-network DNS is unavailable; GitHub Actions passed Ruff on all three supported Python versions.
- Global `pip check` reports an unrelated environment conflict: moviepy 2.2.1 requires Pillow below 12, while Pillow 12.3.0 is installed.

## Decisions
- Chose API-first FastAPI and SQLite because no functioning UI or product stack existed.
- All hypothesis statements and confidence values are analyst-entered; no suspect scoring or automated conclusions.
- Evidence uses Base64 JSON with a 10 MiB decoded default limit and a request-body cap sized for the encoded payload and JSON envelope.
- Case writes and audit appends use immediate SQLite transactions.
- Audit verification checks both the chained payload hashes and matching mirrored metadata columns.
- No deletion endpoints exist for cases, notes, evidence, or audit events.
- Local entry point defaults to 127.0.0.1; Compose binds the host port to loopback by default.
