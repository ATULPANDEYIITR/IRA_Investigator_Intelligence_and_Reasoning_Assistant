# IRA progress log

Last updated: 2026-12-23

## Completed
- [x] Confirmed GitHub account ATULPANDEYIITR has admin and push permissions.
- [x] Confirmed default branch main and original head `059183448b874b887880b0aec7f5797727a28465`.
- [x] Created `backup-before-agent` branch at the original head. Tag creation is not exposed by the available connector.
- [x] Inspected the original tree, source, requirements, tests, history, issues, pull requests, workflows, branches, and releases.
- [x] Baseline: print-only entry point and a test that asserted only `True`.
- [x] Implemented analyst-controlled FastAPI/SQLite workflows for cases, notes, evidence, and hypotheses.
- [x] Added API-key authorization, bounded Base64 evidence intake, SHA-256 verification, safe download headers, and same-case evidence references.
- [x] Added transactional hash-linked audit events and an audit verification endpoint.
- [x] Added package metadata, setup/usage/architecture/security documentation, environment example, CI, Dependabot, and Docker/Compose configuration.
- [x] Added a 16-test API and entry-point suite. Local compile, editable installation, wheel build, and API smoke test succeeded.
- [x] Published the complete application and deployment foundation to `main`; latest application commit: `bfa0dded3e3a37202f6812b34e75309ea8227b42`.
- [x] GitHub Actions run `51231634900` passed on Python 3.11, 3.12, and 3.13. Each job passed dependency installation, Ruff lint, compilation, and all 16 tests.
- [x] Updated GitHub Actions to `actions/checkout@v7` and `actions/setup-python@v7`.
- [x] Replaced the deprecated Starlette `httpx` TestClient compatibility path with `httpx2`; the final CI matrix passed with this dependency.

## Pending external verification
- [ ] Build and run the Docker image on a Docker-enabled host; Docker is unavailable in this environment.
- [ ] Perform a fresh local clone and README-only verification; local Git clone cannot resolve github.com here. GitHub Actions checkout succeeded.
- [ ] Create backup and release tags. Tag and release creation are not exposed by the connected GitHub actions.

## Environment limitations
- Local container cannot resolve github.com. Repository access and writes use the authenticated GitHub connection.
- Ruff is not installed locally and package-network DNS is unavailable; remote CI passed Ruff on all three Python versions.
- Docker is unavailable locally.
- Global `pip check` reports an unrelated environment conflict: moviepy 2.2.1 requires Pillow below 12, while Pillow 12.3.0 is installed.

## Decisions
- Chose API-first FastAPI and SQLite because no functioning UI or product stack existed.
- All hypothesis statements and confidence values are analyst-entered; no suspect scoring or automated conclusions.
- Evidence uses Base64 JSON with a 10 MiB decoded default limit.
- Case writes and audit appends use immediate SQLite transactions.
- No deletion endpoints exist for cases, notes, evidence, or audit events.
- Local entry point defaults to 127.0.0.1; Compose binds the host port to loopback.
