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
- [x] Added package metadata, documentation, security policy, environment example, CI, Dependabot, and Docker/Compose configuration.
- [x] Local compile check and pytest: 16 passed. Editable installation, wheel build, and API smoke test succeeded.
- [x] Remote CI verified the published code on Python 3.11, 3.12, and 3.13.
- [x] GitHub Actions updated to `actions/checkout@v7` and `actions/setup-python@v7`.

## Pending external verification
- [x] Published the implementation and documentation directly to main; latest verified head: `d6e7604b973fdf326540fa8368f32f732d7894bc`.
- [x] GitHub Actions run `51230982648` passed on Python 3.11, 3.12, and 3.13 (dependency installation, Ruff, compilation, and all 16 tests).
- [ ] Build and run Docker image; Docker is unavailable in this environment.
- [ ] Fresh-clone and README-only verification; local Git clone cannot resolve github.com here.
- [ ] Create a release tag after external verification. Tag creation is unavailable through the connected GitHub actions.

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
