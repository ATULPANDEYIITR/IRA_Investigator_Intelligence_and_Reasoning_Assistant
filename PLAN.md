# IRA implementation plan

## Purpose
Build a local-first, analyst-controlled workspace for case records, notes, evidence, hypotheses, and an auditable record of changes. The original repository was an empty Python scaffold, so the first release is API-first.

## Definition of done
- [x] Document setup, configuration, API use, architecture, deployment, and troubleshooting.
- [x] Create, list, read, and update case records with validated statuses.
- [x] Record analyst notes against existing cases.
- [x] Store bounded evidence uploads with SHA-256 digests and integrity-checked downloads.
- [x] Record competing hypotheses with analyst-entered confidence and same-case evidence references.
- [x] Require a strong API key for protected routes and fail closed when it is missing.
- [x] Append audit events in the same SQLite transaction as case writes and verify the hash chain.
- [x] Add meaningful API and entry-point tests.
- [x] Add CI for linting, compilation, and tests on supported Python versions.
- [x] Add a non-root Docker image and loopback-only Compose deployment.
- [x] Verify pushed GitHub Actions runs on Python 3.11, 3.12, and 3.13 (dependency installation, Ruff, compilation, and tests passed).
- [ ] Build and run the container on a Docker-enabled host.
- [ ] Perform a fresh clone and README-only verification in a network-enabled environment.
- [ ] Create a release tag after external verification passes.

## Milestones
1. Core workflow: cases, notes, evidence, and hypothesis records.
2. Integrity and access: API-key authorization, upload limits, evidence hashes, same-case reference validation, and audit verification.
3. Quality: meaningful tests, package metadata, CI, and dependency update checks.
4. Operations: Dockerfile, persistent storage, non-root runtime, and environment example.
5. Release: remote CI, container smoke test, clean-clone validation, then release tagging.

## Scope boundaries
No automated suspect identification, guilt or risk scoring, surveillance, scraping, external intelligence collection, automated enforcement recommendations, or legal chain-of-custody certification. A frontend and enterprise identity system are deferred because neither existed in the starting repository.
