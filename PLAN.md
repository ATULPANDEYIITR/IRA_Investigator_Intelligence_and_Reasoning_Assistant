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
- [x] Append audit events in the same SQLite transaction as case writes and verify the hash chain and mirrored audit metadata.
- [x] Reject oversized request bodies before JSON parsing, including chunked requests without Content-Length.
- [x] Close SQLite connections and roll back failed transactions.
- [x] Add indexed, stable, bounded pagination to case, note, evidence, and hypothesis lists.
- [x] Reject unknown input fields, unsafe filename control characters, and conflicting evidence assignments in hypotheses.
- [x] Add meaningful API and entry-point tests (27 test cases).
- [x] Add CI for linting, compilation, and tests on Python 3.11, 3.12, and 3.13.
- [x] Build and run the hardened Docker Compose service in GitHub Actions; verify health, authenticated case creation, evidence round-trip, and audit verification.
- [x] Add a Docker build-context ignore file to exclude local data, secrets, tests, and Git metadata.
- [ ] Perform a fresh clone and README-only verification in a network-enabled environment. GitHub Actions checkout and workflow verification succeeded, but a separate local clone was blocked by network restrictions.
- [ ] Create a backup tag and release tag. Tag/release creation is not exposed by the connected GitHub actions.

## Milestones
1. Core workflow: cases, notes, evidence, and hypothesis records.
2. Integrity and access: API-key authorization, upload limits, evidence hashes, same-case reference validation, and audit verification.
3. Quality: meaningful tests, package metadata, CI, and dependency update checks.
4. Operations: non-root image, read-only container, persistent volume, loopback Compose binding, Docker build and runtime smoke verification.
5. Release: clean-clone README validation, backup/release tags, and release publication.

## Scope boundaries
No automated suspect identification, guilt or risk scoring, surveillance, scraping, external intelligence collection, automated enforcement recommendations, or legal chain-of-custody certification. A frontend and enterprise identity system are deferred because neither existed in the starting repository.
