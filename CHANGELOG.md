# Changelog

## [0.1.0] - 2026-12-23

### Added
- FastAPI and SQLite service for case records, analyst notes, evidence, and competing hypotheses.
- API-key protection with fail-closed behavior when the key is missing.
- Bounded Base64 evidence intake, SHA-256 fingerprints, and integrity-checked downloads.
- Same-case evidence reference validation and audit hash-chain verification.
- Automated tests, Python package metadata, GitHub Actions CI, Dependabot, and Docker deployment files.
- Setup, API, configuration, architecture, security, and troubleshooting documentation.

### Changed
- Use Starlette's supported httpx2 test client instead of the deprecated httpx compatibility path.

### Improved
- Close every SQLite connection and explicitly roll back failed transactions.
- Reject oversized request bodies before FastAPI parses them, including chunked bodies without a declared length.
- Detect tampering in audit metadata columns as well as payload and hash-chain changes.
- Add indexed, bounded pagination to case, note, evidence, and hypothesis lists.
- Reject unknown input fields, unsafe filename control characters, and contradictory use of one evidence item in a hypothesis.
- Remove the unused empty starter package directory.

### Operations
- Add Docker Compose smoke verification to GitHub Actions, including health, authenticated case creation, evidence round-trip, and audit-chain verification.
- Add a configurable loopback-published Compose port and exclude local data, secrets, tests, and Git metadata from Docker build context.
