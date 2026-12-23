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
