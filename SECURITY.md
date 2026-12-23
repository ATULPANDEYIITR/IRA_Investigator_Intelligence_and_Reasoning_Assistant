# Security policy

## Reporting a vulnerability
Do not publish API keys, private case records, evidence files, or exploit details involving real investigative data in a public issue. Use GitHub private vulnerability reporting when it is available. Include the affected version, impact, reproduction steps using synthetic data, and a suggested mitigation.

## Security design
- Protected endpoints require `IRA_API_KEY` with at least 32 characters and use constant-time comparison.
- The service fails closed if the key is missing. Public routes expose no case data or secrets.
- The default Python bind address is loopback. Public exposure requires TLS, network restrictions, secret management, and access review.
- Evidence is stored in SQLite and fingerprinted with SHA-256 at intake; the digest is checked again on download.
- The audit chain is tamper-evident, not immutable. A database administrator can rewrite the database and recompute hashes.
- The API key is shared-secret access control. `X-IRA-Actor` is caller-supplied metadata, not a verified identity.
- Encrypt and restrict access to the database, evidence, host, and backups. Use authorized case material only.

- HTTP request bodies are capped by ASGI middleware before application parsing, including requests without a declared content length.
- Each SQLite connection is closed after use. Case-scoped list queries have bounded page sizes and stable ordering.
- Audit verification checks both the hash chain and the consistency of the actor, action, case ID, and timestamp columns against the hashed payload.
- An evidence item cannot be simultaneously listed as both supporting and contradicting the same hypothesis.
