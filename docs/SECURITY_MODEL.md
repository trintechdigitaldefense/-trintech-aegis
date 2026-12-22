# AEGIS security model and data handling

## Deployment boundary
- Intended initial deployment is a single-user Android/Termux local service.
- API server binds to 127.0.0.1 only. The model endpoint must also be HTTP loopback.
- Do not reverse-proxy or port-forward the dashboard/API.
- This is not a multi-user or client-data platform.

## Authentication
- API routes require a random local bearer key generated during installation.
- Key is stored in the ignored local .env file and database/aegis-api-key.txt.
- Installer sets the .env, key file and local data directories to owner-only permissions.
- This is single shared local authentication, not user identity, MFA, staff RBAC or tenant isolation.

## Data
- SQLite stores chat messages, approved/proposed memories, tasks, approval records, audit events and local business drafts.
- Database path is constrained to the AEGIS repository directory.
- Database and local data directory permissions are restricted to the owner where the platform supports POSIX permissions.
- Encrypted database backups use OpenSSL AES-256-CBC with PBKDF2 key derivation and an HMAC-SHA256 encrypt-then-MAC integrity check. Restore is an offline operator command and creates a pre-restore encrypted backup.
- Business lead records intentionally omit personal contact fields. Do not put personal contact details, credentials, health data, client secrets or sensitive assessment evidence into notes, chat or drafts.
- The local application database now uses SQLCipher at rest when started through the supported unlock-first launcher. This branch is not yet approved for client-sensitive data because real-device integrated acceptance, recovery drills and independent review remain outstanding. Device encryption and a protected Android user profile remain defense-in-depth, not substitutes for application-level encryption.
- Imported evidence files are encrypted before storage with the password-protected AEGIS envelope. Evidence metadata stored in SQLite is limited to source tool, timestamp, size and content hash. Engagement reference, authorization reference, scope and file content remain inside the encrypted envelope.
- Evidence is not automatically indexed or supplied to the model. Decryption is a separate authenticated operator action.
- No automated cloud sync is configured.

## Model and prompt safety
- Model traffic is sent only to a loopback endpoint.
- Model output is untrusted and never interpreted as shell commands or tool instructions.
- Retrieved files, previous conversation messages, user text and imported reports are untrusted context.
- Retrieved knowledge excludes symlinks, hidden/private/client directories and files above the configured size ceiling.
- The model can draft and explain only. It cannot perform scans, containment, file deletion, deployment, merge, messaging, publishing or payment actions.

## API protections
- API key comparison uses constant-time comparison.
- API request Content-Length is limited to 1 MB for normal routes and 6 MB for encrypted evidence uploads (the file itself is capped at 5 MB).
- Local assistant requests are limited to eight per minute per client address.
- Responses set basic browser security headers and no-store caching.
- Dashboard escapes untrusted text before rendering HTML.
- No CORS allowlist or external browser origins are configured.

## Audit integrity
- Audit events are linked by a SHA-256 hash chain and can be checked through the local integrity endpoint/dashboard.
- The chain detects accidental edits or direct row changes that do not also recompute the chain. It is not digitally signed or anchored outside the device; a privileged attacker who can rewrite the database can rebuild it. Do not describe it as immutable or independently authenticated.

## Approval semantics
- An approval record is a review log, not an execution capability.
- Marking an item approved does not run it. Any later real integration requires a separate action-specific confirmation, independent permission check, scope validation and audit trail.
- Client testing remains blocked until written authorization, NDA, Authority to Access, exact targets/scope, testing window, rate limits and emergency contact are verified by a human.

## Outstanding security gates
- Retention policy and secure deletion.
- Application-level encryption for live database files; only backup artifacts are encrypted.
- Per-user authentication, MFA, staff roles and tenant isolation.
- Dedicated read-only Sentinel and Mirage export interfaces.
- Validate CamGuard/FortifyOne parsers against representative output fixtures and independently verify provenance; other tool schemas remain unsupported.
- Stronger request streaming/body limits for chunked requests and global API rate limiting.
- CI now runs pip-audit against runtime and development dependencies and generates a CycloneDX SBOM summary. Exact reproducible lockfiles and automated dependency update/review policy remain outstanding.
- Independent threat model, code review and operational drills.

**Status:** Early local prototype. Do not use for sensitive client data or production security operations.
