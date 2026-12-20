# AEGIS local operator guide

This guide describes the current prototype. It is not an instruction to install or test AEGIS before the build is accepted.

## Main dashboard

### Ask AEGIS
Ask about company knowledge, tool capabilities, policy and planning. The model uses a small bounded context suitable for low-memory local inference. Chat history is stored in SQLite and can be deleted from the dashboard.

### Business pipeline
- Use the chat panel's “Prepare answer as marketing draft” control to copy an AEGIS response into the marketing draft form. It does not save or publish automatically.
- Add an organization and service interest.
- Set the lead stage and follow-up date.
- Create TT-dollar proposal drafts and link them to a lead by its ID.
- Prepare marketing drafts.
- Update lead, proposal and content statuses.

The pipeline deliberately has no person name, phone or email fields. Do not put client personal data or secrets in free-text notes.

### Tasks and approvals
Use the chat panel's “Prepare answer as internal task” control to prefill a task. Review and save it yourself. Tasks are internal proposals. Approval records document review only. Marking an item reviewed does not execute the requested action.

### Authorization readiness
The checklist checks for required fields only. It does not validate documents, signatures, ownership or legal authority. Human review remains mandatory.

### Website status
The dashboard can perform a read-only GET health check of the fixed TrinTech public homepage. It reports HTTP status, response time, page title and link count. It does not crawl links, submit forms or modify website content.

### GitHub visibility
The optional local integration requires a fine-grained token. Restrict it to the selected TrinTech repositories and read-only Metadata, Actions and Pull requests permissions. Contents access is not required. The adapter performs GET requests only. It cannot merge PRs, change files or deploy.

### Encrypted evidence vault
Upload completed JSON, Markdown, text or PDF artifacts up to 5 MB. Provide source tool/version, engagement and authorization references, scope summary and a passphrase. The full evidence envelope is encrypted before storage. Decryption requires the same passphrase. The AI model does not automatically receive evidence content. For supported CamGuard 0.7.x and FortifyOne JSON files, use the separate local parser to display a bounded summary. This does not verify the findings or launch the source tool.

The reference fields are labels, not proof of authorization. Verify the source engagement documents before importing client evidence. Do not upload evidence that must be securely deleted on a schedule until retention/deletion controls are implemented.

## Local diagnostics
After installation, run `python scripts/doctor.py` to inspect the local Python/OpenSSL setup, file permissions, database location and loopback model health. It does not change settings or expose secrets.

## Data retention

Retention is disabled by default. Configure `AEGIS_CHAT_RETENTION_DAYS`, `AEGIS_EVIDENCE_RETENTION_DAYS` and `AEGIS_BACKUP_RETENTION_DAYS` in the private `.env` only after approving a written retention policy. Zero disables expiry for that record class.

Preview eligible records without deleting anything:

    GET /api/v1/maintenance/retention

Apply only after reviewing the preview and explicitly confirming:

    POST /api/v1/maintenance/retention
    {"apply": true, "confirm": true}

The operation retains the newest three encrypted backups. It performs logical deletion and ordinary file unlinking only. It cannot guarantee secure erasure on Android flash storage, remove separately exported copies, or securely erase SQLite free pages. This is not an approved mechanism for handling client-sensitive data.

## Database backups

Create a password-protected backup:

    python scripts/backup_database.py

Restore only after stopping the AEGIS API:

    python scripts/restore_database.py backups/FILE.aegis.enc

The restore script validates the encrypted file and SQLite integrity, then creates an encrypted pre-restore backup of the current database before replacing it. Keep the password separately. If it is lost, AEGIS cannot recover the backup.

## Operational restrictions

- Keep both API and model server on loopback.
- Do not port-forward or reverse-proxy AEGIS.
- Do not use it for sensitive client data until live database encryption, retention, tenant isolation and staff RBAC are implemented and reviewed.
- Do not rely on an Android phone for unattended 24-hour monitoring.
- No AEGIS action launches Sentinel, Mirage, CyberGuardian, CamGuard, FortifyOne or Apex Recon.
- Sentinel and Mirage remain disconnected until safe read-only interfaces are available.
- CyberGuardian remains excluded from client deployment and unattended 24-hour operation until its outstanding drills and independent acceptance are complete.
