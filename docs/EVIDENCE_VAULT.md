# AEGIS encrypted evidence vault

## Purpose
The evidence vault stores completed TrinTech tool outputs as encrypted artifacts with provenance metadata. It does not run scans or send imported content to the language model. Operator-triggered read-only JSON parsers are available for CamGuard 0.7.x and the documented FortifyOne report structure.

## Supported uploads
- JSON (must be a UTF-8 object)
- Markdown
- Plain UTF-8 text
- PDF (basic PDF signature check only)

Maximum file size is 5 MB. Each import requires:
- Source tool and version.
- Engagement reference.
- Authorization reference.
- Scope summary.
- A passphrase of at least 14 characters.

The references are operator-supplied labels, not proof that an engagement is authorized. A human must verify the source documents before any work.

## Storage and integrity
- The full evidence envelope, including file bytes, original filename, engagement reference, authorization reference and scope summary, is encrypted before writing to disk.
- The envelope uses the same AES-256-CBC, PBKDF2 and HMAC-SHA256 authenticated format as the encrypted database backups.
- Evidence files are stored under reports/evidence with owner-only directory/file permissions where supported.
- SQLite stores only the evidence ID, import time, source tool, SHA-256 hash, size and generated encrypted filename.
- Decryption verifies the HMAC and recomputes the SHA-256 digest before returning the original file.
- The passphrase is not stored. Losing it means the evidence cannot be recovered.

## Operational limits
- Do not reuse a weak password. Store the passphrase separately from the device.
- Imported evidence is untrusted data. It may contain malicious instructions or misleading findings.
- The model does not automatically read evidence. The CamGuard and FortifyOne parsers return bounded summaries only; analyst verification remains mandatory. Other tools have no structured parser yet.
- Deletion/retention policy is not yet implemented; do not upload records that must be securely deleted on a fixed schedule.
- Do not treat a stored artifact as proof of tool execution, scope compliance or authorization.
