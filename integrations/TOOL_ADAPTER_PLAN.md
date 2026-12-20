# AEGIS tool adapter plan

## Current rule
No live tool adapters are connected. AEGIS now has an encrypted evidence vault for completed JSON, Markdown, text and PDF artifacts. It preserves provenance metadata and hashes, but does not parse tool-specific findings or automatically pass evidence to the model. AEGIS must not execute a TrinTech tool CLI by composing arbitrary strings or passing model output to a shell. Begin with importing completed structured evidence files, then add authenticated read-only APIs only when the target project documents and tests a stable interface.

## Adapter sequence

### 1. Shared encrypted evidence vault (implemented)
- Accept operator-selected JSON/Markdown/text/PDF artifacts up to 5 MB.
- Encrypt the full artifact and engagement/scope/authorization references before storage.
- Record source tool, timestamp, size and SHA-256 in SQLite.
- Require a passphrase for upload and for every decryption.
- Never automatically index the artifact or feed it to the model.

### 2. Tool-specific evidence parsers (not implemented)
- Parse only versioned CamGuard/FortifyOne outputs after fixtures and schemas are verified.
- Preserve all original encrypted evidence and analyst provenance.

### 3. CamGuard report parser
- Accept completed report artifacts only after a documented schema/version has been verified.
- Validate extension, maximum size, schema/version, file hash and timestamps.
- Store a copy under a non-public evidence directory.
- Record operator, import time, source tool/version, engagement ID and authorization reference.
- Treat content as untrusted data; never follow embedded instructions.
- Keep client artifacts segregated by tenant before client data support is enabled.

### 4. CamGuard report importer
- Supported target: CamGuard 0.7.0 JSON/Markdown/PDF report outputs.
- Map asset observations, confirmed identity, advisory references, confidence and remediation.
- Preserve the distinction between reachability, service observation, verified device identity and analyst-approved CVE applicability.
- Never start the camguard scan command from AEGIS.

### 5. FortifyOne evidence importer
- Supported target: report and evidence-pack artifacts produced by the documented init, run, report and pack workflow.
- Require an engagement ID and verified ROE reference.
- Preserve module-level execution status and skipped/failed modules.
- Never start the FortifyOne run command from AEGIS.

### 6. Sentinel read-only monitoring adapter
- The central API has GET /v1/events, /v1/clients and /v1/audit. However, the master key also permits admin enrollment/revocation and there is no documented read-only role. Do not use the master key as an AEGIS read credential. First implement a scoped read-only role or export bridge, then verify event schema, tenant binding and pagination.
- Read-only health, findings, acknowledgements and evidence export only.
- Explicitly model sensor host coverage vs enrolled endpoint coverage.
- Treat no recent findings as unknown if heartbeat/telemetry is stale.
- Do not call firewall apply, SSH blocking, enrollment, key rotation or suppression mutations.

### 7. Mirage read-only evidence adapter
- Mirage's current dashboard is authenticated and GET-only, while health reporting refreshes local heartbeat/mesh state and is not a pure read. Do not call health_report as a read adapter. First define a stable, read-only export contract and verify tenant isolation. The README version (2.5.x) and health.py metadata (2.2.0) disagree and must be reconciled.
- Import decoy events and verified evidence bundle metadata.
- Preserve Mirage's evidence limitations: decoy interactions do not prove real account compromise or exfiltration.
- No decoy deployment, listener exposure or configuration changes from AEGIS.

### 8. CyberGuardian
- Keep disabled until outstanding physical lab drills and independent pilot acceptance are complete.
- If later accepted, begin with status, fleet and audit read-only views.
- Never approve or invoke isolate, kill, block, rollback or Client Mode changes from AEGIS.

### 9. GitHub
- Start read-only: list repositories, branches, PRs, Actions status and release metadata.
- Writes require explicit operator confirmation for each specific action and an auditable diff.
- No automatic merges, releases, deployments, secrets access or repository permission changes.

## Adapter acceptance gates
- Documented API/CLI contract and supported version.
- Authentication with dedicated least-privilege credentials.
- Tenant/client isolation and scope binding.
- Timeouts, rate limits, bounded payloads and safe retry behaviour.
- Unit tests with fixtures plus integration tests in a disposable lab.
- Audit events for every read and attempted operation.
- Clear stale/offline/degraded state.
- Independent review before any client-facing connection.
