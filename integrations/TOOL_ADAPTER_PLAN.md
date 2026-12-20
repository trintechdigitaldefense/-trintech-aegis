# AEGIS tool adapter plan

## Current rule
No live TrinTech tool adapters are connected. AEGIS has an encrypted evidence vault for completed JSON, Markdown, text and PDF artifacts. It preserves provenance metadata and hashes. Operator-triggered bounded JSON parsers now support CamGuard 0.7.x and the documented FortifyOne structure; they do not automatically pass evidence to the model. AEGIS must never compose arbitrary CLI strings or pass model output to a shell.

## Implemented: encrypted evidence vault
- Operator-selected JSON/Markdown/text/PDF artifacts, maximum 5 MB.
- Full file content and engagement/scope/authorization references encrypted before storage.
- SQLite stores only source tool, timestamp, size and SHA-256.
- Passphrase required for upload and each decryption.
- No automatic indexing or model ingestion.
- See docs/EVIDENCE_VAULT.md.

## Future adapter sequence

### 1. CamGuard report parser (implemented for JSON 0.7.x)
- Parse CamGuard 0.7.0 report formats only after current JSON schema and fixtures are verified.
- Map asset observations, confirmed identity, advisory references, confidence and remediation.
- Preserve distinctions between reachability, service observation, verified identity and analyst-approved CVE applicability.
- Never start a CamGuard scan from AEGIS.

### 2. FortifyOne evidence parser (implemented for documented JSON structure)
- Parse report/evidence-pack outputs from the documented init, run, report and pack workflow.
- Require engagement ID and verified ROE reference.
- Preserve module-level execution status and skipped/failed modules.
- Never start FortifyOne CLI runs from AEGIS.

### 3. Sentinel read-only monitoring adapter
- Central API exposes GET /v1/events, /v1/clients and /v1/audit, but its master key also permits enrollment/revocation and no least-privilege read-only role is documented.
- Do not use the master key as an AEGIS read credential.
- First add a scoped read-only role or export bridge, then verify event schema, tenant binding and pagination.
- Model sensor host coverage separately from enrolled endpoint coverage.
- Treat no recent findings as unknown if heartbeat/telemetry is stale.
- Never call firewall apply, SSH blocking, enrollment, key rotation or suppression mutations.

### 4. Mirage read-only evidence adapter
- Current dashboard is authenticated and GET-only, but health reporting refreshes local heartbeat/mesh state and is not a pure read.
- Do not call health_report as a read adapter.
- Define a stable read-only export contract and verify tenant isolation first.
- README version (2.5.x) and health.py metadata (2.2.0) disagree and must be reconciled.
- Decoy interactions do not prove real account compromise or exfiltration.
- No decoy deployment, listener exposure or configuration changes from AEGIS.

### 5. CyberGuardian
- Disabled until outstanding physical lab drills and independent pilot acceptance are complete.
- If later accepted, begin with status, fleet and audit read-only views.
- Never approve or invoke isolate, kill, block, rollback or Client Mode changes from AEGIS.

### 6. GitHub
- Implemented local adapter supports allowlisted repository metadata, Actions run summaries and pull-request summaries using GET only.
- Dedicated fine-grained token is optional and not configured by default.
- No automatic merges, releases, deployments, secrets access or repository permission changes.

## Shared adapter acceptance gates
- Documented API/CLI contract and supported version.
- Dedicated least-privilege credentials.
- Tenant/client isolation and engagement scope binding.
- Timeouts, rate limits, bounded payloads and safe retry behaviour.
- Unit tests with fixtures plus integration tests in a disposable lab.
- Audit events for every read and attempted operation.
- Clear stale/offline/degraded state.
- Independent review before any client-facing connection.
