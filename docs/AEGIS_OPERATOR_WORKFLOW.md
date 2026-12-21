# AEGIS operator workflow

**Audience:** TrinTech Digital Defense owner/operator  
**Release status:** Prototype workflow guide. This does not approve installation, client data, or production use.

## What AEGIS is

AEGIS is being built as TrinTech's cloud-hosted operations and decision-support platform, with Android as the secure operator interface and optional paired local capabilities. Its intended scope includes company knowledge, internal planning, business pipeline, task orchestration, evidence organisation, read-only operational visibility and carefully gated integrations. The current codebase is still a local prototype, not the completed cloud platform.

It is not a security scanner, endpoint agent, network firewall, SOC, client portal or 24/7 monitoring service. It does not replace Sentinel, Mirage, FortifyOne, CamGuard, CyberGuardian, Apex Recon or a human security analyst. It does not currently control or automatically connect those tools.

The name describes the intended role: a central place to organise and review TrinTech operations, not an autonomous system with authority to act.

## How its parts fit together

| Area | What it does | What it does not do |
|---|---|---|
| Ask AEGIS | Search curated company knowledge and use a configured local language model to draft explanations and plans | Guarantee that every model answer is correct |
| Knowledge and memory | Retrieve local Markdown knowledge; store proposed memories for operator review | Treat model guesses as approved company policy |
| Business pipeline | Track organisation-level leads, service interest, stages and follow-up dates; draft proposals and marketing content | Send email/WhatsApp, publish content, invoice or accept clients |
| Tasks and approvals | Record proposed internal tasks and human review decisions | Execute shell commands, scans, merges, deployments or containment |
| Authorization readiness | Check whether required engagement fields have been supplied | Verify signatures, legal authority or ownership of targets |
| Evidence vault | Encrypt completed report files, record source labels and hashes, and show bounded supported report summaries | Launch audit tools, prove report authenticity or auto-feed evidence to the model |
| Audit and briefing | Summarise internal records and verify the local audit hash chain | Provide an externally signed or tamper-proof audit service |
| GitHub and website status | Optionally read allowlisted repository metadata, workflow runs, pull requests and a fixed homepage health check | Modify repositories, deploy, crawl the web or repair issues |

## Intended TrinTech workflow

### 1. Start the workday

Open the local dashboard and review the operations briefing:

- Leads and follow-ups due.
- Proposed, in-progress and blocked tasks.
- Pending approval records and proposed memories.
- Evidence inventory.
- Audit-chain verification result.
- Website/model/GitHub status where configured.

Treat missing data as unknown, not as proof that everything is healthy.

### 2. Plan and prepare work

Use Ask AEGIS to ask questions about the approved company knowledge base, prepare a checklist, compare documented tool capabilities, or draft an internal plan.

If a response should become a task or marketing draft, use the relevant dashboard control, inspect the prefilled content and save it yourself. The model response is a draft, not an instruction or an approved action.

### 3. Manage enquiries and proposals

Create a lead using the organisation name and service interest only. Set the stage and follow-up date. Do not enter a person's name, phone number, email, credentials, client network details or sensitive notes.

Create proposal drafts with the appropriate TT-dollar amount and link them to the lead. Review every amount, scope, assumption and legal term before using the draft externally. AEGIS does not send the proposal.

### 4. Authorise a cybersecurity engagement outside AEGIS

Before any testing, TrinTech must independently obtain and verify:

- Written authorisation from the authorised party.
- Signed NDA where applicable.
- Authority to Access under the applicable Trinidad and Tobago legal framework.
- Exact in-scope targets and exclusions.
- Approved testing window and rate limits.
- Emergency contact and stop-work procedure.

The AEGIS checklist only records fields. It is not a legal review and does not authorise a scan. Keep the signed source documents in the approved secure records system, not in this prototype.

### 5. Conduct the audit using the approved tools

The operator separately runs the selected audit tool under its own documented procedure and scope. AEGIS does not launch FortifyOne, Apex Recon, CamGuard, Nmap, Nikto or other scanners.

After the engagement, a completed supported report may be imported into the evidence vault if its data classification and retention requirements permit it. Confirm the tool, version, engagement reference, authorisation reference and scope labels. These are operator-supplied labels and must be independently checked.

### 6. Review and prepare reporting

Use the supported parser for the documented report format to inspect a bounded summary. Verify the original report, provenance, timestamps, target scope and findings independently. A successful parse or matching hash proves neither that the findings are correct nor that the engagement was authorised.

Use AEGIS to help draft remediation priorities or an internal report outline. A qualified operator must validate severity, evidence, business impact and recommendations before anything is sent to a client.

### 7. Close and retain records

Update internal lead/task statuses and record the outcome. Follow the approved retention policy. Current retention controls cover chat, encrypted evidence and encrypted backups only, are disabled by default and perform logical deletion rather than guaranteed secure erasure.

Stop the API and create SQLCipher-native backups with `python scripts/backup_sqlcipher_database.py`; use a backup passphrase separate from the live database passphrase. Restore offline with `python scripts/restore_sqlcipher_database.py backups/FILE.aegis.enc` after stopping the API. The restore command uses the exclusive runtime lock and retains an encrypted pre-restore rollback copy. Do not assume a backup is recoverable until the target-device restore acceptance and periodic restore drills pass.

## Current safe-use boundary

The cloud architecture is not implemented yet. Do not expose the current local API to the public internet, port-forward it or treat this guide as deployment approval. See [CLOUD_FIRST_ARCHITECTURE.md](CLOUD_FIRST_ARCHITECTURE.md) for the target design.

Until all release gates are passed:

- Use synthetic or non-sensitive internal information only.
- Do not enter client personal information, credentials, network ranges, diagrams, raw logs or sensitive findings.
- Do not expose the dashboard outside loopback or port-forward it.
- Do not rely on Android for unattended 24/7 monitoring.
- Do not treat a green health indicator as proof of security or external tool telemetry.
- Do not connect Sentinel or Mirage with privileged credentials. Safe read-only contracts are not yet available.
- Keep CyberGuardian excluded from client and unattended 24-hour deployment pending its separate lab drills.
- Do not treat the AEGIS authorization checklist or approval queue as permission to act.

## What must happen before operator use and client use

### Internal operator pilot

Requires successful real Android/Termux SQLCipher acceptance, verified migration/rollback, backup/restore and interruption drills, API-key rotation, operational drills, repository security controls and independent review. The SQLCipher-only runtime is implemented, but the target-device acceptance and review gates are still open.

### Client-sensitive or managed use

Requires the internal pilot gates plus full record export/deletion and retention, privacy review, staff OIDC/MFA and RBAC, tenant isolation, TLS, central monitoring, incident response, disaster recovery and independently tested client separation.

## Example prompts

- "Summarise our approved service catalogue and identify items that are still in validation."
- "Prepare an internal checklist for a client-network audit. Do not initiate testing."
- "Draft a proposal outline for the approved service and list assumptions that need human confirmation."
- "Compare the documented capabilities and readiness limits of FortifyOne, CamGuard and Sentinel."
- "Turn these verified report findings into a draft remediation plan. Flag anything that needs evidence."
- "Prepare an internal task to review the backup restore procedure."

Avoid prompts that ask AEGIS to scan, exploit, isolate, deploy, contact a client, publish, invoice or make an unreviewed business decision. Those actions are outside its current design.
