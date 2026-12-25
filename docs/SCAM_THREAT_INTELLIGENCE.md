# Scam & Threat Intelligence Foundation

**Product:** TrinTech AEGIS  
**Owner:** TrinTech Digital Defense  
**Status:** Design baseline for implementation; not deployed  
**Target branch:** `feat/scam-threat-intelligence-foundation`

## 1. Purpose and scope

Add an analyst-controlled case workspace for documenting suspected scams, phishing, impersonation, fraud patterns and cyber threats affecting people or organisations in Trinidad and Tobago.

The first release includes:
- Case intake and analyst review.
- Digital evidence preservation and integrity verification.
- Fraud-pattern intelligence based on observable events and technical indicators.
- Evidence-linked intelligence reports.
- An EBC Electoral Information Reference page for lawful public/aggregate electoral research and official access guidance.

This is a defensive decision-support capability. It does not identify or locate private people, determine guilt, conduct intrusive investigations, or replace police, legal or regulatory processes.

## 2. Explicit EBC reference boundary

The EBC reference page may link to and describe these official resources:
1. Registration Look-Up.
2. Lists of Electors.
3. Sale of Election Reports, Maps and Lists.

Permitted functions for this reference module:
- Display official EBC links, source titles, retrieval date and a short purpose/access note.
- Explain how to request election reports, maps and lists through the EBC's published process.
- Store public election results, published electoral boundary references and aggregate statistics where the source permits reuse.
- Support geographic analysis at an appropriately aggregated level, without identifying individual electors.
- Record source provenance and the date the official page was checked.

Prohibited functions:
- No bulk download, scraping, indexing, caching or enrichment of named elector records.
- No voter-register name search as a suspect-identification or identity-verification feature.
- No extraction or display of residential addresses or other private elector details.
- No linking elector records to social accounts, phone numbers, payment data or case subjects.
- No inference that an individual is a suspect, resident, registrant or account owner from a name match.

The Registration Look-Up and Lists of Electors links are reference-only. A user must follow the EBC's own access controls, terms and lawful process. The application must not proxy, automate or bypass those controls. The EBC is not an identity-verification authority for scam attribution.

## 3. Analyst workspace and case lifecycle

Each case receives a random case ID and records:
- Case title and category.
- Intake date/time in UTC.
- Reporting channel and analyst.
- Short incident summary.
- Organisations, domains, URLs, phone/email indicators or accounts supplied as evidence.
- Scope and handling restrictions.
- Status: `new`, `triage`, `evidence_review`, `analysis`, `report_draft`, `referred`, `closed`.
- Confidence and rationale, kept separate from case status.

A case must not require a person's full name, residential address, date of birth, voter status or other sensitive personal data. If a report contains unnecessary personal data, redact it before storage. Store only the minimum information needed to assess the reported activity.

Cases are private to the authorised analyst workspace. The current AEGIS prototype has no staff RBAC or tenant isolation; therefore this feature must remain local/test-only and must not accept client-sensitive or production case data until those controls are implemented and independently verified.

## 4. Digital forensics and evidence preservation

Evidence items should record:
- Random evidence ID and parent case ID.
- Original filename (sanitised for display) and media type.
- Source description and collection method.
- Collector and collection timestamp in UTC.
- Original SHA-256 digest and byte size.
- Storage object reference and encryption state.
- Optional derived-copy digest, tool/version and transformation notes.
- Chain-of-custody events: event type, actor, timestamp, reason and prior-event reference.

Requirements:
- Preserve originals as immutable evidence; analyse working copies.
- Hash at intake and verify the digest on every export or retrieval.
- Never silently overwrite an evidence item.
- Treat all submitted files, URLs, messages and metadata as untrusted data.
- Do not execute submitted files, open active content, follow suspicious links automatically or render untrusted HTML in the analyst interface.
- Do not automatically feed raw evidence into an LLM. Any later summarisation must use bounded, sanitised extracts and retain a human review step.
- Redaction creates a separately identified derivative; never alter the original.
- Evidence retention and deletion must be explicit, auditable and subject to a documented schedule and legal hold process.

The existing evidence vault is encrypted but has documented prototype limitations. Reuse it only after verifying the current branch's encryption implementation, retention behaviour, access control and backup/restore properties. Do not claim forensic-grade chain of custody until the event log and immutable storage controls are implemented and tested.

## 5. Fraud-pattern intelligence

The first release correlates technical and incident indicators, not private-person identities.

Supported indicator types:
- URL and domain.
- IP address and network range.
- Email address or sender domain when relevant to the reported event.
- Phone number only as a reported scam indicator, with restricted visibility and source context.
- Cryptocurrency wallet or payment reference only when supplied in a legitimate fraud report and handled under strict access controls.
- File hash, certificate fingerprint and malware family label.
- Message template or campaign signature.

Every indicator must include source, first-seen/last-seen timestamps where known, case linkage, confidence, handling restrictions and whether it is operator-reported or independently verified.

Correlation rules:
- Exact technical matches may link cases as a lead for analyst review.
- Similar wording, shared names, shared phone numbers or common hosting alone must not establish common control or attribution.
- No automated suspect ranking, guilt score, identity graph of private people or public accusation.
- Distinguish infrastructure association from operator attribution.
- A human analyst approves every cross-case link and records the reason.

## 6. Intelligence reporting

Reports should be generated from reviewed case data and contain:
1. Case ID, report version, classification and issue date.
2. Executive summary using neutral language.
3. Scope, question and limitations.
4. Incident timeline with timezone-normalised timestamps.
5. Evidence register with evidence IDs and hashes.
6. Technical indicators and source references.
7. Observations separated from assessments.
8. Confidence level with written rationale.
9. Alternative explanations and unresolved gaps.
10. Recommended protective actions and appropriate referral channels.
11. Analyst and reviewer sign-off fields.

Use the terms **reported**, **observed**, **corroborated**, **assessed** and **unverified** precisely. Do not label a person a scammer or attacker based only on a report, name match or indicator association. Reports must state that technical attribution is not proof of an individual's identity or guilt.

Export formats may include Markdown and PDF. Exported reports must not include hidden metadata, unnecessary personal data, internal secrets or unredacted third-party information.

## 7. Confidence model

Confidence describes support for a specific finding, not the guilt or trustworthiness of a person.

- **Low:** single uncorroborated report, incomplete source or ambiguous match.
- **Moderate:** multiple consistent observations, but meaningful alternative explanations remain.
- **High:** multiple independent, reliable sources or repeatable technical evidence support the specific finding.
- **Confirmed technical fact:** a reproducible measurement or verified source establishes a narrow technical fact; it does not confirm human attribution.

Every rating requires a rationale, source list, collection date and limitations. The application must not calculate a person's risk or guilt score.

## 8. Security and privacy requirements

- Keep the feature disabled for production use until managed OIDC/MFA, staff RBAC, tenant isolation, encrypted database/object storage, key management and audited access controls are implemented.
- Separate case metadata, evidence objects and report exports.
- Enforce least privilege and case-level access checks server-side.
- Record view, create, update, export, link, redact and delete events in the audit log.
- Apply request-size limits, content-type validation, safe filename handling and malware-safe storage.
- Do not expose case content in public dashboards, analytics or application logs.
- Do not send evidence or personal data to external services without explicit approval and a documented data-processing basis.
- No voter-list scraping, private-person location, doxxing, unauthorised account access, credential use, confrontation or public naming.
- Require written authorisation and exact scope before any technical testing against third-party systems.

## 9. Initial implementation milestones

### Milestone 1 - Foundation
- Add this specification and EBC reference page.
- Add typed case, evidence, indicator, timeline and report schemas.
- Add unit tests for validation and privacy boundaries.
- No external lookups or automated collection.

### Milestone 2 - Evidence workflow
- Integrate evidence intake with immutable originals, SHA-256 verification and chain-of-custody events.
- Add safe redacted derivatives and retention/hold controls.
- Test tampering, oversized files, invalid media and export integrity.

### Milestone 3 - Fraud-pattern analysis
- Add deterministic indicator normalisation and exact-match correlation.
- Require analyst review for every proposed cross-case link.
- Test false-positive cases and prohibit person-level attribution.

### Milestone 4 - Reporting
- Generate evidence-linked Markdown/PDF reports.
- Add neutral wording, confidence rationale, redaction and reviewer sign-off.
- Test that reports cannot imply guilt from unverified evidence.

### Milestone 5 - Acceptance
- Run the complete test suite on the exact feature branch.
- Review access control, privacy, encryption, retention, backup/restore and audit integrity.
- Keep production use blocked until the broader AEGIS cloud security gates are met.

## 10. Official EBC references

The UI should use these official destinations, checked at runtime or during a documented source review:
- EBC website: https://www.ebctt.com/
- Registration Look-Up: https://www.ebctt.com/registration-look-up/
- Lists of Electors: https://www.ebctt.com/lists-of-electors/
- Sale of Election Reports, Maps and Lists: link to the current EBC page and process from the official website; do not guess or hard-code an unverified endpoint.

If an official page moves or is unavailable, show the EBC homepage and mark the deep link as requiring verification. Do not scrape or mirror elector data.

## 11. Release status

This document is a design and implementation contract only. It does not mean the analyst workspace, evidence workflow, fraud correlation, reports, EBC integration, cloud controls or production deployment are implemented. Each milestone closes only with code, automated tests and review evidence.
