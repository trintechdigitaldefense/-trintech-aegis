# TrinTech tool inventory reviewed for AEGIS

**Review date:** 2026-12-20  
**Evidence source:** README and operating documentation in the linked TrinTech repositories. This is a documentation review, not a live runtime health check.

| Tool | Repository evidence | AEGIS integration status | Safe role |
|---|---|---|---|
| Sentinel | Private repository; README identifies v3.16.21 and supervised monitoring pilot readiness. One sensor deeply monitors its own host; LAN discovery does not fully protect every discovered endpoint. Multi-host coverage requires enrolled agents. | Not connected. The central server exposes GET events/clients/audit routes, but the master key also authorizes enrollment/revocation; no least-privilege read-only role is documented. No safe credential is available to AEGIS. Do not connect with the master key. | Read-only health, alert and evidence ingestion after adapter contract review. No firewall or SSH blocking actions. |
| Mirage | Private repository; README identifies v2.5.x. Stages 1–4 complete, dashboard MVP, integrations partial, multi-tenant hardening/soak testing/signed release still open. README says 2.5.x while health.py heartbeat metadata says 2.2.0; verify deployed runtime version before ingestion. SMB decoys are low-interaction; HTTPS disabled until TLS termination exists. | Not connected. | Read-only decoy interaction/evidence ingestion. Never interpret a decoy hit as proof of real account compromise or data theft. |
| CyberGuardian | Public repository; documentation describes supervised control plane with Client Mode ON and human approval for isolate/kill/block. Its pilot scope is Linux-host visibility, not full multi-OS EDR or 24/7 SOC. | Not connected and not approved for client or unattended 24-hour operation pending outstanding physical lab validation/drills. | Documentation and status visibility only until formal acceptance. No containment integration. |
| CamGuard | Public repository; README identifies stable v0.7.0. Bounded private IPv4 reachability checks, technician-verified inventory, review-only NVD/KEV advisories, exact-match correlation and JSON/Markdown/PDF reports. | Not connected. | Import completed report files only after validating schema, scope, timestamps and provenance. Do not launch scans. |
| FortifyOne | Private repository; README identifies it as TrinTech's primary audit engine. CLI workflow: init with ROE, run ordered modules, report and evidence pack. | Not connected. No supported stable API contract verified. | Import signed/structured engagement outputs only. Execution remains manual and outside AEGIS. |
| Apex Recon | Private repository; README identifies v2.1.0 CLI framework for external OSINT, SMB auditing and web application scanning. Optional Nikto and Nmap. | Not connected. CLI-only workflow observed; no API contract verified. | Import output artifacts only. Treat as secondary/legacy audit tool pending operator selection and capability validation. |
| TrinTech Mobile | Private repository; Android client booking/operations prototype. README says development-only backend, demo dashboard data and missing production auth/RBAC/tenant isolation/backup controls. | Not connected. | No client data synchronization until the mobile backend is production-hardened. |

## Operating decisions

1. FortifyOne is the primary point-in-time audit engine according to its repository documentation.
2. CamGuard is the specialized CCTV assessment workflow.
3. Sentinel and Mirage are proposed supervised protection layers, subject to their own client-specific deployment evidence and staffing/coverage limits.
4. CyberGuardian remains excluded from client deployment and unattended 24/7 use until the outstanding physical lab drills are independently evidenced and accepted.
5. Apex Recon is not silently substituted for FortifyOne. Keep it separate until its current supported capabilities and intended product role are confirmed.
6. No tool is live-connected to AEGIS merely because its repository exists.

## Common ingestion contract

Every future adapter must expose tool name, repository, release/version and source commit; last successful health check and timestamp; tenant/client and engagement identifiers; explicit scope and authorization reference; event/report type and creation time; evidence path or immutable content hash; severity, confidence and verification status; and adapter errors/stale-data state.

An adapter must default to read-only, validate input sizes and schemas, reject unknown tenants/scopes, and preserve original evidence. No model-generated shell commands.
