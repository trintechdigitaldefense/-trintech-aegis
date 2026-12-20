# AEGIS cloud-first architecture and delivery plan

**Decision:** Cloud-hosted AEGIS is the primary operating environment. Android is an authenticated operator client. Optional local capabilities remain available as a companion, not as the production system of record.

**Status:** Architecture decision and release plan. This document does not claim that cloud hosting, authentication, database encryption, tenant isolation or local-agent connectivity has been implemented.

## 1. Product boundary

AEGIS is TrinTech Digital Defense's private operations and decision-support platform. It is intended to bring together company knowledge, internal planning, business pipeline, tasks and approvals, evidence organisation, reporting assistance and carefully scoped operational visibility.

AEGIS is not automatically a SOC, scanner, firewall, endpoint agent or 24/7 monitoring service. Sentinel, Mirage, FortifyOne, CamGuard, CyberGuardian and Apex Recon remain separate products until each has a reviewed, least-privilege integration contract and acceptance evidence.

No integration may grant AEGIS unrestricted shell access, arbitrary scanning, exploit execution, automatic containment, customer messaging, publishing, invoicing, payments or deployment authority. High-impact operations remain human-gated and separately engineered.

## 2. Target logical architecture

```text
Android / Desktop Browser
        |
        | HTTPS + OIDC session + MFA
        v
Public edge: DNS / TLS / WAF / rate limits
        |
        v
AEGIS web/API service (private application network)
        |              |                |
        |              |                +--> Central audit / monitoring
        |              |
        |              +--> Private model gateway
        |                    |--> approved cloud model OR
        |                    +--> optional local inference connector
        |
        +--> Managed PostgreSQL (private network, encrypted storage)
        |
        +--> Encrypted object storage (evidence and exports)
        |
        +--> Queue + isolated workers (only approved bounded jobs)

Optional local companion:
Android / approved local host --> outbound authenticated connection only
                                  to a narrowly scoped AEGIS service
```

The diagram is conceptual. No provider, region, database service, model vendor or cloud deployment has been selected or provisioned.

## 3. Deployment stages

### Stage 0 — architecture and threat model

- Define data classes, trust boundaries, abuse cases and recovery objectives.
- Select a cloud provider and region only after reviewing data residency, contractual terms, privacy obligations, backup location, support access and cost.
- Decide whether the first release is a single-operator private workspace or a staff multi-user system. Do not imply client multi-tenancy.
- Establish infrastructure-as-code, separate development/staging/production environments and a documented rollback path.
- Threat-model prompt injection, account takeover, cross-tenant access, malicious uploads, compromised local connectors, supply-chain compromise, model data leakage and insider misuse.

### Stage 1 — private cloud operator workspace

- Deploy the dashboard and API behind HTTPS on a private application network.
- Use a maintained OIDC identity provider with MFA, secure sessions, short-lived access tokens and explicit logout/revocation.
- Replace the current single shared API-key gate before any public network exposure.
- Use managed PostgreSQL with TLS, encrypted storage, private networking, least-privilege database roles and tested point-in-time recovery.
- Store evidence in private object storage with server-side encryption, strict object access policy, size/type validation, malware scanning and retention controls.
- Keep secrets in a cloud secret manager; never put credentials in source, images, logs, build arguments or client-side code.
- Add central structured logs, metrics, security alerts and append-only audit export.
- Keep the model gateway private. Minimise prompt data, redact secrets, define retention, and do not send client information to an external model until contractual/privacy review and explicit data-flow approval.
- Start with one TrinTech operator account. No client accounts or cross-tenant records in this stage.

### Stage 2 — secure staff collaboration

- Add role-based access control (RBAC), separate staff/admin roles, just-in-time privileged access and periodic access reviews.
- Enforce authorization on every API route and every object lookup, not only in the dashboard.
- Add a shared rate-limit store, request correlation IDs, security event alerts and session/device revocation.
- Add tested export, retention, deletion, legal hold and restore workflows for each record class.
- Add approval workflows with immutable decision history. An approval record is not itself an execution permission.
- Complete independent application, cloud configuration and penetration testing before operational expansion.

### Stage 3 — client portal and tenant isolation

This is a separate release, not a switch to turn on in Stage 1.

- Define tenant identity and ownership for every row, file, queue item, cache key, audit event and model context.
- Enforce tenant isolation at the database layer (for example, PostgreSQL row-level security) and in application authorization; test bypass and confused-deputy cases.
- Separate client users from TrinTech staff and administrators. Apply least privilege and MFA to both.
- Provide client-specific data export, deletion, retention, consent and incident notification processes.
- Conduct independent cross-tenant isolation tests and obtain release-owner sign-off before client onboarding.

### Stage 4 — optional local capabilities

- Android remains an authenticated browser/client first; it is not the always-on cloud host.
- Optional local inference may run on an operator-controlled device for approved non-sensitive workloads.
- A local connector must initiate outbound connections, use device-bound credentials or certificates, support revocation, accept only explicitly defined jobs, and have no general shell or network-scanning capability.
- Do not expose local API ports to the LAN or internet. Do not use inbound port forwarding.
- Local cache contents must be minimal, encrypted where supported, expiry-controlled and safe to wipe.
- A disconnected local device must not silently bypass cloud authorization or become an alternate privileged control plane.

## 4. Required changes from the current prototype

The current repository is a local FastAPI + SQLite prototype. It is not safe to deploy publicly as-is.

| Current design | Cloud requirement |
|---|---|
| One static bearer API key | OIDC, MFA, secure session lifecycle, RBAC and per-route authorization |
| SQLite database | Managed PostgreSQL, migrations, TLS, private networking, encrypted backups and recovery drills |
| Database path constrained to repository | Managed database connection via secret manager; no local filesystem database in production |
| Local model endpoint | Private model gateway with explicit provider/data-flow policy and redaction |
| In-memory rate limits | Shared distributed rate limiting at edge and application layers |
| Local evidence directory | Private encrypted object storage with access policy, scanning, versioning and lifecycle controls |
| Local hash-chain audit table | Append-only central audit export with restricted write/read roles and independent retention |
| Loopback-only assumptions | HTTPS edge, private service networking, strict ingress/egress policy and security headers |
| Single local operator | Explicit user identity, roles, session revocation and object-level authorization |
| Local backup scripts | Automated encrypted database/object backups, point-in-time recovery and restore drills |

The existing request-size controls, CSP, data guard, human approval boundaries and secret scanning are useful foundations, but they do not make the application cloud-ready.

## 5. Security and privacy requirements

- TLS 1.2 or later for every network hop; TLS 1.3 preferred where supported.
- No public database, object-store bucket, model endpoint, worker or local connector listener.
- MFA for all operator and staff accounts; phishing-resistant MFA preferred for administrators.
- Short-lived sessions, secure/HttpOnly/SameSite cookies, CSRF protection for cookie-authenticated writes, origin checks and session revocation.
- Authorization checks on every endpoint and resource; deny by default.
- Separate service identities and database roles for API, workers, migrations, backups and audit export.
- Central secrets management, rotation, emergency revocation and no secrets in logs.
- Strict upload validation, malware scanning, decompression limits and safe PDF/document parsing.
- Prompt-injection-resistant retrieval: treat all uploaded, retrieved, tool-returned and user-provided content as untrusted data.
- Model inputs/outputs must be governed by data classification, provider terms, retention settings and human review.
- Audit events must record actor, action, object, timestamp, outcome and correlation ID without logging passwords, tokens or unnecessary sensitive content.
- Tested incident response, disaster recovery, backup restore, dependency updates, vulnerability management and independent security review.
- Complete privacy/data-protection assessment for applicable Trinidad and Tobago requirements and any foreign cloud processing before production data is uploaded.

## 6. Cloud release gates

Do not expose the current prototype to the public internet or store client-sensitive data until the relevant gates are complete.

- [ ] Cloud provider, region, architecture and data-flow decisions approved.
- [ ] Threat model and privacy assessment reviewed.
- [ ] Infrastructure-as-code and separate staging/production environments.
- [ ] OIDC/MFA, session security, RBAC and per-route/object authorization implemented and tested.
- [ ] Managed PostgreSQL migration complete; no production SQLite fallback.
- [ ] Private object storage, evidence scanning and retention controls implemented.
- [ ] Secret manager and key rotation/recovery process tested.
- [ ] Shared rate limiting, WAF/edge protections and ingress/egress policy validated.
- [ ] Central monitoring, alerting, incident response and append-only audit export validated.
- [ ] Encrypted backups, point-in-time recovery and clean-environment restore drills pass.
- [ ] Model-provider privacy, retention and data-flow policy approved.
- [ ] Android browser access and optional local connector threat-tested.
- [ ] Independent security review completed; no unresolved critical/high findings.
- [ ] Release acceptance records exact commit, infrastructure version, test evidence, limitations and rollback procedure.

## 7. Immediate implementation order

1. Freeze public exposure: preserve loopback-only assumptions until cloud authentication and network controls replace them.
2. Separate configuration by environment and remove local-path assumptions from production configuration.
3. Introduce a repository/service boundary for persistence, then implement PostgreSQL migrations and integration tests.
4. Implement identity, sessions, RBAC and object-level authorization before exposing business or evidence routes.
5. Move evidence storage to a private object-store abstraction.
6. Implement centralized audit, rate limiting, observability, backup and recovery.
7. Add the private model gateway and explicit data handling controls.
8. Build Android-friendly responsive access, then the optional outbound-only local connector.
9. Complete independent review and staged acceptance.

**Release decision:** Cloud-first is the approved product direction, not a claim of production readiness. The current local prototype must remain private and limited to synthetic/non-sensitive internal data until the cloud release gates are evidenced.
