# AEGIS zero-cost build and hosting plan

**Decision:** Build and stage AEGIS using free tiers only. Do not create paid resources, enable pay-as-you-go billing, or add a payment card for this project. AEGIS must remain portable and must enforce usage limits in its own code.

**Target:** A private, small-scale cloud operator workspace with Android browser access. This is not a promise of always-on availability or a client production service.

## Recommended free stack

| Layer | Free-tier candidate | Use |
|---|---|---|
| Source control and CI | Existing private GitHub repository; GitHub Actions included free allowance | Source, tests, security checks and release artifacts |
| Static web frontend | Cloudflare Pages Free or Workers Static Assets | Responsive dashboard assets |
| API runtime | Cloudflare Workers Free | Small TypeScript API; no long-running Python process |
| Application database | Cloudflare D1 Free | Small structured operator records and audit metadata |
| Evidence/object files | Cloudflare R2 Standard free allowance | Only small, non-sensitive development fixtures until access controls and encryption policy are verified |
| Private access | Cloudflare Zero Trust / Access Free | Restrict dashboard to named operator identity; enforce an application-side identity check too |
| AI inference | Optional local model on an operator-controlled computer/device | Avoid paid model API dependencies; cloud agent features degrade gracefully when local inference is unavailable |
| Backups | Encrypted exports to operator-controlled storage plus documented manual restore | Do not depend on a free hosted database as the only copy |

The current FastAPI/SQLite prototype cannot simply be uploaded to Workers. Workers use a different runtime. The cloud API must be ported to TypeScript/JavaScript, or a different free Python host must be selected with its cold-start, ephemeral-storage and database-expiry limits accepted. The recommended approach is a small Worker API and D1, while retaining the FastAPI code as the local companion until its features are deliberately migrated.

## Published free-tier limits to design around

Limits change. Recheck official pricing and limits before deployment.

- Cloudflare Workers Free: up to 100,000 requests per day and a 10 ms CPU-time limit per request for the standard free plan.
- D1 Free: up to 5 million rows read per day, 100,000 rows written per day, and 5 GB total account storage; individual free database size is limited (currently documented as 500 MB).
- R2 Standard: 10 GB-month storage, 1 million Class A operations and 10 million Class B operations per month, with free internet egress.
- Pages Free: 500 builds per month and one concurrent build; static asset requests are free.
- Cloudflare Zero Trust Free: up to 50 users, with no uptime SLA. A single-operator AEGIS pilot is comfortably below the user limit.
- GitHub Actions: stay within the included free minutes/storage for the account and repository visibility; do not depend on frequent or always-on scheduled runners.

Official sources:
- Workers pricing: https://developers.cloudflare.com/workers/platform/pricing/
- D1 pricing: https://developers.cloudflare.com/d1/platform/pricing/
- D1 limits: https://developers.cloudflare.com/d1/platform/limits/
- R2 pricing: https://developers.cloudflare.com/r2/pricing/
- Pages limits: https://developers.cloudflare.com/pages/platform/limits/
- Zero Trust pricing: https://www.cloudflare.com/plans/zero-trust-services/
- GitHub Actions billing: https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-actions/about-billing-for-github-actions

## Zero-billing safeguards

1. Do not select any paid plan or enable paid add-ons.
2. Do not attach a payment method unless the account provider makes it unavoidable; if it does, stop and obtain the operator's explicit decision rather than enabling usage billing.
3. Configure alerts and conservative quotas where the provider supports them. Provider alerts are not a hard spending cap.
4. Enforce application-level daily request, storage, upload-size and model-call budgets.
5. Do not use services whose free allowance expires and then silently deletes the only database copy.
6. Export and verify backups before migrations and on a regular operator-controlled schedule.
7. Disable optional features cleanly when limits are reached; never fall back to an unmetered paid API.
8. Avoid third-party AI APIs as a required dependency. AEGIS must still work as a non-AI operations dashboard when local inference is unavailable.
9. Keep all client data, credentials, network diagrams, raw logs and sensitive security findings out of this free-tier pilot.
10. Never run an always-on scanner, continuous network monitor or unattended remediation worker under this architecture.

## Product capability at zero cost

### Build now
- Responsive private operator dashboard.
- Cloud identity gate using Access plus server-side JWT verification and a named-operator allowlist.
- D1-backed tasks, internal notes, business pipeline records and append-only activity metadata.
- Read-only GitHub and website status summaries using narrowly scoped credentials, when connected.
- Operator-triggered report organisation and safe summaries for synthetic/non-sensitive test data.
- Export and restore tooling, schema migrations, rate limits and bounded request sizes.
- Local model connector as an optional feature, with no paid model dependency.

### Defer until a safe free design is validated
- Evidence uploads and long-term evidence storage.
- Autonomous background workers and always-on scheduling.
- Multi-user collaboration and client tenancy.
- Sentinel/Mirage control or telemetry integration.
- Client-sensitive data and regulated records.
- External email/WhatsApp, publishing, purchases, billing, deployments and high-impact security actions.
- Production 24/7 monitoring or service-level commitments.

## Security conditions

- Cloudflare Access is an outer access gate, not a substitute for application authorization. Verify the signed Access JWT in the Worker, validate issuer, audience, expiry and subject, and enforce the operator allowlist.
- Deny all API access if identity configuration is missing or JWT verification fails.
- Do not use a shared static API key as the cloud identity system.
- Do not store secrets in D1, source code, browser storage, GitHub Actions logs or client-side bundles.
- Keep the initial deployment single-operator. Do not add a tenant identifier without designing and testing tenant isolation.
- Treat D1 as encrypted managed service storage but still classify it as a limited pilot store; do not upload client-sensitive information.
- Keep evidence storage private. Do not create public buckets or long-lived public object URLs.
- Use append-only audit events, strict input validation, request size limits, and explicit human approval for external or high-impact actions.
- Back up D1 and R2 independently; a free tier is not a disaster recovery plan.

## Why not Render Free as the main database

Render's free web service sleeps after 15 minutes idle and has an ephemeral filesystem. Its free PostgreSQL database expires after 30 days, has no managed backups, and can be deleted after the grace period. It is useful for a temporary demo, not as AEGIS's durable system of record. See https://render.com/docs/free.

## Build sequence

1. Add the Cloudflare Worker project, D1 schema and automated unit tests alongside the existing FastAPI prototype.
2. Implement Access JWT verification, single-operator allowlist, deny-by-default routing and secure headers.
3. Port one vertical slice first: operator identity, tasks, business leads and append-only audit events.
4. Add schema migration, export, backup and restore verification.
5. Build the responsive frontend and deploy it as static assets.
6. Add read-only GitHub and website connectors with minimum scopes and explicit rate limits.
7. Add optional local inference through an outbound authenticated connector, without arbitrary shell execution.
8. Run security tests, abuse tests, restore drills and a supervised operator acceptance review.
9. Deploy only after the operator creates/links the free Cloudflare account and confirms the exact service configuration. Do not enable paid billing.

## Availability and commercial boundary

Free-tier services can sleep, throttle, change limits, suspend usage, or provide no uptime SLA. The result can be a useful private development/operator tool, not a guaranteed 24/7 production platform. Never sell monitoring availability or client data handling based on this free-tier design.

## Initial source scaffold status

A Cloudflare Worker source slice exists in `cloudflare/`: RS256 Access JWT verification, issuer/audience/expiry/subject checks, exact single-operator email allowlist, fail-closed configuration, same-origin mutation checks, streamed request-body caps, per-operator rate limiting, operator-scoped D1 records, and audit events. The mobile-first dashboard includes tasks, organisation-level business records, approvals, knowledge notes, briefing and audit history. CI type-checks and tests the Worker; local D1 integration tests exercise migrations, operator isolation, write paths, malformed/oversized requests and rate limits. The latest recorded pipeline for commit `e03b21307703fcd4653c8139e5bb60f7e5cefb29` passed. This is source and automated test evidence only, not deployment or real Cloudflare Access acceptance. It has no evidence vault, full CRM lifecycle, model gateway or autonomous worker.

**Current status:** The free-only architecture and tested initial Worker slice are committed. No Cloudflare account is connected, no Worker is deployed, no D1 database is provisioned, and the existing FastAPI features have not been migrated. Do not describe this as production-ready or use it for client-sensitive information.
