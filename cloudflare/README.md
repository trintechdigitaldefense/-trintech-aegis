# AEGIS Cloudflare Worker (initial vertical slice)

This is the first cloud-native operator workspace slice alongside the existing FastAPI prototype. It provides Cloudflare Access identity validation, a single named-operator allowlist, a mobile-first dashboard, tasks, organisation-level business leads, a searchable operator knowledge base, operational briefing, human approval records and audit metadata in D1.

It is **not** the completed AEGIS platform. It has no evidence upload, client tenancy, model gateway, scheduled worker, autonomous executor, Sentinel/Mirage integration, lead editing or production acceptance. Knowledge notes are operator-owned internal reference material, not a client document store.

## Free-only setup

1. Create a free Cloudflare account. Do not enable Workers Paid or any pay-as-you-go add-on.
2. Create a D1 database named `trintech-aegis` and copy its database ID.
3. Replace `REPLACE_WITH_DATABASE_ID` in `wrangler.toml`.
4. Deploy the Worker, then open Workers & Pages > trintech-aegis > Settings > Domains & Routes and enable Cloudflare Access for the Worker URL. Set the Access policy to allow only the operator's identity.
5. Configure Worker variables:
   - `ACCESS_TEAM_DOMAIN`: team domain only, e.g. `example.cloudflareaccess.com`.
   - `ACCESS_AUD`: the Access application's audience tag.
   - `OPERATOR_EMAIL`: the exact verified operator email.
   - `APP_ORIGIN`: exact browser origin, with scheme and hostname.
6. Set `APP_ORIGIN` to the exact `https://<worker>.<account-subdomain>.workers.dev` origin shown by Cloudflare.
7. Apply the migration: `npx wrangler d1 migrations apply trintech-aegis --remote`.
8. From this directory run `npm install`, `npm run typecheck`, then `npx wrangler deploy`.
9. Verify unauthenticated API requests return 401, unconfigured service returns 503, invalid or non-allowlisted identities return 401, and the allowlisted operator can use the API.

Do not deploy until the Access application and Worker variables are correctly configured. Never commit credentials or tokens. Do not put client data or sensitive security findings into this pilot.

## Endpoints

- `GET /healthz`: non-sensitive service liveness only.
- `GET /api/v1/me`: verified operator identity.
- `GET /api/v1/audit`: list up to 100 recent audit events for the authenticated operator.
- `GET /api/v1/briefing`: operator-scoped counts and static operational guidance.
- `GET /api/v1/tasks`, `POST /api/v1/tasks`: list and create bounded internal tasks.
- `GET /api/v1/leads`, `POST /api/v1/leads`: list and create organisation-level business records.
- `GET /api/v1/approvals`, `POST /api/v1/approvals`: list and create human-review records.
- `POST /api/v1/approvals/{id}/decision`: record an operator approval or rejection. This records a decision only; it never executes the described action.
- `GET /api/v1/knowledge?q=...`: search the authenticated operator's knowledge notes.
- `GET /api/v1/knowledge/{id}`: read an owned note.
- `POST /api/v1/knowledge`, `PATCH /api/v1/knowledge/{id}`, `DELETE /api/v1/knowledge/{id}`: create, update and delete owned notes with audit events.

Dashboard assets and API routes require a valid Cloudflare Access JWT with matching issuer, audience, RS256 signature, expiry, subject and email matching the exact operator allowlist. The Worker independently checks the JWT before serving the dashboard, so an incorrectly configured outer Access policy does not expose the application shell. Mutating requests also require an exact `Origin` match to `APP_ORIGIN`. Configuration and verification failures are denied.

## Local development and automated verification

Run:

```sh
npm install
npm run typecheck
npm test
```

GitHub Actions also runs these checks alongside the Python test suite, tracked-secret scan, Bandit, pip-audit and CycloneDX SBOM generation.

Worker request tests cover health and static-response security headers, fail-closed configuration, unauthenticated API rejection, correctly signed JWT acceptance, non-allowlisted identity rejection, and invalid issuer, audience, expiry, subject and email claims. They also assert operator-scoped SQL reads using a fake D1 binding.

Workers Vitest integration tests run against the local Workers runtime and D1 SQLite implementation. They apply all four migrations, verify the schema, test operator-separated data, approval/audit batch semantics and schema constraints. Route-level D1 tests send signed JWT requests through the Worker and verify task, lead, approval, knowledge and audit read isolation; cross-operator knowledge read/update/delete denial; cross-operator approval-decision denial; operator-scoped briefing counts; authenticated task, lead, knowledge and approval writes; audit events; input guards; wrong-origin rejection; malformed JSON, incorrect content type, oversized body and rate-limit responses.

These are automated local tests, not deployed Cloudflare Access acceptance. They do not prove live account configuration, real-world availability, independent security review or production recovery. The tests also do not cover every possible failure mode.

## Important limits

The Free plan has daily request, CPU, database read/write and storage quotas. This Worker does not run continuous jobs and does not promise 24/7 monitoring. Export D1 data and test restoration before any schema migration. Keep the original FastAPI prototype available until feature parity and migration acceptance are demonstrated.

## Knowledge-base handling

The knowledge base is limited to non-sensitive internal procedures and reference notes. A best-effort input guard checks task, lead, approval and knowledge text for common email, phone, private IPv4, secret-assignment and private-key patterns. This is not comprehensive DLP and is not a substitute for encryption or operator review. Do not store client personal information, credentials, private network ranges, diagrams, raw logs or sensitive security findings. Records are isolated by the authenticated Access subject and writes are paired with application audit events. Search is bounded SQL `LIKE` search, not semantic/AI retrieval. D1 application audit events are not cryptographically immutable and this history is not an independently tamper-proof ledger.
