# AEGIS Cloudflare Worker (initial vertical slice)

This is the first cloud-native operator workspace slice alongside the existing FastAPI prototype. It is intentionally small: Cloudflare Access identity validation, a single named operator allowlist, a mobile-first dashboard, task and organisation-level business lead listing/creation, a searchable operator knowledge base, a generated operational snapshot, human approval records, and audit metadata in D1.

It is **not** the completed AEGIS platform. It has no evidence upload, client tenancy, model gateway, scheduled worker, autonomous executor, Sentinel/Mirage integration, lead editing or production acceptance. Knowledge notes are operator-owned internal reference material, not a client document store.

## Free-only setup

1. Create a free Cloudflare account. Do not enable Workers Paid or any pay-as-you-go add-on.
2. Create a D1 database named `trintech-aegis` and copy its database ID.
3. Replace `REPLACE_WITH_DATABASE_ID` in `wrangler.toml`.
4. Deploy the Worker, then open Workers & Pages > trintech-aegis > Settings > Domains & Routes and enable Cloudflare Access for the Worker URL. Set the Access policy to allow only the operator's identity. Cloudflare documents Worker-level Access protection for the workers.dev URL.
5. Configure Worker variables:
   - `ACCESS_TEAM_DOMAIN`: team domain only, e.g. `example.cloudflareaccess.com`.
   - `ACCESS_AUD`: the Access application's audience tag.
   - `OPERATOR_EMAIL`: the exact verified operator email.
   - `APP_ORIGIN`: exact browser origin, with scheme and hostname.
6. Set `APP_ORIGIN` to the exact `https://<worker>.<account-subdomain>.workers.dev` origin shown by Cloudflare.
7. Apply the migration: `npx wrangler d1 migrations apply trintech-aegis --remote`.
8. From this directory run `npm install`, `npm run typecheck`, then `npx wrangler deploy`.
9. Verify unauthenticated API requests return 401, unconfigured service returns 503, the wrong identity returns 401, and the allowlisted operator can use `/api/v1/me` and `/api/v1/tasks`.

Do not deploy until the Access application and Worker variables are correctly configured. Never commit credentials or tokens. Do not put client data or sensitive security findings into this pilot.

## Endpoints

- `GET /healthz`: non-sensitive service liveness only.
- `GET /api/v1/me`: verified operator identity.
- `GET /api/v1/audit`: list up to 100 recent audit events for the authenticated operator.
- `GET /api/v1/briefing`: operator-scoped counts and static operational guidance for current tasks, leads, approvals and knowledge notes.
- `GET /api/v1/tasks`: list up to 100 tasks owned by the authenticated operator.
- `POST /api/v1/tasks`: create a bounded internal task and audit event.
- `GET /api/v1/leads`: list up to 100 organisation-level business records.
- `POST /api/v1/leads`: create an organisation-level business record and audit event.
- `GET /api/v1/approvals`: list approval requests.
- `POST /api/v1/approvals`: create a pending human-review record.
- `POST /api/v1/approvals/{id}/decision`: record an operator's approval or rejection. This records a decision only; it never executes the described action.
- `GET /api/v1/knowledge?q=...`: search the authenticated operator's knowledge notes by title, category or body.
- `GET /api/v1/knowledge/{id}`: read a full note owned by the authenticated operator.
- `PATCH /api/v1/knowledge/{id}`: update an owned note and record an audit event.
- `DELETE /api/v1/knowledge/{id}`: delete an owned note and record an audit event.
- `POST /api/v1/knowledge`: create an operator-owned internal knowledge note and audit event (12,000-character body limit).

Mutating requests require an exact `Origin` match to `APP_ORIGIN`. All API routes require a valid Cloudflare Access JWT with matching issuer, audience, RS256 signature, email claim matching the exact operator allowlist.

## Local development

Run the Worker unit tests and static type-check before local development:

```sh
npm test
npm run typecheck
```

The automated Worker tests include two layers. Worker request tests cover health and static-response security headers, fail-closed missing configuration, unauthenticated API rejection, signed RS256 Access JWT acceptance, non-allowlisted identity rejection, and operator-scoped read-query assertions using a lightweight fake D1 binding. Separate Workers Vitest integration tests run against the local Workers runtime and D1 SQLite implementation, apply the repository's four migrations, verify the expected schema, exercise operator-separated queries and approval/audit batch semantics, and check a schema constraint. Route-level D1 tests also send signed Access JWT requests through the Worker and verify task, lead, approval, knowledge and audit read isolation, cross-operator knowledge read/update/delete denial, cross-operator approval-decision denial, and operator-scoped briefing counts. They do not yet cover every authenticated route or every write path, and do not replace deployed Cloudflare Access and production staging acceptance.


Use a local D1 database and test Access JWT verification in a controlled test harness. Do not disable authentication in a deployed environment. The current implementation intentionally fails closed when identity variables are missing.

## Important limits

The Free plan has daily request, CPU, database read/write and storage quotas. This Worker does not run continuous jobs and does not promise 24/7 monitoring. Export D1 data and test restoration before any schema migration. Keep the original FastAPI prototype available until feature parity and migration acceptance are demonstrated.

## Knowledge-base handling

The knowledge base is limited to non-sensitive internal procedures and reference notes. A best-effort input guard checks task, lead, approval and knowledge text for common email, phone, private IPv4, secret-assignment and private-key patterns. This is not comprehensive DLP and is not a substitute for encryption or operator review. Do not store client personal information, credentials, private network ranges, diagrams, raw logs or sensitive security findings. Records are isolated by the authenticated Access subject and writes are paired with application audit events. The current search is bounded SQL `LIKE` search, not semantic/AI retrieval. Operators can edit or delete their own notes; those mutations generate audit events. Approval decision state changes and their audit events are committed together in a D1 batch. D1 application audit events are not cryptographically immutable and this history is not an independently tamper-proof ledger.
