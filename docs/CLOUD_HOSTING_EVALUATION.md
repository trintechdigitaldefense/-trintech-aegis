# AEGIS cloud hosting evaluation

**Review date:** 20 December 2026  
**Decision status:** Candidate evaluation only. No cloud account, service, database, bucket, identity provider or paid resource has been created.

## Requirements used

The first cloud deployment is a private TrinTech operator workspace, not a client multi-tenant portal. It needs a continuously available FastAPI service, managed PostgreSQL, background workers, private service-to-database connectivity, TLS, backups/PITR, secrets handling, object storage and a credible path to stronger identity and observability.

Provider workspace SSO is not the same thing as application-user authentication. AEGIS still needs application OIDC, MFA, secure sessions, RBAC and per-resource authorization.

## Candidate comparison

### Render — strongest first staging candidate

Advantages:
- Runs FastAPI as a Python web service or Docker container and supports separate background workers.
- Offers managed PostgreSQL, private networking between services in the same region, connection pooling and point-in-time recovery on paid databases.
- Has regions in Virginia and Ohio, which are candidate locations to latency-test from Trinidad and Tobago.
- Entry compute and database pricing is comparatively straightforward.

Limitations:
- The published regions do not include the Caribbean; region selection needs real latency testing.
- No integrated general-purpose evidence object store is identified in the reviewed pricing page; use a separate private S3-compatible object store with its own access controls and retention.
- Render workspace OIDC/SSO features must not be confused with OIDC for AEGIS application users. AEGIS needs its own identity integration.
- Hobby workspace PITR window is three days; Pro or higher extends it to seven days. Neither replaces independent backup exports and restore drills.
- Workspace plan and service compute are separate charges.

Published indicative monthly compute for an initial non-HA staging layout:
- Web/API: 1 CPU, 2 GB RAM = US$25.
- Background worker: smallest always-on worker tier = approximately US$7, subject to current service pricing and workload sizing.
- PostgreSQL: 1 GB RAM = US$19.
- PostgreSQL storage: 5 GB = US$1.50 at US$0.30/GB.
- Indicative subtotal: approximately US$52.50/month, before object storage, identity provider, model usage, domain, taxes, backups beyond included features, logs/metrics, bandwidth or scaling.

This is a planning estimate, not a quote. Re-check live pricing before provisioning.

### AWS Lightsail — viable alternative, higher baseline for encrypted managed database

Advantages:
- Offers container services, managed databases and object storage in a simpler fixed-price product.
- Has a South America (São Paulo) region as well as US East regions.
- Container service sizes include a 1 CPU / 2 GB option at US$40/month.
- Object storage bundles are available, including a 5 GB bundle at US$1/month.

Limitations:
- The current published managed database pricing shows the 1 GB standard plan at US$15/month with no data encryption; the 2 GB standard plan is US$30/month and marked as encrypted. AEGIS must not use the unencrypted database tier for production.
- The 2 GB encrypted database plus 1 CPU / 2 GB container service creates an indicative US$70/month base before other services.
- Queueing, identity, worker design, monitoring and deployment automation need additional design and cost review.
- São Paulo, Virginia and Ohio should be measured from the actual operator/client locations; geography alone does not prove best latency.

## Recommendation

Use **Render as the first staging candidate**, not as an automatic production approval. It offers the shortest path to a managed FastAPI service, PostgreSQL and a separate worker while keeping the initial bill relatively predictable. Keep the application private and use synthetic data during this stage.

Before provisioning:
1. Measure response latency from Trinidad and Tobago to Render Virginia and Ohio.
2. Review current provider terms, data processing terms, support access, region/residency implications and backup locations.
3. Verify database encryption at rest, TLS, network isolation, backup/PITR behaviour and incident notification commitments from current provider documentation.
4. Select an application OIDC provider with MFA and account recovery controls.
5. Select private object storage and verify encryption, signed URL expiry, object versioning, lifecycle/deletion and audit logs.
6. Set strict monthly budget alerts and spending limits.
7. Confirm the estimated monthly total with all selected services before creating paid resources.

## No deployment yet

This evaluation does not authorize exposing the current prototype. The API still uses a single static API key and SQLite; it lacks application OIDC/MFA, RBAC, managed persistence, object-store integration, distributed rate limiting, production monitoring and tested recovery. These must be implemented and verified before public ingress.

## Official references

- Render pricing: https://render.com/pricing
- Render FastAPI hosting: https://render.com/hosting/fastapi
- Render regions: https://render.com/docs/regions
- Render PostgreSQL: https://render.com/docs/postgresql
- Render PostgreSQL backups: https://render.com/docs/postgresql-backups
- AWS Lightsail pricing: https://aws.amazon.com/lightsail/pricing/
- AWS Lightsail regions: https://docs.aws.amazon.com/lightsail/latest/userguide/understanding-regions-and-availability-zones-in-amazon-lightsail.html
