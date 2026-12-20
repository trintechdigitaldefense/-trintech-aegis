# Integrations

No adapters are connected. Inspect each target repository and verify its actual API/CLI, version, authentication, tenant boundaries, read-only scope, rate limits and evidence provenance before implementation.

Start read-only. Never add generic shell execution. Client assessment workflows must enforce written authorization, NDA, Authority to Access, target/scope, window, rate limits and emergency contact.

## Optional GitHub read-only connection

AEGIS now includes an allowlisted GET-only adapter for repository metadata and GitHub Actions run summaries. It does not create issues, edit files, merge pull requests, deploy, or access secrets.

To enable it locally, create a fine-grained GitHub token restricted to the repositories AEGIS should inspect. Grant only repository Metadata: read, Actions: read and Pull requests: read. Add the token to the private .env file as AEGIS_GITHUB_TOKEN and keep AEGIS_GITHUB_REPOS as a comma-separated allowlist. Never commit the token or print it into logs. AEGIS refuses repository names outside the allowlist.

The integration is optional and remains disconnected until the operator configures the token. The ChatGPT GitHub connection does not automatically transfer credentials to this separate local application.
