# Security policy

## Supported status

AEGIS is under active development. No release is currently approved for client-sensitive data, multi-user hosting or unattended 24-hour operation.

## Reporting a vulnerability

Do not open a public issue containing exploit details, credentials, client information or sensitive evidence.

Send a concise report to **trintechdigitaldefense@gmail.com** with:
- Affected AEGIS version or commit SHA.
- Component and environment.
- Reproduction steps using synthetic data only.
- Expected and observed behaviour.
- Potential impact and any suggested mitigation.

Do not include real passwords, API tokens, personal information or client network data. Ask before sending attachments containing potentially sensitive material.

TrinTech Digital Defense will acknowledge reports as operational capacity permits. No guaranteed response or remediation time is promised by this development policy.

## Scope and safety

- Test only a local copy or environment you own or are explicitly authorized to assess.
- Do not test against TrinTech customers, third-party systems or live networks without written authorization and agreed scope.
- Do not attempt denial of service, destructive actions, data exfiltration or persistence.
- AEGIS does not authorize testing of connected TrinTech tools or client environments.

## Security controls

The repository CI currently includes automated tests, Bandit, pip-audit, CycloneDX SBOM generation and a high-confidence scan of tracked text files for common secret patterns. These checks are useful controls, not a substitute for independent security review or GitHub's repository-level secret scanning and branch protection settings.
