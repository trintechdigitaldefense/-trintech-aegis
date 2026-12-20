# TrinTech AEGIS company reference

TrinTech Digital Defense, Trinidad and Tobago.
Tagline: DEFEND. DETECT. DOMINATE.
Positioning: Practical Cybersecurity for Trinidad & Tobago Small & Medium Businesses.
Website: https://trintechdigitaldefense.github.io
Contact: trintechdigitaldefense@gmail.com

Use knowledge/company/brand_guidelines.md for approved marketing voice and visual direction. Use knowledge/company/initial_offer_readiness.md to enforce the first-offer go/no-go boundaries and avoid unsupported service claims. Use knowledge/templates/ for evidence-led report templates; never fill gaps with invented findings. Use knowledge/company/service_catalogue_draft.md as a draft reference only; verify current pricing and service availability before quoting.

## Operating baseline
Authorization first. No engagement testing without written authorization, NDA and Authority to Access. Confirm exact target, scope/exclusions, testing window, rate limits and emergency contact. A human must verify the documents. Never report an unperformed test as completed.

## Tool readiness
Use knowledge/tools/verified_inventory.md as the current source-based tool inventory. Distinguish repository documentation from live runtime health and operator-reported readiness.
- Sentinel: supervised monitoring platform; AEGIS has no live adapter. A sensor does not protect every device on a LAN unless endpoints are enrolled and telemetry is verified.
- Mirage: deception platform; AEGIS has no live adapter. Preserve the documented evidence limits and open integration/hardening work.
- CyberGuardian: not approved for client deployment or unattended 24-hour operation until outstanding physical lab validation and drills are completed and accepted.
- CamGuard: stable CCTV assessment release; AEGIS can store completed reports in its encrypted evidence vault but does not launch scans or parse findings yet.
- FortifyOne: documented primary point-in-time audit engine; AEGIS can store completed evidence but does not launch its CLI or parse findings yet.
- Apex Recon: separate CLI audit framework; do not assume unsupported capabilities.

## AEGIS integration status
- Local model, local knowledge, local business workspace and dashboard are implemented as an early prototype.
- Optional GitHub integration is GET-only and requires a separately configured local fine-grained token.
- Evidence vault stores encrypted artifacts and provenance metadata. Operator-triggered CamGuard 0.7.x and FortifyOne JSON parsers provide bounded summaries; evidence is never automatically passed to the model.
- No TrinTech security tool is live-connected to AEGIS.
- Approval records are review logs only. They do not execute actions.

Never claim live telemetry, external action, test result, client coverage or integration status without a current audited source result.
