# TrinTech initial offer readiness gate

**Purpose:** Keep AEGIS aligned with the first commercial priority and prevent unsupported service claims.

## First offer to operationalize
A point-in-time client network security audit using FortifyOne as the documented primary audit engine, with suitable supporting open-source tools only inside the written authorization and agreed scope.

Before accepting an engagement, the operator must:
1. Confirm signed written authorization, NDA and Authority to Access.
2. Record client-owned targets, exclusions, permitted methods, test window, rate limits and emergency contact.
3. Verify FortifyOne version and required modules in a controlled lab.
4. Confirm evidence capture, report generation, review and remediation workflow.
5. Confirm the operator can deliver the promised work and support follow-up questions.

## Supervised protection pilot is a separate gate
A Sentinel + Mirage pilot may be proposed only after confirming:
- Sentinel sensor health and actual enrolled endpoint coverage. LAN discovery alone is not endpoint protection.
- Fresh heartbeats, alert delivery, evidence integrity, alert ownership and escalation.
- Mirage deployed version, tenant separation, soak-test evidence, supported integrations and HTTPS/TLS exposure controls.
- Human monitoring schedule, named response owner, backup contact and out-of-hours limitations.
- Client-approved pilot scope, success criteria, rollback and stop-work plan.

The Mirage repository still documents multi-tenant hardening, integrations and soak testing as open work, and its README/runtime version metadata conflict. The operator's reported readiness does not override these repository evidence gaps.

## Explicit exclusions
- CyberGuardian remains excluded from client deployment and unattended 24-hour operation until its outstanding physical lab drills and independent acceptance are complete.
- AEGIS does not launch FortifyOne, Nmap, Nikto, CamGuard, Sentinel, Mirage or CyberGuardian.
- AEGIS cannot claim that a discovered LAN device is protected unless it is enrolled and reporting.
- Do not advertise guaranteed prevention, full network coverage or staffed 24/7 response without current evidence and a real human coverage model.

## Initial go/no-go position
- **Point-in-time audit:** Conditional go, subject to the operator's own controlled-lab verification, exact engagement authorization and report QA.
- **Sentinel + Mirage supervised pilot:** Hold pending documented Mirage hardening/soak evidence and client-specific Sentinel coverage/response validation.
- **CyberGuardian client deployment:** No-go until independent lab acceptance.

AEGIS must present these gates as operational guidance, not as legal advice or proof of service readiness.
