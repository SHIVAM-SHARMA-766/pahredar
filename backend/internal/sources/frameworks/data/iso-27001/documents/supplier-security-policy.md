---
slug: supplier-security-policy
title: Supplier Security Policy
kind: policy
mandatory: false
clauses: ["8.1"]
controls: ["A.5.19", "A.5.20", "A.5.21", "A.5.22", "A.5.23", "A.5.14", "A.8.30"]
owner: ISMS Manager
approver: CTO
review: Annually, and when the supplier landscape, contract templates or legal obligations (DPDP Act, CERT-In directions) change
purpose: Sets out how Example Co identifies, tiers, assesses, contracts with, onboards, monitors and exits suppliers so that information and services that depend on them stay protected, including the clause library every supplier agreement is checked against.
audience: Everyone who buys or signs up for a product or service for Example Co, supplier owners, Finance, Legal, the ISMS Manager, auditors
tips:
  - Tie the policy to the money - no purchase order, card payment or SSO app without a supplier register ID - or shadow SaaS will bypass it.
  - Derive breach-notice hours from your own regulatory clocks (CERT-In 6 hours, DPDP intimation) and write the reasoning down; auditors ask why you chose them.
  - Do not send long questionnaires to hyperscalers; read their SOC 2/ISO reports and record the review instead.
  - Keep the clause library as an annex so Legal can update wording without re-approving the whole policy.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. The clause wording in Annex B is a starting point for your own legal counsel, not legal advice.

# Supplier Security Policy

| | |
|---|---|
| Document ID | ISMS-DOC-28 |
| Version | {{1.2}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-01-22}} |
| Classification | Internal — Annex B may be shared with suppliers |
| Next review | {{2027-01-22}} |
| Related | Supplier Register (ISMS-DOC-29), Cloud Services Policy (ISMS-DOC-30), Information Classification Policy (ISMS-DOC-24), Incident Response Plan (ISMS-DOC-31), Legal Register (ISMS-DOC-34) |

## 1. Purpose

Example Co runs ExampleCloud almost entirely on other organisations' services: Oracle Cloud for production, AWS for backups and disaster recovery, Google Workspace for identity and email, GitHub for source code and builds, and a dozen more. A failure or breach at any of them can become our incident. This policy makes sure we choose suppliers deliberately, bind them to the security we need, give them only the access they need, keep checking them, and leave them cleanly.

## 2. Scope

This policy applies to every external party that:

- stores, processes, transmits or can access Example Co information classified **Internal**, **Confidential** or **Restricted** (see ISMS-DOC-24), including customer data and employee personal data;
- has logical or physical access to our systems, networks, offices or devices; or
- provides a service that ExampleCloud or a core business process depends on, even if it holds no data (for example DNS, paging, SMS delivery).

It covers paid and free services, click-through SaaS, browser extensions and OAuth applications with access to Workspace or GitHub data, software components and agents we install, professional services (penetration testers, auditors, lawyers, accountants) and hardware vendors. Customer relationships are out of scope.

## 3. Roles

| Role | Responsibilities |
|---|---|
| Requester | Raises a Supplier request in Jira (project SEC) **before** any purchase, trial with real data or account creation. |
| Supplier owner | Named manager who owns the relationship: provides information for tiering, runs the annual review, raises changes and incidents, leads offboarding. Every supplier has exactly one owner. |
| ISMS Manager | Maintains this policy, the Supplier Register and the clause library; tiers suppliers; reviews assurance; approves Tier 2 and Tier 3 suppliers. |
| CTO | Approves Tier 1 suppliers, deviations from Annex B, and exit decisions for Tier 1. |
| Finance head | Will not pay a supplier without a register ID; keeps signed contracts in the contract repository; runs the quarterly payment reconciliation export. |
| HR manager | Owner of HR-data suppliers (payroll, background verification). |
| External counsel | Reviews the clause library yearly and negotiated contracts for Tier 1. |

## 4. Supplier tiers

Each supplier receives two scores. The tier is the **higher** of the two.

| Score | Data access (D) | Criticality (C) |
|---|---|---|
| 3 | Customer data, Restricted/Confidential data, secrets, or administrative access to production or identity | ExampleCloud is degraded or down, or customers cannot log in, if the supplier fails or is compromised |
| 2 | Internal data or employee personal data | Internal work is seriously disrupted for days |
| 1 | No access to our information | Easily replaced, no material impact |

**Tier 1** = score 3 · **Tier 2** = score 2 · **Tier 3** = score 1.

Worked example: PagerDuty holds only on-call names, phone numbers and alert text (D = 2), but if it fails, production incidents are not escalated (C = 3) → Tier 1.

## 5. Requirements by tier

| Requirement | Tier 1 | Tier 2 | Tier 3 |
|---|---|---|---|
| Register entry with owner | ✔ | ✔ | ✔ |
| Independent assurance — SOC 2 Type II (period ended within 12 months) or ISO/IEC 27001 certificate whose scope covers the service | ✔ required | ✔ or questionnaire | – |
| Security questionnaire (Annex A) — only where no adequate report exists | If no report | If no report | – |
| Penetration test summary or attestation letter (last 12 months) | ✔ requested | – | – |
| Data location confirmed (India for customer data unless CTO approves) | ✔ | ✔ if personal data | – |
| Subprocessor list reviewed | ✔ | ✔ if personal data | – |
| Data processing agreement (personal data) | ✔ | ✔ | – |
| Annex B clauses | All (S1–S8) | S1, S2, S3 (24 h), S7 | Confidentiality |
| SSO via Google Workspace and MFA for our users | Required where offered | Required where offered | Preferred |
| Exit plan | ✔ written | Data export noted | – |
| Approver | CTO | ISMS Manager | ISMS Manager |
| Review frequency | Annual + on incident/change | Every 2 years + on change | At renewal |

### 5.1 How assurance is read

Collecting a report is not a review. For each SOC 2 report the ISMS Manager records: opinion (unqualified or not), period, whether the system description covers the service and region we use, carved-out subservice organisations, every exception and whether it touches our data, the complementary user entity controls (CUECs) we must operate, and — where the period ended more than three months ago — the bridge letter, noting that it is an unaudited management statement. For ISO certificates: issuing body accreditation, expiry date and the scope wording.

### 5.2 Accepting gaps

Where a supplier cannot meet a requirement (hyperscalers will not sign our clauses; some suppliers keep data outside India), the gap is recorded in the register, scored using the risk methodology (ISMS-DOC-05) and either accepted by the CTO with compensating controls or the supplier is rejected. Accepted gaps are re-checked at each review.

## 6. Due diligence and approval process

1. **Request** — Requester raises a Jira *Supplier request*: purpose, data involved, users, integrations, expected cost.
2. **Tier** — ISMS Manager scores D and C within two working days and tells the requester what is needed.
3. **Assess** — Supplier owner collects assurance; ISMS Manager reviews it using §5.1 and writes the one-page due diligence record.
4. **Contract** — Finance and the owner make sure the agreement and DPA contain the Annex B clauses for the tier (§8), or deviations are approved.
5. **Approve** — Approver signs off in Jira. **No data may be shared, no SSO app created and no payment made before approval.**
6. **Register** — ISMS Manager adds the supplier to ISMS-DOC-29 with tier, data, assurance, contract, review dates and risks.

Typical turnaround: Tier 3 one day, Tier 2 one week, Tier 1 two to four weeks.

## 7. Onboarding

- Connect through Google Workspace SSO (SAML/OIDC) and enforce MFA; no shared accounts.
- Give the supplier's staff and integrations least privilege; time-limit access for professional services (e.g. penetration testers: named accounts, expiry date, staging unless agreed).
- Store supplier API keys and secrets in OCI Vault or the password manager, never in code; record each integration and key in the register row.
- Record the data flow (what goes where, which region) in the register and update data-flow diagrams.
- Map CUECs from the supplier's report to Example Co controls.

## 8. Agreements

Every Tier 1 and Tier 2 agreement is compared with the clause library in **Annex B** before signature and at each renewal (renewal reminder 60 days ahead). Breach-notice timelines are derived from our obligations:

- **CERT-In directions** require reportable incidents to be reported within **6 hours** of noticing them. Suppliers that operate or monitor production or security services for us must notify us within **6 hours**.
- Under the **Digital Personal Data Protection Act 2023** we, as data fiduciary, must inform the Data Protection Board and affected data principals of a personal data breach. Other personal-data processors must notify us within **24 hours** so that we can investigate and notify without delay.
- Customer MSAs promise notification to customers within {{48}} hours; 24-hour supplier notice leaves time to assess.

Personal data may be processed by a supplier only under a written contract (DPA) and only on our instructions.

## 9. ICT supply chain (A.5.21)

- Tier 1 suppliers must control their own subprocessors to equivalent standards, publish or provide their subprocessor list, and give at least 30 days' notice of changes.
- Suppliers delivering software, agents or SDKs into our environment must notify us of vulnerabilities in what they deliver and provide security advisories; we ask for an SBOM where available.
- Open-source components are third-party supply too. Engineers follow the open-source adoption checklist in the SDLC Policy: licence on the allow list (MIT, BSD, Apache-2.0, ISC; AGPL denied in the SaaS core), a release within the last 12 months, more than one maintainer, no malicious history and a typosquatting check. Dependencies are scanned continuously and an SBOM is kept for each release.
- Third-party GitHub Actions are pinned to full commit SHAs, and only actions on the organisation allow list may run.
- Laptops and network equipment are bought from the manufacturer or an authorised reseller and enrolled in MDM before issue.

## 10. Monitoring and review (A.5.22)

- Supplier owners run reviews on the schedule in §5 using the review template (assurance refreshed and read, exceptions, CUECs, bridge letter, SLA performance, incidents, subprocessor or location changes, renewal, decision: continue / continue with actions / exit).
- Status pages, security advisories and breach news for Tier 1 suppliers are routed to #sec-intel (via Pahredar News & advisories). Significant items create a SEC ticket or an incident.
- Supplier incidents affecting us are handled under the Incident Response Plan (ISMS-DOC-31) and logged with the supplier ID.
- **Changes**: a SEC ticket labelled `supplier-change` is needed before we adopt a new feature that sends data to a supplier (e.g. AI add-ons), change plan or region, or accept a subprocessor change; and when a supplier is acquired. The owner re-checks tier, terms and data location.
- The ISMS Manager reconciles the register each quarter with Finance payments, Workspace OAuth grants, GitHub installed apps and SSO applications.
- A supplier summary goes to the management review each year.

## 11. Offboarding

When a relationship ends the owner completes the Jira offboarding checklist:

1. Remove the SSO app/SCIM connection and all supplier user accounts.
2. Revoke API tokens, OAuth grants, deploy keys, webhooks and IP allow-lists; rotate any shared secret the supplier knew.
3. Export the data we need, in the agreed format.
4. Request deletion and obtain a written deletion certificate within the contractual period ({{30}} days, backups within {{90}} days).
5. Cancel billing; mark the register row **Exited** with date and reason; update data-flow diagrams and the risk register.

## 12. Exceptions and compliance

Exceptions require a SEC ticket with business reason, compensating controls, risk score and approval by the CTO (Tier 1) or ISMS Manager (others), with an expiry date of no more than 12 months. Buying or using a service in breach of this policy is a security incident and may lead to disciplinary action. Compliance is checked by the quarterly reconciliation and by internal audit.

## 13. Records

| Record | Where | Retention |
|---|---|---|
| Supplier Register | Confluence ISMS space (ISMS-DOC-29), quarterly snapshot | 3 years per snapshot |
| Due diligence and review records | Linked from register | Contract life + 3 years |
| Agreements and DPAs | Finance contract repository | Contract life + 8 years |
| Assurance reports (SOC 2, ISO) | Restricted Drive folder, NDA terms respected | Current + previous period |
| Offboarding and deletion certificates | Jira SEC tickets | 3 years after exit |

## Annex A — Supplier questionnaire (Tier 1/2 where no report exists)

| # | Question | Evidence requested |
|---|---|---|
| 1 | Do you hold ISO/IEC 27001 certification or a SOC 2 Type II report? Scope? | Certificate / report |
| 2 | Where (country, data centre) will our data be stored and processed, including backups? | Statement |
| 3 | List your subprocessors that will handle our data. | List / URL |
| 4 | Is MFA enforced for all staff with access to customer data and admin consoles? | Policy excerpt |
| 5 | How is our data encrypted in transit and at rest? Who manages keys? | Description |
| 6 | How long are security logs kept, and can you provide logs about our account on request? | Statement |
| 7 | How quickly do you patch critical vulnerabilities? | Policy excerpt |
| 8 | When was your last external penetration test? Were critical findings fixed? | Summary letter |
| 9 | How soon will you notify us of a security incident affecting our data, and how? | Contract clause |
| 10 | How do you vet and train staff with access to customer data? | Policy excerpt |
| 11 | How is our data returned and deleted at the end of the contract (including backups)? | Procedure |
| 12 | Do you have a tested business continuity / disaster recovery plan? Last test date? | Summary |
| 13 | Have you had a reportable security incident in the last 24 months? | Statement |
| 14 | Can we enforce SSO (SAML/OIDC) and SCIM for our users? | Product docs |
| 15 | Do you support audit logs of our users' activity and export of them? | Product docs |
| 16 | Is customer data used to train AI models? Can that be disabled? | Terms / setting |
| 17 | How do you control the security of software components and suppliers you rely on? | Description |
| 18 | Who is our security contact (name, email, 24×7 phone)? | Contact |

## Annex B — Clause library (Supplier Security Schedule v{{1.1}}, legal review {{2025-12-04}})

| Ref | Clause (plain-English intent; counsel to finalise wording) | Tier 1 | Tier 2 |
|---|---|---|---|
| S1 | **Purpose limitation** — process our information only to deliver the defined services and on our documented instructions. | ✔ | ✔ |
| S2 | **Security controls** — maintain controls at least equal to the current ISO 27001/SOC 2 scope, including MFA for admin access, encryption in transit (TLS 1.2+) and at rest, logs kept ≥ 180 days, critical vulnerabilities fixed within 14 days. | ✔ | ✔ |
| S3 | **Breach notification** — notify security@example.co and the named contact by phone within **6 hours** (production/security services) or **24 hours** (others) of becoming aware; content: what happened, data and people affected, detection time, containment, contact; updates every 24 hours. | ✔ 6 h / 24 h | ✔ 24 h |
| S4 | **Data location** — store and process customer data only in India ({{named regions/DCs}}) unless we agree in writing. | ✔ | If personal data |
| S5 | **Subprocessors** — maintain a list, give 30 days' notice of changes with a right to object; supplier remains liable. | ✔ | If personal data |
| S6 | **Assurance and audit** — provide the latest SOC 2 Type II/ISO certificate yearly; permit audit on 30 days' notice, or 5 days after an incident; reports accepted instead of on-site audit for hyperscalers. | ✔ | Reports only |
| S7 | **Return and deletion** — return data in {{CSV/JSON}} within 30 days of termination, then delete all copies (backups within {{90}} days) and certify deletion in writing. | ✔ | ✔ |
| S8 | **Cooperation** — preserve logs and support our investigation and regulatory reporting (CERT-In, Data Protection Board); notify vulnerabilities in delivered software. | ✔ | – |
| S9 | **Continuity** — maintain and test a BC/DR plan for the service; notify planned changes that reduce availability or security 30 days ahead. | ✔ | – |
| S10 | **Confidentiality** — staff bound by confidentiality; obligations survive termination. | ✔ | ✔ (also Tier 3) |

## Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.2}} | {{2026-01-22}} | Added AI-feature change trigger, GitHub Actions pinning rule, 6-hour notice for production suppliers | CTO |
| {{1.1}} | {{2025-12-04}} | Annex B clause library after legal review; DPDP references | CTO |
| {{1.0}} | {{2025-03-15}} | First issue | CTO |
