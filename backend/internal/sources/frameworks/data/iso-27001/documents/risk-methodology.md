---
slug: risk-methodology
title: Information Security Risk Assessment and Treatment Methodology
kind: procedure
mandatory: true
clauses: ["6.1", "8.2", "8.3"]
controls: []
owner: ISMS Manager
approver: CEO
review: Annually, and when the risk appetite, organisation or scoring scales need to change
purpose: Defines how Example Co identifies, analyses, evaluates and treats information security risks, the scales and acceptance criteria used, who may accept which level of risk, and when assessments are performed, so that results are consistent, valid and comparable.
audience: Risk owners, ISMS Manager, top management, internal and external auditors
tips:
  - Describe scale levels in your own money, downtime and record counts — auditors test whether two people would score the same way.
  - Acceptance authority by risk level is the part most often missing; state who may accept what and for how long.
  - When you change the scales, keep the old scores beside the new ones for one cycle so trends are not lost.
  - Keep it short enough that risk owners actually read it — 4 to 8 pages is typical for a company of 50.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. The scales below are examples, not values from any standard.

# Information Security Risk Assessment and Treatment Methodology

| | |
|---|---|
| Document ID | ISMS-DOC-05 |
| Version | {{2.0}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-01-20}} |
| Classification | Internal |
| Next review | {{2027-01-20}} |

## 1. Purpose

This methodology describes how Example Co assesses and treats information security risks within the ISMS scope (ISMS-DOC-01), as required by ISO/IEC 27001:2022 clauses 6.1.2, 6.1.3, 8.2 and 8.3. Anyone following it should reach comparable results.

## 2. Scope

All information, systems, processes, people, suppliers and locations inside the ISMS scope, including the ExampleCloud platform in OCI tenancy `{{example-prod}}` (ap-mumbai-1), the AWS DR account `{{1111-2222-3333}}` (ap-south-1), corporate SaaS tools and company laptops.

## 3. Roles

| Role | Responsibility |
|---|---|
| CEO (top management) | Approves this methodology and risk appetite; accepts High residual risks and interim Critical acceptances |
| Risk owner | Person with authority and budget over the affected area; decides treatment, owns actions, accepts residual risk within their authority |
| ISMS Manager | Runs assessments, maintains the risk register (ISMS-DOC-07), SoA (ISMS-DOC-06) and treatment plan (ISMS-DOC-08); checks scoring consistency |
| Subject-matter experts | CTO, SRE lead, Head of Engineering, HR manager, Support lead, Finance head — provide facts and scoring input |

Default risk owners: CTO (identity, endpoints, cloud platform, suppliers of IT), SRE lead (availability, backups, logging, cloud configuration), Head of Engineering (application, code, secrets, SDLC), HR manager (people risks, employee data), Support lead (customer data handling in support), ISMS Manager (compliance and regulatory reporting), Finance head (payment and financial records).

## 4. Risk appetite

Example Co is willing to take moderate risk to ship features quickly, but has **low appetite** for:
- loss or exposure of customer personal data (DPDP Act 2023 obligations and customer contracts);
- unplanned outage of ExampleCloud longer than **8 hours**;
- failing a regulatory reporting duty (CERT-In 6-hour reporting, 180-day log retention in India).

Target: no residual risk above **Medium (9)** without a time-limited CEO acceptance.

## 5. Approach to identifying risks

1. **Scenario-based (primary).** Workshops with the roles in §3 describe events that would harm confidentiality, integrity or availability ("an admin account is phished", "the production database is destroyed"). Each scenario names the assets, threat, vulnerability and existing controls.
2. **Asset coverage check (secondary).** Every asset in the inventory rated *Critical* or *High* must appear in at least one risk. Missing assets prompt a new scenario.
3. **Inputs used each time:** asset inventory export; incident register; audit and pentest findings; vulnerability and configuration scan results; threat advisories (CERT-In, vendors); legal and contractual requirements (ISMS-DOC-02); supplier changes.
4. **ISMS-level risks and opportunities (6.1.1)** are recorded separately in section 2 of the risk register (prefix IR/IO).

## 6. Analysis — scales

### 6.1 Likelihood (L) — chance the scenario happens in the next 12 months with existing controls

| Score | Level | Description |
|---|---|---|
| 1 | Rare | Not expected; less than once in 10 years; no known occurrences in our sector |
| 2 | Unlikely | Could happen once in 3–10 years; has happened to peers |
| 3 | Possible | Could happen once in 1–3 years; attempts seen against us |
| 4 | Likely | Expected about once a year; we have had near misses |
| 5 | Almost certain | Expected several times a year; happening now |

### 6.2 Impact (I) — use the **highest** applicable column

| Score | Level | Financial | Service | Personal / customer data | Legal & reputation |
|---|---|---|---|---|---|
| 1 | Negligible | < ₹1 lakh | < 1 h outage, no SLA breach | None | No external visibility |
| 2 | Minor | ₹1–10 lakh | 1–4 h | < 100 internal records | One customer complaint |
| 3 | Moderate | ₹10–50 lakh | 4–24 h; SLA credit | < 1,000 records | Several customers escalate; CERT-In report |
| 4 | Major | ₹50 lakh–₹2 crore | 1–3 days | 1,000–100,000 records | DPDP Board notification; enterprise customer loss; press coverage |
| 5 | Severe | > ₹2 crore | > 3 days | > 100,000 records or sensitive data | Regulatory penalty; loss of certification; sustained national press |

### 6.3 Risk level

**Risk score = L × I** (1–25).

| | I=1 | I=2 | I=3 | I=4 | I=5 |
|---|---|---|---|---|---|
| **L=5** | 5 M | 10 H | 15 C | 20 C | 25 C |
| **L=4** | 4 L | 8 M | 12 H | 16 C | 20 C |
| **L=3** | 3 L | 6 M | 9 M | 12 H | 15 C |
| **L=2** | 2 L | 4 L | 6 M | 8 M | 10 H |
| **L=1** | 1 L | 2 L | 3 L | 4 L | 5 M |

L = Low (1–4) · M = Medium (5–9) · H = High (10–14) · C = Critical (15–25)

## 7. Evaluation and acceptance criteria

| Level | Required response | Who may accept the residual risk | Acceptance valid for |
|---|---|---|---|
| Low (1–4) | Accept; monitor | Risk owner | Until next periodic review |
| Medium (5–9) | Accept or treat at owner's discretion | Risk owner | 6 months, then re-review |
| High (10–14) | Treat; acceptance only with documented reason | CEO | Max 6 months |
| Critical (15–25) | Must treat; start within 30 days | CEO, interim only while treatment is in progress | Max 30 days, renewable once |

Risks are prioritised by score, then by impact (a 5×2 ranks above a 2×5 of equal score only if the impact is on personal data or regulatory duties).

## 8. Treatment options

| Option | Meaning | Example |
|---|---|---|
| Modify (reduce) | Add or improve controls to lower likelihood or impact | FIDO2 keys to reduce phishing likelihood |
| Avoid | Stop the activity that creates the risk | Retire the legacy FTP import feature |
| Share (transfer) | Move part of the risk to another party by contract or insurance | Cyber insurance; supplier DPA with indemnity |
| Retain (accept) | Consciously accept the risk within the criteria in §7 | Lost-laptop risk with MDM + disk encryption |

For each risk treated, the owner selects the controls needed (from any source), the ISMS Manager maps them to Annex A, and the Annex A list is then walked control by control to check that no needed control was missed. The result is recorded in the SoA (ISMS-DOC-06).

## 9. Worked example

| Step | R-001 Admin account phished |
|---|---|
| Scenario | AiTM phishing steals an engineer's session; attacker reaches OCI console via SSO |
| Existing controls | TOTP MFA, SSO, audit logging |
| Likelihood | 4 — two AiTM attempts reported in 2025; TOTP does not stop the technique |
| Impact | 4 — production access, 1,000–100,000 end-user records, DPDP notification |
| Inherent score | 4 × 4 = **16 Critical** → must treat |
| Treatment | Modify — FIDO2 security keys (RTP-01), managed-device access (RTP-02) |
| Target residual | L 2 × I 4 = **8 Medium** → risk owner (CTO) may accept |
| Interim | Until keys are rolled out: 3 × 4 = 12 High → CEO accepted to 2026-06-30 |

## 10. When assessments are performed (8.2)

- **Planned:** full review of the register every 6 months ({{March}} and {{September}}); Critical and High risks reviewed monthly in the security forum.
- **Triggered** — a focused assessment using these scales when any of the following is proposed or occurs:
  - new product or major feature handling customer data;
  - new cloud account, region or hosting provider;
  - new tier-1 supplier or significant change in a supplier's service;
  - new processing of personal data or cross-border transfer;
  - Sev-1 incident or significant near miss;
  - acquisition, reorganisation or new site;
  - new law, regulation or customer contract obligation;
  - critical vulnerability in a core component without a fix.
- Triggered assessments use the change risk assessment form (Confluence template `RA-CHANGE`) and are merged into the register within 10 working days.

## 11. Treatment implementation and records (8.3)

- Each treatment action is a Jira issue (`RTP-nn`) with owner, due date and definition of done (implemented, evidence attached, effectiveness tested, SoA updated, risk re-scored).
- Actions overdue by more than 14 days are escalated to the CEO; High/Critical risks receive an interim acceptance per §7.
- After closure the ISMS Manager re-scores the risk and the risk owner records acceptance of the residual risk.

## 12. Records retained

| Record | Where | Retention |
|---|---|---|
| Risk register snapshots (dated) | Confluence / `ISMS/Risk/` | 3 years |
| Workshop minutes and inputs | Confluence | 3 years |
| SoA versions | Document register | 3 years |
| Treatment tickets and evidence | Jira project SEC | 3 years after closure |
| Residual acceptances | Treatment plan ISMS-DOC-08 + Jira approvals | 3 years after closure |

## 13. Consistency checks

- The ISMS Manager reviews every new score against the scale descriptions before approval.
- If workshop participants differ by two or more points, the descriptions are discussed and the reasoning recorded.
- Once a year the ISMS Manager re-scores five random risks independently; differences above one point lead to clarifying the scales.

## 14. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{2.0}} | {{2026-01-20}} | Moved from 3×3 to 5×5 scales; added acceptance validity periods (ISMS-CHG-2026-02) | CEO |
| {{1.1}} | {{2025-07-10}} | Added triggers for supplier changes and new laws | CEO |
| {{1.0}} | {{2024-11-20}} | First issue | CEO |
