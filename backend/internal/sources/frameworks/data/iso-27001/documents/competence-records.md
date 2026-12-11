---
slug: competence-records
title: Competence Records (Role Competence Matrix and Individual Register)
kind: record
mandatory: true
clauses: ["7.2", "7.3"]
controls: ["A.6.1", "A.6.3"]
owner: HR Manager (records) with ISMS Manager (requirements)
approver: CTO
review: Matrix annually and when roles or technology change; register continuously, with a full reconciliation every quarter
purpose: Defines the competence each security-relevant role needs, records how each person meets it (education, training, experience), tracks gaps and actions, and records whether those actions worked — the mandatory evidence of competence.
audience: HR, line managers, ISMS Manager, internal and certification auditors (restricted — contains personal data)
tips:
  - Use the same role names as the roles and responsibilities document and the org chart, or the auditor cannot trace people to requirements.
  - Experience is valid evidence — record what the experience was and how it was verified (CV, reference, reviewed work sample).
  - Always record an effectiveness evaluation that goes beyond attendance; this is the most common minor nonconformity for 7.2.
  - This record contains personal data — restrict access to HR, the ISMS Manager and the person's line manager, and delete per the retention schedule.
  - Include contractors and outsourced people doing ISMS work (internal auditor, pentesters, contractors with production access).
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. People are identified by employee ID, not name, in this sample.

# Competence Records

| | |
|---|---|
| Document ID | ISMS-DOC-10 |
| Version | {{2.1}} |
| Owner | {{HR Manager}} (register) · {{ISMS Manager}} (matrix) |
| Approved by | {{CTO}} on {{2026-04-10}} |
| Classification | Confidential — personal data (DPDP Act 2023) |
| Location | {{Google Shared Drive /HR-Restricted/Competence}} |
| Next review | {{2027-04-10}} (matrix) · quarterly reconciliation (register) |

## 1. Purpose

This document is Example Co's evidence that people whose work affects information security are competent to do it, as required by ISO/IEC 27001:2022 clause 7.2. It contains:

1. The competence levels used (section 3).
2. The **role competence matrix** — what each role needs (section 4).
3. The **training needs analysis** for the current year (section 5).
4. The **individual competence register** — what each person has, the evidence, gaps and actions (section 6).
5. **Effectiveness evaluations** of the actions taken (section 7).

General security awareness for all staff (clause 7.3) is planned in the Awareness Programme (ISMS-DOC-11); completion of induction and refreshers is recorded in section 8 so each person's record is in one place.

## 2. Scope

All employees, interns and contractors in the ISMS scope (ISMS-DOC-01) whose role appears in section 4, plus external people performing ISMS work: the contracted internal auditor, penetration testers and any contractor with privileged access to production.

## 3. Competence levels

| Level | Name | Meaning | Typical evidence |
|---|---|---|---|
| 0 | Not required | Not needed for the role | — |
| 1 | Aware | Knows the topic exists, the basic rules and where to get help | Induction/awareness completion, quiz |
| 2 | Working | Can perform routine tasks with guidance or a runbook | Course completion, supervised task, 6+ months doing it |
| 3 | Proficient | Performs the task unsupervised, handles exceptions, reviews others | Certification or 2+ years experience, reviewed work sample, exercise result |
| 4 | Expert | Designs the approach, teaches others, decides in ambiguous situations | Advanced certification or 5+ years experience, authored the process, led real incidents |

## 4. Role competence matrix

Required level per role. Roles match the Roles and Responsibilities document (ISMS-DOC-04).

| # | Competence | CEO | CTO | ISMS Mgr | Head of Eng | SRE lead / SRE | Developer | Support lead | HR mgr | Finance head | Internal auditor |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C01 | ISO 27001 requirements and ISMS processes | 2 | 2 | 4 | 2 | 2 | 1 | 1 | 1 | 1 | 3 |
| C02 | Risk assessment and treatment method (ISMS-DOC-05) | 2 | 3 | 4 | 2 | 2 | 1 | 1 | 1 | 1 | 2 |
| C03 | Leadership of security decisions, risk acceptance | 3 | 3 | 2 | 2 | 0 | 0 | 0 | 0 | 1 | 0 |
| C04 | OCI and AWS security configuration (IAM, network, logging, KMS/Vault) | 0 | 3 | 2 | 2 | 4 / 3 | 2 | 0 | 0 | 0 | 1 |
| C05 | Linux hardening and patch management | 0 | 2 | 1 | 2 | 4 / 3 | 1 | 0 | 0 | 0 | 1 |
| C06 | Secure coding (OWASP Top 10, secrets, dependency hygiene) | 0 | 3 | 1 | 3 | 2 | 3 | 0 | 0 | 0 | 1 |
| C07 | CI/CD and supply chain security (GitHub Actions, branch protection, SBOM) | 0 | 3 | 1 | 3 | 3 | 2 | 0 | 0 | 0 | 1 |
| C08 | Incident handling and CERT-In 6-hour reporting | 3 | 3 | 3 | 3 | 3 | 1 | 3 | 1 | 1 | 1 |
| C09 | Data protection — DPDP Act 2023 and customer data handling | 2 | 2 | 3 | 2 | 1 | 2 | 2 | 3 | 2 | 2 |
| C10 | Identity and access management (Google Workspace SSO, access reviews) | 0 | 3 | 2 | 2 | 3 | 1 | 1 | 2 | 1 | 1 |
| C11 | Supplier security assessment | 1 | 2 | 3 | 1 | 1 | 0 | 0 | 0 | 2 | 1 |
| C12 | Secure HR processes (screening, joiner/mover/leaver, disciplinary) | 1 | 0 | 2 | 0 | 0 | 0 | 0 | 3 | 0 | 1 |
| C13 | Payment fraud and BEC prevention | 2 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 3 | 0 |
| C14 | Auditing technique (planning, sampling, evidence, reporting) | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 3 |
| C15 | Customer identity verification and social engineering resistance | 0 | 0 | 1 | 0 | 1 | 0 | 3 | 1 | 1 | 0 |

**Mandatory qualifications / conditions**

| Role | Condition |
|---|---|
| Internal auditor | ISO/IEC 27001 Lead Auditor or Internal Auditor certificate, and independence from the area audited |
| Penetration tester (supplier) | CERT-In empanelled firm; individual testers with OSCP, CREST or equivalent, 3+ years experience |
| SRE on-call | Completed on-call shadowing (2 shifts) and incident runbook walkthrough before first solo shift |
| Anyone with production admin access | Level ≥ 2 in C04 and C10, current year refresher completed |

## 5. Training needs analysis {{FY 2026–27}}

**Inputs considered:** matrix gaps from the Q4 reconciliation (11 gaps); incident INC-2026-007 (CERT-In notification took 5 h 40 m — close to deadline); internal audit finding IA-2026-03 (access review evidence incomplete); OCI Vault rollout planned Q2; DPDP Rules 2025; two new developers joining Q1; staff feedback survey.

**Prioritisation:** score = gap (required − current) × criticality of the competence (1 low, 2 medium, 3 high). Score ≥ 4 → this quarter; 2–3 → this year; 1 → self-study.

| # | Need | People | Gap × crit | Score | Action | Cost (INR) | Owner | Due |
|---|---|---|---|---|---|---|---|---|
| TNA-01 | Secure coding | EMP-022, EMP-037, EMP-040, EMP-043 | 2 × 3 | 6 | External secure-coding course + 3 reviewed PRs each | 60,000 | Head of Eng | 2026-07-31 |
| TNA-02 | CERT-In incident reporting | EMP-014, EMP-019, EMP-031 | 1 × 3 | 3 | Two tabletop exercises acting as incident commander / reporter | 0 | ISMS Mgr | 2026-09-30 |
| TNA-03 | OCI Vault and key management | EMP-014, EMP-019 | 1 × 3 | 3 | Vendor learning path + supervised rollout in staging | 0 | CTO | 2026-06-30 |
| TNA-04 | Access review procedure | EMP-019, EMP-027 | 1 × 2 | 2 | Walkthrough + perform one review supervised | 0 | ISMS Mgr | 2026-06-30 |
| TNA-05 | DPDP Act basics for support | EMP-031, EMP-033 | 1 × 2 | 2 | Internal session + quiz (pass 80%) | 0 | ISMS Mgr | 2026-12-31 |
| TNA-06 | BEC / payment fraud | EMP-008 (Finance head), EMP-009 | 1 × 3 | 3 | Workshop with real invoice-fraud cases; call-back procedure drill | 15,000 | Finance head | 2026-05-31 |
| TNA-07 | ISMS Manager deputy | EMP-004 (Head of Eng) | 2 × 2 | 4 | ISO 27001 Internal Auditor course; shadow ISMS Manager for one quarter | 45,000 | CTO | 2026-09-30 |

Approved: {{CTO}} on {{2026-04-15}} · Budget {{INR 1,20,000}} within the ISMS resource plan.

## 6. Individual competence register

One row per person per competence that their role requires at level ≥ 2. Evidence IDs point to files in `{{/HR-Restricted/Competence/<person>/}}`.

| Person | Role | Comp. | Req | Current | Basis (education / training / experience) | Evidence | Gap action | Next check |
|---|---|---|---|---|---|---|---|---|
| EMP-002 | CTO | C04 | 3 | 4 | 12 years platform engineering; designed OCI landing zone | CV-002, ADR-014 | — | 2027-04 |
| EMP-002 | CTO | C08 | 3 | 3 | Led INC-2025-011; tabletop 2025-08 | TT-2025-08 | — | 2027-04 |
| EMP-003 | ISMS Manager | C01 | 4 | 4 | ISO 27001 Lead Implementer (2024); ran certification project | CERT-003-01 | — | 2027-04 |
| EMP-003 | ISMS Manager | C09 | 3 | 3 | DPDP certificate course 2025; authored privacy notice | CERT-003-04 | — | 2027-04 |
| EMP-004 | Head of Eng | C06 | 3 | 3 | 9 years development; AppSec champion since 2024 | CV-004, PR reviews | — | 2027-04 |
| EMP-004 | Head of Eng (ISMS deputy) | C01 | 3 | 1 | — | — | TNA-07 | 2026-09 |
| EMP-008 | Finance head | C13 | 3 | 2 | CA; 6 years finance ops | CV-008 | TNA-06 | 2026-05 |
| EMP-014 | SRE lead | C04 | 4 | 4 | 8 years ops; OCI Architect Professional (renewed 2026-04-22) | CERT-014-03 | — | 2027-04 |
| EMP-014 | SRE lead | C08 | 3 | 2 | On-call 3 years; no CERT-In reporting experience | ONCALL-014 | TNA-02 | 2026-09 |
| EMP-019 | SRE | C10 | 3 | 2 | 1.5 years; performed reviews with support | — | TNA-04 | 2026-06 |
| EMP-022 | Developer | C06 | 3 | 1 | B.Tech CS 2024; no security training | DEG-022 | TNA-01 | 2026-07 |
| EMP-027 | HR Manager | C12 | 3 | 3 | 7 years HR; owns joiner/leaver process | CV-027 | — | 2027-04 |
| EMP-031 | Support lead | C08 | 3 | 2 | 4 years support; customer comms during INC-2026-007 | INC-2026-007 | TNA-02 | 2026-09 |
| EMP-031 | Support lead | C09 | 2 | 1 | — | — | TNA-05 | 2026-12 |
| EMP-031 | Support lead | C15 | 3 | 3 | Wrote customer verification runbook | RB-SUP-02 | — | 2027-04 |
| EXT-002 | Internal auditor (contract) | C14 | 3 | 3 | ISO 27001 Lead Auditor (2021); 20+ audits | CERT-EXT-002, CV | — | Contract renewal |
| EXT-005 | Pentester (supplier) | — | — | Meets | OSCP; firm CERT-In empanelled (list 2026-02) | SUP-PT-2026 | — | Per engagement |

**Coverage check — two competent people (level ≥ 3) per critical task**

| Critical task | Competent people | Status |
|---|---|---|
| OCI network/IAM change review (C04) | EMP-014, EMP-002 | OK |
| Incident commander (C08) | EMP-002, EMP-003 (EMP-014 after TNA-02) | OK |
| CERT-In report submission (C08) | EMP-003, EMP-002 | OK |
| Secure code review (C06) | EMP-004, EMP-002 | OK |
| Access review (C10) | EMP-014, EMP-002 | OK — EMP-019 after TNA-04 |
| ISMS management (C01) | EMP-003 only | **Gap — TNA-07 in progress** |

## 7. Effectiveness evaluations

Every action is evaluated within 90 days of completion. Attendance alone is never recorded as "effective".

| Action | Person | Completed | Evaluation method | Result | Decision | Evaluated by |
|---|---|---|---|---|---|---|
| TNA-01 | EMP-022 | 2026-07-18 | 3 PRs reviewed by AppSec champion; code-scanning alerts introduced 90 days before vs after | 0 high findings in PRs; alerts 6 → 1 | Effective — level 1 → 3 | Head of Eng |
| TNA-01 | EMP-037 | 2026-07-18 | Same | 1 high finding (hard-coded token) in PR 2 | Partially — pair with champion for 1 month, re-check 2026-09-30 | Head of Eng |
| TNA-02 | EMP-014 | 2026-08-22 | Tabletop: draft CERT-In report from scenario | Draft complete at T+3h10m, all mandatory fields | Effective — level 2 → 3 | ISMS Mgr |
| TNA-03 | EMP-019 | 2026-06-20 | Supervised key rotation in staging | Completed with runbook, no errors | Effective — level 2 → 3 | SRE lead |
| TNA-05 | EMP-033 | 2026-11-28 | Quiz | 65% (pass 80%) | Not effective — repeat with 1:1 session in Q1 | ISMS Mgr |
| TNA-06 | EMP-008 | 2026-05-22 | Unannounced call-back drill (fake bank change request) | Call-back made to known number, request refused | Effective — level 2 → 3 | CEO |

## 8. Awareness completion (clause 7.3 summary)

| Person | Type | Induction | Refresher {{2026}} | Quiz | Policy v2.0 acknowledged |
|---|---|---|---|---|---|
| EMP-014 | Employee | 2023-05-08 | 2026-04-18 | 95% | 2026-03-04 |
| EMP-022 | Employee | 2024-07-02 | 2026-04-18 | 90% | 2026-03-05 |
| EMP-041 | Employee | 2026-03-02 | 2026-05-09 (late — chased) | 80% | 2026-03-02 |
| CON-005 | Contractor | 2026-05-06 | n/a (joined after) | 85% | 2026-05-06 |
| EXT-002 | Internal auditor | Briefing 2026-01-12 | n/a | — | 2026-01-12 |

## 9. Process

1. **New role or changed role** — ISMS Manager adds or updates the matrix column; CTO approves.
2. **Hire** — interview scorecard covers the role's level-3+ competences; HR creates register rows in week one.
3. **Role change** — HR notifies ISMS Manager; gaps assessed within 30 days; privileged access granted only when level ≥ 2 in C04 and C10.
4. **Quarterly reconciliation** — HR compares the register to the HR headcount and the Google Workspace active user list; missing people added, leavers moved to archive.
5. **Yearly TNA** — ISMS Manager prepares in March using the inputs in section 5; CTO approves with the budget.
6. **Certification expiry** — HR runs a 90-day expiry report monthly and notifies the person and manager.

## 10. Retention and access

- Access: HR Manager, ISMS Manager (edit); line managers (view their team); auditors (view during audits, screen-share only).
- Retention: duration of employment plus 3 years, then deleted (DPDP Act purpose limitation). Contractor records: contract end plus 3 years.
- Unsuccessful candidate scorecards: 6 months.

## 11. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{2.1}} | {{2026-04-10}} | Added C15 customer verification; FY 2026–27 TNA | CTO |
| {{2.0}} | {{2025-10-02}} | Matrix re-based on ISMS-DOC-04 roles; levels 0–4 introduced | CTO |
| {{1.1}} | {{2025-04-15}} | Added contractors and internal auditor | CTO |
| {{1.0}} | {{2024-12-01}} | First issue | CTO |
