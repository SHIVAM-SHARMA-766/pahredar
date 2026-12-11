---
slug: internal-audit-programme
title: Internal Audit Programme (three-year cycle)
kind: plan
mandatory: true
clauses: ["9.2", "9.3", "7.2"]
controls: ["A.5.35", "A.5.36"]
owner: ISMS Manager
approver: CEO
review: Annually, after each management review, and when risks, scope or audit results change significantly
purpose: Defines how Example Co plans and runs internal ISMS audits over the three-year certification cycle — frequency, methods, responsibilities, auditor independence, reporting — and schedules every clause 4–10 and every applicable Annex A control.
audience: ISMS Manager, internal auditors, process and control owners, top management, the certification body
tips:
  - Reconcile the control list against the current Statement of Applicability every time either changes — controls must not fall through the gaps.
  - Name the auditor for each audit and show why they are independent of what they audit.
  - Make the risk rating drive frequency, and write down why each high-risk area is high.
  - If an audit slips, record the new date, reason and approver here rather than letting it disappear.
  - Plan the first full cycle to finish at least six weeks before Stage 2 so findings can be closed.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own.

# Internal Audit Programme 2026–2028

| | |
|---|---|
| Document ID | ISMS-DOC-15 |
| Version | {{1.2}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-10-21}} (management review MR-2026-02) |
| Classification | Internal |
| Next review | {{2027-04-14}} (next management review) |

## 1. Purpose

This programme sets out how Example Co will check, through planned internal audits, that its ISMS meets its own requirements and those of ISO/IEC 27001:2022 and is effectively implemented and maintained (clause 9.2). It covers the three-year certification cycle {{2026–2028}}: initial certification ({{2026}}), first surveillance ({{2027}}) and second surveillance ({{2028}}), leading to recertification in {{2029}}.

## 2. Scope of the programme

- All requirements in clauses 4 to 10 of ISO/IEC 27001:2022.
- Every Annex A control marked applicable in the Statement of Applicability ISMS-DOC-06 v{{1.3}}. Controls marked not applicable there are listed in the SoA with their justification and are not audited, but the justification itself is reviewed under clause 6.1.3 each year.
- Example Co's own policies and procedures, and security commitments in customer contracts and legal obligations (DPDP Act 2023, CERT-In directions).
- The whole ISMS scope in ISMS-DOC-01: Pune office, remote working, OCI tenancy `{{example-prod}}`, AWS DR account `{{1111-2222-3333}}`, corporate SaaS.

## 3. Audit criteria (default)

Unless a specific audit plan says otherwise, each audit is assessed against:
1. ISO/IEC 27001:2022 clauses and the Annex A controls in scope of that audit.
2. Example Co ISMS documents that implement them (policies, standards, procedures — current approved versions).
3. Applicable contractual requirements (customer MSA security schedules, DPAs) and legal requirements.
4. Corrective actions from previous audits (closure and effectiveness).

## 4. Methods

| Method | Used for | Notes |
|---|---|---|
| Document review | Policies, procedures, registers | Confirms requirements are defined; never the only method for a control |
| Interview | Process owners and staff | At least one non-manager per audit to test awareness |
| Observation | Office, laptop setup, on-call handover | Short walk-throughs, including remote screen-share for remote staff |
| Record sampling | Per-event controls (joiners, leavers, changes, incidents, backups) | Random selection from the full population — see section 7 |
| Technical re-performance | Cloud and SaaS configuration | Auditor runs read-only queries (OCI CLI, AWS CLI, `gh`) with an audit role, or watches the owner run them |
| Follow-up | Previous nonconformities | Every audit verifies closure and effectiveness of earlier findings in its area |

Audits may be performed remotely for cloud and SaaS controls. Read-only audit access: OCI group `{{audit-readonly}}`, AWS role `{{AuditReadOnly}}`, GitHub org role "Security manager" (read). Access is granted for the audit window and revoked after, by ticket.

## 5. Responsibilities

| Role | Responsibility |
|---|---|
| CEO | Approves the programme and any change to it; receives audit results via management review |
| ISMS Manager | Programme owner — maintains schedule and coverage, appoints auditors, arranges access, tracks findings into the CA register. **Does not audit** processes they run |
| Lead internal auditor (per audit) | Writes the audit plan, conducts the audit, writes and presents the report |
| Auditees / process owners | Provide records and access, attend opening and closing meetings, own corrective actions |
| External contract auditor | Audits clauses 4–10 and the ISMS Manager's own processes yearly; peer-reviews one internal audit report per year |

## 6. Auditor pool and independence

Example Co has 45 staff and no internal audit department. Independence is achieved by **cross-auditing** (nobody audits their own area) and by **contracting an external auditor** for the areas the ISMS Manager runs.

| Auditor | Competence | May audit | Must not audit (own work) |
|---|---|---|---|
| External contract auditor ({{firm name}}) | ISO 27001 Lead Auditor certified, 8 yrs | Clauses 4–10, A.5.1–5.4, A.5.31–5.37 | — |
| Finance head | ISO 27001 internal auditor course (2 days, {{2025-11}}); 2 audits shadowed | A.5.9–5.18, A.8 (technical, paired with an engineer as technical expert) | A.5.19–5.23 (signs supplier contracts), finance systems |
| Support lead | ISO 27001 internal auditor course (2 days, {{2026-01}}) | A.6, A.7, A.8.1, A.8.7, A.8.13 | A.5.24–5.28 (runs the incident desk), A.5.14 customer comms |
| Head of Engineering | ISO 27001 internal auditor course (2 days, {{2026-01}}) | A.5.19–5.23, A.6, A.7 | A.8.25–8.34 (owns SDLC), A.8.9, A.8.32 |
| SRE lead (technical expert only) | Cloud certifications | Supports an auditor on A.8 tests outside their own area | Any control they operate — production infra, backups, logging |

Each audit plan includes a signed statement by the lead auditor that they have had no operational responsibility for the audited area in the previous 12 months. Auditors rotate so that no one audits the same area more than two years running. Competence records are kept in ISMS-DOC-10.

## 7. Sampling approach

| Population size in audit period | Items tested |
|---|---|
| 1–5 | All |
| 6–50 | 5 |
| 51–250 | 10 |
| 251+ | 15–25 |

- Select at random from the complete population exported by the auditor (not handed over by the auditee); record the population source, size, selection method and items chosen in the working papers.
- For high-risk controls, or where an earlier audit found a nonconformity, take the next larger sample.
- For configuration controls, test all in-scope resources where a query makes this cheap (e.g. every OCI bucket's public-access setting).
- If one exception is found, extend the sample by the same number again to judge whether it is isolated (minor) or systemic (potential major).

## 8. Risk rating and frequency

| Rating | Basis | Frequency |
|---|---|---|
| High | Controls treating top-10 risks, protecting production or customer data, or with a nonconformity in the last 12 months | Every year |
| Medium | Other technical and people controls | Twice per cycle |
| Low | Controls with low inherent risk and stable operation | Once per cycle |
| Clauses 4–10 | Mandatory management system requirements that change with every review | Every year |

## 9. Three-year schedule

### 9.1 Audits and timing

| Audit | Theme | 2026 | 2027 | 2028 | Lead auditor | Days |
|---|---|---|---|---|---|---|
| IA-YYYY-01 | Governance, policies, organisation, threat intel, asset & information (A.5.1–5.14) | Q2 (May) | Q2 | Q2 | Finance head (A.5.1–5.4 by external) | 2 |
| IA-YYYY-02 | Identity and access (A.5.15–5.18, A.8.2–8.5) | Q4 (Oct) | Q4 | Q4 | Finance head (auditor runs the read-only queries; SRE lead only answers questions) | 2 |
| IA-YYYY-03 | Suppliers and cloud services (A.5.19–5.23) | Q3 (Sep) | Q3 | Q3 | Head of Engineering | 1 |
| IA-YYYY-04 | Incident, continuity, legal and compliance (A.5.24–5.37) | Q3 (Sep) | — | Q3 | External (A.5.31–5.37), Head of Engineering (A.5.24–5.30) | 1.5 |
| IA-YYYY-05 | People (A.6) and physical (A.7) | Q2 (Jun) | — | Q2 | Head of Engineering (A.6), Support lead (A.7) | 1 |
| IA-YYYY-06 | Technology operations (A.8.1, 8.6–8.24) | Q3 (Aug) | Q3 | Q3 | Support lead + Finance head | 2 |
| IA-YYYY-07 | Secure development (A.8.25–8.34) | Q3 (Aug) | — | Q3 | Finance head + external technical expert | 1 |
| IA-YYYY-08 | ISMS clauses 4–10 | Q3 (Sep) | Q3 | Q3 | External contract auditor | 2 |
| — | Stage 1 / Stage 2 / surveillance by certification body | Nov / Dec | Nov | Nov | Certification body | — |

### 9.2 Clause coverage

| Clause | Area | 2026 | 2027 | 2028 | Notes |
|---|---|---|---|---|---|
| 4.1–4.4 | Context, interested parties, scope, ISMS | ✔ | ✔ | ✔ | Scope tested against inventory export |
| 5.1–5.3 | Leadership, policy, roles | ✔ | ✔ | ✔ | Interview CEO |
| 6.1.1–6.1.3 | Risk assessment and treatment, SoA | ✔ | ✔ | ✔ | Sample 5 risks end to end |
| 6.2, 6.3 | Objectives, planning of changes | ✔ | ✔ | ✔ | |
| 7.1–7.5 | Resources, competence, awareness, communication, documented information | ✔ | ✔ | ✔ | Sample 5 staff for awareness |
| 8.1–8.3 | Operational planning, risk assessment and treatment performed | ✔ | ✔ | ✔ | |
| 9.1–9.3 | Monitoring, internal audit (by external), management review | ✔ | ✔ | ✔ | 9.2 itself audited by external auditor |
| 10.1, 10.2 | Improvement, corrective action | ✔ | ✔ | ✔ | Reconcile all findings to CA register |

### 9.3 Annex A coverage (risk-rated)

| Controls | Rating | 2026 | 2027 | 2028 |
|---|---|---|---|---|
| A.5.1–5.4 Policies, roles, segregation, management responsibilities | Medium | ✔ | ✔ | ✔ |
| A.5.5–5.8 Authorities, special interest groups, threat intelligence, project management | Low | ✔ | — | ✔ |
| A.5.9–5.14 Inventory, acceptable use, return of assets, classification, labelling, transfer | Medium | ✔ | ✔ | ✔ |
| A.5.15–5.18 Access control, identity, authentication information, access rights | **High** | ✔ | ✔ | ✔ |
| A.5.19–5.23 Supplier relationships and cloud services | **High** | ✔ | ✔ | ✔ |
| A.5.24–5.28 Incident management and evidence | **High** | ✔ | — | ✔ |
| A.5.29–5.30 Continuity and ICT readiness | Medium | ✔ | — | ✔ |
| A.5.31–5.37 Legal, IP, records, privacy, independent review, compliance, procedures | Medium | ✔ | — | ✔ |
| A.6.1–6.8 People controls | Medium | ✔ | — | ✔ |
| A.7.1–7.14 Physical controls (applicable subset) | Low | ✔ | — | ✔ |
| A.8.1 Endpoint devices | **High** | ✔ | ✔ | ✔ |
| A.8.2–8.5 Privileged access, restriction, source code access, secure authentication | **High** | ✔ | ✔ | ✔ |
| A.8.6–8.12 Capacity, malware, vulnerabilities, configuration, deletion, masking, DLP | **High** (8.8, 8.9) / Medium | ✔ | ✔ | ✔ |
| A.8.13–8.17 Backup, redundancy, logging, monitoring, clock sync | **High** | ✔ | ✔ | ✔ |
| A.8.18–8.24 Utilities, software install, networks, web filtering, cryptography | Medium | ✔ | ✔ | — |
| A.8.25–8.34 Secure development lifecycle, testing, change, test data, audit testing | Medium | ✔ | — | ✔ |

Every applicable control is audited in 2026 (full pre-certification audit) and at least once more in 2027–2028. The SoA carries a "last audited" column that is updated after each report.

## 10. Planning and reporting requirements

1. **Audit plan** — issued to auditees at least 5 working days before the audit: objective, criteria, scope and period, lead auditor and independence statement, interviewees, samples, timetable.
2. **Opening meeting** — 15 minutes: confirm scope, timetable, access.
3. **Fieldwork** — working papers record each test, population, sample and evidence reference.
4. **Closing meeting** — findings presented and accepted (or disagreement recorded) on the last day.
5. **Report** — issued within 10 working days using ISMS-DOC-16; findings graded major / minor / observation / opportunity for improvement.
6. **Distribution** — process owners, ISMS Manager, CTO; summary to CEO at the next management review.
7. **Follow-up** — every major and minor NC logged in ISMS-DOC-18 within 5 working days; observations and OFIs logged as improvement items.
8. **Records** — plans, working papers, evidence and reports kept in `ISMS/Audits/<audit-id>/` for 3 years after the cycle ends.

## 11. Programme performance

- Programme delivery is measured as metric P-03 in ISMS-DOC-14 (target 100% of audits completed in the planned quarter).
- The external auditor peer-reviews one internal report per year for rigour (sample sizes, evidence quality, grading).
- Programme changes in response to results are recorded below.

## 12. Changes in response to results and risk

| Date | Change | Reason | Approved |
|---|---|---|---|
| {{2026-10-21}} | IA-YYYY-03 suppliers moved to every year (was 2026 and 2027 only) | New critical supplier (payment gateway) and customer contract requirement | CEO, MR-2026-02 |
| {{2026-10-21}} | Leavers sample raised to 10 in IA-2027-02 | Minor NC in IA-2026-02 and red metric M-09 | CEO, MR-2026-02 |
| {{2026-07-08}} | IA-2026-06 brought forward from Q4 to Q3 | SEV-1 incident INC-2026-031 involving backups | CEO, MR-2026-X1 |

## 13. Status of 2026 audits

| Audit | Planned | Held | Report | Findings (Maj/Min/Obs/OFI) |
|---|---|---|---|---|
| IA-2026-01 Governance & assets | {{2026-05}} | {{2026-05-19}} | Issued {{2026-05-29}} | 0 / 2 / 1 / 2 |
| IA-2026-05 People & physical | {{2026-06}} | {{2026-06-23}} | Issued {{2026-07-01}} | 0 / 1 / 2 / 1 |
| IA-2026-06 Technology operations | {{2026-08}} | {{2026-08-26}} | Issued {{2026-09-05}} | 0 / 1 / 1 / 2 |
| IA-2026-07 Secure development | {{2026-08}} | {{2026-08-28}} | Issued {{2026-09-08}} | 0 / 0 / 2 / 1 |
| IA-2026-03 Suppliers | {{2026-09}} | {{2026-09-15}} | Issued {{2026-09-24}} | 0 / 1 / 0 / 1 |
| IA-2026-04 Incident & compliance | {{2026-09}} | {{2026-09-17}} | Issued {{2026-09-29}} | 0 / 0 / 1 / 1 |
| IA-2026-08 Clauses 4–10 | {{2026-09}} | {{2026-09-30}} | Issued {{2026-10-09}} | 0 / 1 / 2 / 2 |
| IA-2026-02 Identity & access | {{2026-10}} | {{2026-10-14}} | Issued {{2026-10-24}} | 0 / 1 / 2 / 1 |

## 14. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.2}} | {{2026-10-21}} | Changes per MR-2026-02 (section 12); 2026 status updated | CEO |
| {{1.1}} | {{2026-07-08}} | IA-2026-06 brought forward after incident | CEO |
| {{1.0}} | {{2026-03-02}} | First issue | CEO |
