---
slug: security-objectives
title: Information Security Objectives and Plans
kind: plan
mandatory: true
clauses: ["6.2", "8.1", "9.1"]
controls: []
owner: ISMS Manager
approver: CEO
review: Progress monthly in the security forum; objectives reset annually at management review and when the risk picture changes
purpose: States Example Co's measurable information security objectives, how each one follows from the policy and risk assessment, and the plan to achieve it — what will be done, resources, responsibility, timing and how results are evaluated — together with progress measurements.
audience: All staff (summary), objective owners, top management, auditors
tips:
  - Every objective needs a baseline measured before you start; without it nobody can tell whether the target is ambitious or already met.
  - Use the same data source every month so the trend is comparable — write the source and the query into the plan.
  - Keep the list short (5–7); an objective nobody looks at monthly is decoration.
  - When an objective is missed, record the reason and the decision; that is better audit evidence than a perfect scorecard.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Risk IDs refer to ISMS-DOC-07; metric definitions are in ISMS-DOC-14.

# Information Security Objectives and Plans — {{2026}}

| | |
|---|---|
| Document ID | ISMS-DOC-09 |
| Version | {{1.1}} — progress as of {{2026-06-30}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-01-20}} (management review) |
| Classification | Internal |
| Next review | {{2026-07-15}} (management review) |

## 1. Purpose

This document sets Example Co's information security objectives for {{2026}} and the plan for achieving each one, as required by ISO/IEC 27001:2022 clause 6.2. Progress is measured monthly and reported to the security forum and the management review.

## 2. How the objectives were chosen

- **Consistent with the policy:** each objective supports a commitment in the Information Security Policy (ISMS-DOC-03 §4) — strong authentication, timely patching, recoverable data, aware staff, least-privilege access, and meeting legal reporting duties.
- **Driven by risk:** each objective targets one or more of the top risks from the {{2026-03}} risk review.
- **Taking account of requirements:** customer contract SLAs (99.9% availability, restore commitments), CERT-In directions (6-hour reporting) and the DPDP Act 2023.
- **Measurable:** each has a baseline, target, deadline and a named data source.

## 3. Objectives summary

| ID | Objective | Policy commitment | Risks | Baseline | Target | Deadline | Owner | Status {{2026-06}} |
|---|---|---|---|---|---|---|---|---|
| OBJ-01 | Phishing-resistant MFA for privileged and engineering accounts, then all staff | Strong authentication | R-001 | 0% (2026-01-15) | 100% admin + eng by 2026-06-30; 100% all staff by 2026-12-31 | 2026-12-31 | CTO | 83% admin + eng (15/18) — behind, extension to 07-15 |
| OBJ-02 | Critical vulnerabilities on internet-facing systems fixed within 7 days | Timely patching | R-003 | 61% within 7 days (Q4 2025) | ≥ 95% each month | 2026-09-30 | Head of Engineering | 88% — on track |
| OBJ-03 | Production database restorable within RTO 8 h and RPO 1 h | Recoverable data | R-002, R-009 | Never tested | 4 of 4 quarterly restore tests pass in FY 2026-27 | 2027-03-31 | SRE lead | 2/2 passed (6 h 10 m; 5 h 40 m) — on track |
| OBJ-04 | Staff resist phishing | Aware staff | R-001, R-011 | Click rate 14% (Dec 2025); training completion 71% | Click rate < 5%; ≥ 95% training completed within 30 days of due date | 2026-12-31 | HR manager with ISMS Manager | Click rate 9%; completion 93% — on track |
| OBJ-05 | Access is removed promptly and reviewed on time | Least privilege | R-005 | 3 orphaned accounts in Q4 2025 review; median leaver removal 6 days | 4 of 4 quarterly reviews on time; 100% leavers removed from all in-scope systems within 1 business day | 2026-12-31 | CTO | Reviews 2/2 on time; leavers 91% within 1 day — at risk until SCIM complete |
| OBJ-06 | Regulatory and customer incident duties met | Legal compliance | R-006, R-007 | Not measured | 100% of reportable incidents reported to CERT-In ≤ 6 h; P1 alerts acknowledged ≤ 15 min (median) | 2026-12-31 | ISMS Manager | 2 reportable incidents (INC-2026-007 reported in 5 h 40 m, INC-2026-014 in 1 h 55 m) — both within 6 h; P1 ack median 7 min — on track |
| OBJ-07 | Risk treatment delivered on time | Continual improvement | All | 55% on time (2025) | ≥ 90% of treatment actions closed by due date | 2026-12-31 | ISMS Manager | 88% — slightly below |

## 4. Plans to achieve the objectives

### OBJ-01 Phishing-resistant MFA

| Plan element | Detail |
|---|---|
| What will be done | Buy two FIDO2 keys per person; enrol admins and engineers in 30-minute sessions; switch Admin and Engineering OUs to "security key only"; phase 2 for all other staff; remove SMS as a second factor |
| Resources | ₹2.8 lakh for 90 keys (PO-2026-031); 2 days of IT time; enrolment slots in sprint calendar |
| Responsible | CTO (owner); ISMS Manager (tracking); team leads (chasing enrolment) |
| When | Phase 1 by {{2026-06-30}} (extended to {{2026-07-15}}); phase 2 by {{2026-12-31}} |
| How results are evaluated | Weekly Workspace 2-step verification report (enforced = security key) divided by in-scope users; reported monthly |

### OBJ-02 Patch critical vulnerabilities in 7 days

| Plan element | Detail |
|---|---|
| What will be done | CI dependency and SBOM scanning blocking criticals; migrate two legacy services into the new pipeline; weekly endpoint scan of public hosts; exception process approved by CTO |
| Resources | 18 story points (epic SEC-120); scanning tools at no extra cost |
| Responsible | Head of Engineering; service owners fix findings |
| When | Pipeline complete {{2026-07-31}}; target sustained from {{2026-09-30}} |
| How results are evaluated | Monthly: critical findings closed ≤ 7 days ÷ critical findings due that month, from scanner and Dependabot exports |

### OBJ-03 Restore capability

| Plan element | Detail |
|---|---|
| What will be done | Quarterly restore of production database snapshot into AWS ap-south-1; verify row counts and application smoke test; record duration and data loss |
| Resources | 2 SRE days per quarter; temporary AWS compute ≈ ₹8,000 per test |
| Responsible | SRE lead; second engineer shadows each test (supports R-013) |
| When | {{June}}, {{September}}, {{December}}, {{March}} |
| How results are evaluated | Restore log: elapsed time ≤ 8 h and data loss ≤ 1 h = pass; reported to management review |

### OBJ-04 Phishing resistance of staff

| Plan element | Detail |
|---|---|
| What will be done | Annual security training in the LMS; quarterly phishing simulations; 10-minute follow-up module for anyone who clicks; "report phish" button promoted |
| Resources | LMS licence (existing); simulation tool {{tool}} ₹60,000/yr; 1 hour per person per year |
| Responsible | HR manager (training completion); ISMS Manager (simulations) |
| When | Simulations in {{March}}, {{June}}, {{September}}, {{December}} |
| How results are evaluated | Simulation click rate per campaign; LMS completion export within 30 days of due date |

### OBJ-05 Access removal and review

| Plan element | Detail |
|---|---|
| What will be done | SCIM from Workspace to GitHub, Jira and PagerDuty; quarterly access review of OCI, AWS, GitHub, Workspace admins and PagerDuty; HR leaver ticket triggers same-day removal |
| Resources | PagerDuty plan upgrade ₹45,000/yr; 1 day per quarter for review |
| Responsible | CTO (owner); HR manager (leaver notifications); ISMS Manager (review records) |
| When | SCIM by {{2026-07-31}}; reviews by end of each quarter |
| How results are evaluated | Review tickets closed by quarter end; leaver removal time = account disable time − HR leaving date, from audit logs |

### OBJ-06 Incident and regulatory duties

| Plan element | Detail |
|---|---|
| What will be done | Incident playbook with regulatory clock and CERT-In form ready; tabletop drill twice a year; PagerDuty escalation policy reviewed |
| Resources | 3 days ISMS Manager; legal review ₹30,000 |
| Responsible | ISMS Manager; SRE lead for alert response |
| When | Playbook {{2026-07-15}}; drills {{July}} and {{January}} |
| How results are evaluated | For each reportable incident: report time − detection time; PagerDuty P1 acknowledge time median per month |

### OBJ-07 Risk treatment on time

| Plan element | Detail |
|---|---|
| What will be done | Every treatment action in Jira with owner and due date; monthly review in security forum; escalation after 14 days overdue |
| Resources | ISMS Manager 2 hours per month |
| Responsible | ISMS Manager; action owners |
| When | Monthly, all year |
| How results are evaluated | Actions closed by due date ÷ actions due, from the Jira `SEC` treatment filter |

## 5. Monthly progress

| Month | OBJ-01 | OBJ-02 | OBJ-03 | OBJ-04 click / training | OBJ-05 leavers ≤ 1 day | OBJ-06 P1 ack | OBJ-07 |
|---|---|---|---|---|---|---|---|
| 2026-01 | 0% | 63% | — | — / 71% | 60% | 11 min | — |
| 2026-02 | 6% | 64% | — | — / 80% | 67% | 9 min | — |
| 2026-03 | 22% | 61% | 1/1 pass | 12% / 88% | 75% | 8 min | 100% (2/2) |
| 2026-04 | 50% | 74% | — | — / 90% | 86% | 8 min | 100% (4/4) |
| 2026-05 | 72% | 88% | — | — / 92% | 89% | 7 min | 83% (5/6) |
| 2026-06 | 83% | 88% | 2/2 pass | 9% / 93% | 91% | 7 min | 88% (7/8) |

## 6. Communication

- Announced at the all-hands on {{2026-02-06}} (slide 14) by the CTO.
- Published on Confluence "ISMS / Objectives {{2026}}"; owners added objectives to their team quarterly goals.
- Monthly figures shared in the security forum notes and the #security channel.

## 7. Decisions and changes

| Date | Objective | Decision |
|---|---|---|
| {{2026-06-30}} | OBJ-01 | Phase 1 extended to 2026-07-15 (two staff on leave); interim risk acceptance by CEO |
| {{2026-06-30}} | OBJ-05 | At risk — PagerDuty upgrade approved to complete SCIM |
| {{2026-07-15}} | All | To be reviewed at management review; OBJ-07 target may stay at 90% |

## 8. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.1}} | {{2026-06-30}} | Progress update; OBJ-01 extension recorded | ISMS Manager |
| {{1.0}} | {{2026-01-20}} | Objectives for {{2026}} approved at management review | CEO |
