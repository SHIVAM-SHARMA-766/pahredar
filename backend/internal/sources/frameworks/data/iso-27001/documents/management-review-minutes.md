---
slug: management-review-minutes
title: Management Review Minutes
kind: record
mandatory: true
clauses: ["9.3", "5.1", "6.1", "6.2", "9.1", "9.2", "10.1", "10.2"]
controls: []
owner: ISMS Manager
approver: CEO (chair)
review: Each management review (planned every six months, plus extraordinary reviews after significant change); minutes approved within 5 working days
purpose: Records that top management reviewed the ISMS at a planned interval, considered every required input, concluded on its suitability, adequacy and effectiveness, and took decisions on improvement and changes, with actions, owners and dates.
audience: Top management, ISMS Manager, action owners, internal auditors, certification body
tips:
  - Keep the agenda numbering identical every time so each required input can be found at a glance.
  - Write "no change" when an input has nothing new — never leave an item out.
  - Every decision needs an ID, and every action an owner and due date.
  - Minute risk acceptance explicitly — which risk, what level, who accepted it and until when.
  - Open each review with the status of the previous review's actions.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own.

# ISMS Management Review — Minutes MR-{{2026-02}}

| | |
|---|---|
| Document ID | ISMS-DOC-17 / MR-{{2026-02}} |
| Date and time | {{2026-10-21}}, 15:00–16:45 IST |
| Location | Pune office, board room, and video call |
| Chair | {{CEO}} |
| Present | {{CEO}}, {{CTO}}, {{Finance head}}, {{Head of Engineering}}, {{ISMS Manager}} (secretary) |
| In attendance for item 8 | {{Support lead}} |
| Apologies | None |
| Input pack | `ISMS/Management Review/MR-2026-02/pack.pdf`, data cut-off {{2026-10-10}}, circulated {{2026-10-14}} |
| Minutes approved | {{CEO}} on {{2026-10-24}} |
| Classification | Internal — Confidential |

## Agenda

| # | Item | Input type |
|---|---|---|
| 1 | Status of actions from previous management reviews | Required input |
| 2 | Changes in external and internal issues | Required input |
| 3 | Changes in needs and expectations of interested parties | Required input |
| 4 | Monitoring and measurement results | Performance feedback |
| 5 | Nonconformities and corrective actions | Performance feedback |
| 6 | Audit results (internal and external) | Performance feedback |
| 7 | Fulfilment of information security objectives | Performance feedback |
| 8 | Feedback from interested parties | Required input |
| 9 | Results of risk assessment and status of risk treatment | Required input |
| 10 | Opportunities for continual improvement | Required input |
| 11 | Resources | Output |
| 12 | Conclusion, decisions and changes to the ISMS | Output |

## 1. Status of actions from previous reviews

| Action | From | Owner | Due | Status |
|---|---|---|---|---|
| A-2026-01-1 Appoint external contract auditor for clauses 4–10 | MR-2026-01 | ISMS Manager | {{2026-06-30}} | **Closed** — contract signed {{2026-06-12}}; audit IA-2026-08 completed |
| A-2026-01-2 Run DR restore test for billing service | MR-2026-01 | SRE lead | {{2026-08-31}} | **Closed** — test {{2026-08-20}}, RTO 3 h 10 min vs target 4 h |
| A-2026-01-3 Roll out MDM to remaining 6 laptops | MR-2026-01 | Support lead | {{2026-07-31}} | **Closed** — 45/45 enrolled |
| A-2026-X1-2 CERT-In reporting drill | MR-2026-X1 | ISMS Manager | {{2026-09-30}} | **Open, late** — drill moved to {{2026-11-12}} because of audit schedule; CEO accepted new date |

Discussion: 3 of 4 closed. The late drill was accepted with a new date (action carried forward as A-2026-02-6).

## 2. Changes in external and internal issues

| Change | Source | Effect on ISMS |
|---|---|---|
| CERT-In advisory reminding service providers of 180-day log retention within India | News & advisories feed, {{2026-08}} | Confirmed OCI Logging retention 180 days in ap-mumbai-1 and AWS CloudTrail lake 365 days in ap-south-1 — **no gap** |
| DPDP Rules notified with phased compliance dates | Legal update, {{2026}} | Consent records and breach notification process need review — see decision D-5 |
| Ransomware campaigns targeting SaaS providers' CI/CD in the region | Threat intelligence | Supports existing risk R-12 (CI compromise); no rating change |
| Internal: headcount 41 → 45; second SRE role opened | HR | Reduces single-person dependency (R-11) once filled |
| Internal: new payment gateway integration for ExampleCloud | Product roadmap | New critical supplier — risk assessment completed (R-14) |

Scope (ISMS-DOC-01): **no change needed**; the payment gateway is a supplier interface inside the existing scope.

## 3. Changes in interested parties' needs and expectations

- Two enterprise customers now require an **annual third-party penetration test report** (previously "on request"). Added to the context register (ISMS-DOC-02) as a contractual requirement — see D-1.
- Certification body confirmed Stage 2 dates {{2026-12-08}} to {{2026-12-10}}.
- Staff: engagement survey asked for clearer guidance on using AI coding assistants with customer data — see D-6.
- No change from regulators beyond item 2.

## 4. Monitoring and measurement results

Presented by ISMS Manager from the Q3 2026 performance report (ISMS-DOC-14 Part B). 18 metrics: 13 Green, 3 Amber, 2 Red. 10 improved, 3 declined.

- **Red — M-05 backup success 97.4%**: DR copy failures unnoticed for 9 days due to alert routing; CA-2026-014 in progress.
- **Red — M-09 leaver removal 80%**: GitHub removal late for one leaver; same as internal audit NC; CA-2026-017.
- Patch latency (M-03) met target for the first time (11 days median vs 26 a year ago).
- Phishing click rate (M-07) at 6%, lowest recorded.

Discussion: CEO asked whether data was lost in the backup gap — CTO confirmed OCI primaries were intact and the DR copy was restored to current on {{2026-08-20}}. Attendees agreed the metrics set is adequate; ISMS Manager to add an alert-routing metric (part of D-4).

## 5. Nonconformities and corrective actions

From the CA register (ISMS-DOC-18), H2 2026 to cut-off:

| Opened | Closed | On time | Overdue | Recurrences |
|---|---|---|---|---|
| 7 | 6 | 86% (P-02, target 85%) | 1 (CA-2026-012, 12 days late) | 1 (CA-2026-004 reopened) |

Root cause categories: process 3, tooling 2, governance 1, supplier 1. Discussion: the recurrence (CA-2026-004, laptop screen-lock policy drift) was traced to MDM profile override for developers; the second fix (locked profile) has held for 3 months. CA-2026-012 (supplier DPA missing for {{analytics vendor}}) is late because the vendor has not signed — Finance head to escalate (A-2026-02-5).

## 6. Audit results

**Internal audits 2026** — all 8 planned audits completed (P-03 100%). Totals: 0 major, 7 minor, 11 observations, 11 OFIs. Notable:

- IA-2026-02 Identity and access — 1 minor (leaver GitHub removal), 2 observations (break-glass not tested; non-expiring tokens).
- IA-2026-08 Clauses 4–10 (external auditor) — 1 minor: competence records missing for 2 contractors (CA-2026-016, closed). Auditor's opinion: "the ISMS is ready for Stage 2, subject to closing open minors".

**External audits** — Stage 1 by certification body on {{2026-09-02}}: 3 areas of concern, all addressed (Stage 1 response submitted {{2026-09-30}}). No customer audits in the period.

Discussion: CEO asked whether any finding could become a major at Stage 2. ISMS Manager: only if NC-1 recurs before Stage 2; interim manual check of every leaver by HR manager agreed until automation is live.

## 7. Fulfilment of information security objectives

| Objective | Target | Status | Comment |
|---|---|---|---|
| OBJ-01 MFA on all human accounts | 100% | Achieved | Sustained since Q2 |
| OBJ-02 Critical patches in ≤14 days (median) | ≤14 d by Q3 | Achieved | 11 d |
| OBJ-03 Vulnerable dependencies fixed within SLA | 90% | On track (94%) | Target to rise — D-2 |
| OBJ-04 Backups ≥99% and yearly restore test of all tier-1 services | Both | **Off track** | Backup success red; restore tests 100% |
| OBJ-05 Phishing click rate ≤8% | ≤8% | Achieved | 6% |

## 8. Feedback from interested parties

- **Customers**: 14 security questionnaires completed in the period (Support lead); recurring asks are pen test report (now addressed by D-1), data residency (answered — India only) and SSO for customer admins (product roadmap). One customer complaint about a 40-minute delay in incident status page update during INC-2026-031 — handled under CA-2026-010 (closed).
- **Staff**: 9 security suggestions via `#security-ideas`; 3 adopted (see item 10).
- **Suppliers**: OCI notified of a service change to audit log retention defaults — confirmed our explicit setting is unaffected.
- **Regulators/authorities**: none received.

## 9. Risk assessment results and risk treatment status

- Risk register (ISMS-DOC-07) reassessed {{2026-09-25}}: 27 risks; 2 new (R-14 payment gateway compromise; R-15 AI assistant data leakage); 3 ratings reduced after controls implemented (R-04, R-06, R-08).
- Risks above appetite (score > 9): **R-11** single SRE with production root out of hours (12); **R-15** AI assistant data leakage (10).
- Risk treatment plan (ISMS-DOC-08): 15 actions open, 13 on track, 2 overdue (hardware security keys — budget; DLP pilot — resourcing). P-04 87% vs 90% target.

Discussion: CTO proposed accepting R-11 temporarily as the second SRE hire is in progress. R-15 to be treated, not accepted (D-6).

## 10. Opportunities for continual improvement

| ID | Opportunity | Source | Decision |
|---|---|---|---|
| IMP-2026-07 | Automate quarterly access review | IA-2026-02 OFI-1 | **Adopt** — SRE lead, {{2027-01-31}} |
| IMP-2026-08 | Enable GitHub SCIM so Workspace suspension removes org access | IA-2026-02 NC-1 analysis | **Adopt** — part of CA-2026-017 |
| IMP-2026-09 | Hardware security keys for all admins | Staff suggestion, risk treatment plan | **Adopt** — budget approved D-3 |
| IMP-2026-10 | Move metrics collection to scheduled scripts | Q3 report data-quality issue | **Adopt** — ISMS Manager, {{2027-03-31}} |
| IMP-2026-11 | Replace phishing simulation vendor | Staff suggestion | **Reject** — current tool adequate and cost-effective; revisit at contract renewal {{2027-08}} |

## 11. Resources

- Penetration test budget approved (D-1).
- Hardware security keys: 12 keys for admins (D-3).
- Second SRE hire confirmed in FY27 budget, target start {{2027-02}}.
- ISMS Manager time: 0.5 FTE confirmed adequate through Stage 2; to be reviewed at MR-2027-01.

## 12. Conclusion, decisions and changes to the ISMS

**Conclusion.** Top management concludes that the ISMS remains **suitable** (scope and policy still fit the business after the payment gateway change), **adequate** (resources approved for identified gaps) and **effective** (objectives 4 of 5 met, audit programme complete, no major nonconformities), with two specific weaknesses being corrected (backup alert routing, leaver automation). The organisation is ready for Stage 2.

**Decisions**

| ID | Decision | Changes to the ISMS |
|---|---|---|
| D-1 | Approve annual third-party penetration test, budget INR {{6,00,000}}; first test before {{2026-12-31}} | Add to supplier register and A.8.8 procedure |
| D-2 | Raise OBJ-03 target from 90% to 95% from Q1 2027 | Update ISMS-DOC-09 |
| D-3 | Approve purchase of 12 hardware security keys (INR {{60,000}}) | Update Access Control Policy §7 to require keys for admin accounts |
| D-4 | Approve SRE time to route all security and backup alerts to PagerDuty (CA-2026-014); add metric M-13 alert-routing hygiene | Update Monitoring Standard and ISMS-DOC-14 |
| D-5 | Commission a DPDP Rules gap assessment for consent and breach notification | Possible updates to privacy procedures; review at MR-2027-01 |
| D-6 | Treat R-15: issue an AI coding assistant usage standard; enterprise-tier tools only, no customer data in prompts | New standard; awareness module update |
| D-7 | **Accept R-11** (residual 12, above appetite 9) until {{2027-03-31}}, conditional on second SRE hire; interim: on-call escalation to CTO | Risk register R-11 updated with acceptance by CEO |
| D-8 | Approve updated Internal Audit Programme v1.2 (suppliers audited yearly; larger leaver sample) | ISMS-DOC-15 v1.2 |

**Actions**

| ID | Action | Owner | Due |
|---|---|---|---|
| A-2026-02-1 | Contract penetration test provider and schedule test | CTO | {{2026-12-15}} |
| A-2026-02-2 | Update security objectives document (D-2) | ISMS Manager | {{2026-10-31}} |
| A-2026-02-3 | Buy and enrol hardware keys; update policy (D-3) | SRE lead | {{2026-12-31}} |
| A-2026-02-4 | Draft AI coding assistant usage standard (D-6) | Head of Engineering | {{2026-11-30}} |
| A-2026-02-5 | Escalate unsigned DPA with {{analytics vendor}}; decide on replacement if unsigned by {{2026-11-30}} | Finance head | {{2026-11-30}} |
| A-2026-02-6 | Run CERT-In 6-hour reporting drill (carried forward) | ISMS Manager | {{2026-11-12}} |
| A-2026-02-7 | Commission DPDP Rules gap assessment (D-5) | ISMS Manager | {{2027-01-31}} |
| A-2026-02-8 | HR manager to manually confirm GitHub removal for every leaver until CA-2026-017 automation is live | HR manager | Ongoing until CA closed |

All actions are tracked in Jira project ISMS with label `mr-action`.

## Next review

MR-{{2027-01}} planned for {{2027-04-14}}. Extraordinary review to be called by the ISMS Manager if Stage 2 raises a major nonconformity or after any SEV-1 incident.

## Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| 1.0 | {{2026-10-24}} | Minutes approved | CEO |
| 0.1 | {{2026-10-22}} | Draft circulated to attendees for correction | ISMS Manager |
