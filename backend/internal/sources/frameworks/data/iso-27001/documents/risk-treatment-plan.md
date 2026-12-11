---
slug: risk-treatment-plan
title: Risk Treatment Plan
kind: plan
mandatory: true
clauses: ["6.1", "8.1", "8.3"]
controls: []
owner: ISMS Manager
approver: CEO
review: Monthly status in the security forum; full re-approval after each periodic risk review
purpose: Sets out the actions chosen to treat each information security risk, with owner, resources, due date, status and evidence, and records risk owners' approval of the plan and their acceptance of the residual risks.
audience: Risk owners, action owners, top management, auditors
tips:
  - Every action needs a definition of done that includes evidence and an effectiveness check — "purchase order raised" is not done.
  - Keep overdue items visible with the escalation decision; an honest late list is better evidence than a perfect one.
  - The residual acceptance table is mandatory evidence — record who accepted, when, at what score and until when.
  - Keep IDs stable (RTP-nn) so the SoA, register, tickets and minutes all point to the same thing.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Risk IDs refer to the Risk Register (ISMS-DOC-07); scores follow the Risk Methodology (ISMS-DOC-05).

# Risk Treatment Plan

| | |
|---|---|
| Document ID | ISMS-DOC-08 |
| Version | {{1.4}} — status as of {{2026-06-30}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-03-20}} (plan); status reviewed monthly |
| Classification | Confidential — internal only |
| Next review | {{2026-09-18}} (after periodic risk review) |

## 1. Purpose

This plan turns the treatment decisions in the risk register into tracked actions, as required by ISO/IEC 27001:2022 clauses 6.1.3 and 8.3. Each action is a Jira issue in project `SEC` with the same RTP number; this document is the summary of record.

## 2. How actions are managed

- **Definition of done:** control implemented; evidence attached (config export, screenshot, log or test report); effectiveness checked; SoA status updated; risk re-scored by the ISMS Manager; residual accepted by the risk owner.
- **Status values:** Not started · In progress · Done · Overdue · Cancelled (with reason).
- **Escalation:** overdue more than 14 days → CEO at the security forum; for High/Critical risks the CEO records an interim acceptance (max 6 months High / 30 days Critical).
- **Reporting:** monthly status in the security forum; summary to management review.

## 3. Treatment actions

| Action | Risk | Description | Annex A | Owner | Resources | Due | Status | Evidence |
|---|---|---|---|---|---|---|---|---|
| RTP-01 | R-001 | Issue 2 FIDO2 keys per person to 18 admins/engineers; enforce "security key only" 2-step verification for Admin and Engineering OUs | A.8.5, A.5.17 | CTO | ₹2.8 lakh (90 keys, incl. all staff phase 2); 2 IT days | {{2026-06-30}} → {{2026-07-15}} | In progress (15/18) | SEC-401 |
| RTP-02 | R-001 | Context-aware access: OCI SSO and Workspace admin only from MDM-managed devices | A.8.5, A.8.1 | CTO | Workspace Enterprise licence uplift (approved) | {{2026-07-31}} | Not started | SEC-405 |
| RTP-03 | R-002 | Enable S3 Object Lock (compliance, 35 days) on `example-prod-backups`; backup writer role cannot delete | A.8.13 | SRE lead | 1 day; storage +₹1,200/month | {{2026-03-31}} | Done 2026-03-27 | SEC-402 |
| RTP-04 | R-002 | Quarterly restore test procedure and first test; target restore ≤ 8 h, data loss ≤ 1 h | A.8.13, A.5.30 | SRE lead | 2 days per quarter | {{2026-04-15}} | Done 2026-03-19 (6 h 10 m) | SEC-403 |
| RTP-05 | R-005 | SCIM provisioning from Workspace to GitHub, PagerDuty and Jira | A.5.16, A.5.18 | CTO | PagerDuty plan upgrade ₹45,000/yr | {{2026-05-15}} → {{2026-07-31}} | Overdue (GitHub, Jira done; PagerDuty pending) | SEC-433 |
| RTP-06 | R-005 | Quarterly access review procedure covering OCI, AWS, GitHub, Workspace admins, PagerDuty | A.5.18 | ISMS Manager | 1 day per quarter | {{2026-04-30}} | Done 2026-03-28 | SEC-412 |
| RTP-07 | R-003 | SBOM and dependency scanning in CI blocking criticals; patch SLA critical 7 days / high 30 days; weekly endpoint scan | A.8.8, A.8.29 | Head of Engineering | 18 story points | {{2026-07-31}} | In progress (2 legacy services left) | SEC-420 |
| RTP-08 | R-004 | GitHub secret scanning push protection org-wide; OIDC federation for Actions to OCI/AWS; rotate legacy keys | A.8.4, A.5.17, A.8.24 | Head of Engineering | 5 days | {{2026-04-30}} | Done 2026-04-22 | SEC-417 |
| RTP-09 | R-006 | Incident playbook with CERT-In 6-hour and DPDP notification clock, contact list, templates; tabletop drill | A.5.24, A.5.26, A.5.5 | ISMS Manager | 3 days; legal review ₹30,000 | {{2026-07-15}} | In progress (drill set 2026-07-08) | SEC-421 |
| RTP-10 | R-007 | OCI Logging and SaaS audit logs archived to Object Storage in ap-mumbai-1, 365-day retention; monthly check | A.8.15 | SRE lead | 3 days; storage +₹2,500/month | {{2026-05-31}} | Done 2026-05-12 | SEC-424 |
| RTP-11 | Annex A comparison | Threat intelligence process: CERT-In and vendor feeds, monthly review in security forum | A.5.7 | ISMS Manager | 2 hours per month | {{2026-07-31}} | In progress | SEC-426 |
| RTP-12 | R-009 | DR runbook to rebuild ExampleCloud in AWS ap-south-1 (RTO 24 h); annual DR test | A.5.30, A.8.14 | SRE lead | 10 days; test cost ≈ ₹40,000 | {{2026-09-30}} | Not started | SEC-430 |
| RTP-13 | R-010 | Synthetic data generator for staging; block production snapshots to staging; masking script for support repro | A.8.33, A.8.11 | Head of Engineering | 13 story points | {{2026-07-31}} | Not started | SEC-431 |
| RTP-14 | R-011 | Workspace DLP rules for customer exports; external sharing only to allow-listed customer domains | A.8.12, A.5.14 | Support lead with CTO | 2 days | {{2026-05-31}} | Done 2026-05-20 | SEC-427 |
| RTP-15 | R-013 | Runbooks for restore, failover and key rotation in Confluence; cross-train two engineers with a shadowed restore | A.5.37, A.5.29 | Head of Engineering | 4 days | {{2026-08-31}} | In progress | SEC-432 |
| RTP-16 | R-014 | Terraform-only change policy with PR review; OCI Cloud Guard enabled; daily inventory diff alerts | A.8.9, A.8.32, A.8.20 | SRE lead | 4 days | {{2026-07-31}} | In progress | SEC-434 |
| RTP-17 | R-012 | Review payroll provider DPA (breach notice ≤ 24 h) and annual security questionnaire | A.5.19, A.5.20 | HR manager | 1 day | {{2026-04-30}} | Done 2026-04-18 | SEC-415 |

R-008 (lost laptop) is retained with existing controls — no new action.

## 4. Status summary ({{2026-06-30}})

| Status | Count | Actions |
|---|---|---|
| Done | 7 | RTP-03, 04, 06, 08, 10, 14, 17 |
| In progress | 6 | RTP-01, 07, 09, 11, 15, 16 |
| Not started | 3 | RTP-02, 12, 13 (all due later) |
| Overdue | 1 | RTP-05 |
| **Total** | **17** | |

Actions due on or before {{2026-06-30}}: 8 (RTP-01 has an approved extension and is not counted). Delivered on time: 7 of 8 = 88% against objective OBJ-07 (≥ 90%). Overdue open actions: 1 (RTP-05, 46 days).

## 5. Escalations and interim decisions

| Date | Action | Issue | Decision | Decided by |
|---|---|---|---|---|
| {{2026-03-20}} | RTP-01 | Keys take 10 weeks to ship and enrol | Interim residual for R-001 3×4 = 12 High accepted until 2026-06-30 | CEO |
| {{2026-06-30}} | RTP-05 | PagerDuty SCIM needs plan upgrade | Upgrade approved (₹45,000/yr); new due 2026-07-31; R-005 interim residual 3×3 = 9 accepted | CEO / CTO |
| {{2026-06-30}} | RTP-01 | 3 of 18 users not enrolled (2 on leave) | Interim acceptance extended to 2026-07-15 | CEO |

## 6. Effectiveness checks

| Action | Check | Result |
|---|---|---|
| RTP-03 | Attempt to delete a locked backup object with an admin role | Denied — CloudTrail `DeleteObject` AccessDenied 2026-03-27 |
| RTP-04 | Restore production DB snapshot in AWS ap-south-1 | Restored in 6 h 10 m, data loss 47 min — pass |
| RTP-08 | Push a test secret to a sandbox repo | Blocked by push protection 2026-04-22 |
| RTP-10 | Oldest archived log object ≥ 180 days and in ap-mumbai-1 | Check passes monthly since 2026-05 |
| RTP-14 | Attempt to share a file tagged "customer export" with a gmail.com address | Blocked by DLP rule 2026-05-20 |

## 7. Approval of plan and acceptance of residual risk

Each risk owner approves the actions for their risks and accepts the residual risk once treatment is complete (or immediately for retained risks). Acceptance at High level and above requires the CEO.

| Risk | Residual (L×I) | Level | Plan approved | Residual accepted by | Date | Valid until |
|---|---|---|---|---|---|---|
| R-001 | 2×4 = 8 (target) | Medium | CTO 2026-03-20 | Interim 3×4 = 12 by CEO | 2026-03-20 | 2026-07-15 |
| R-002 | 2×3 = 6 | Medium | SRE lead 2026-03-20 | SRE lead | 2026-04-02 | 2026-10-02 |
| R-003 | 2×4 = 8 (target) | Medium | Head of Eng 2026-03-20 | Pending closure of RTP-07 | — | — |
| R-004 | 1×4 = 4 | Low | Head of Eng 2026-03-20 | Head of Engineering | 2026-04-25 | Next review |
| R-007 | 1×3 = 3 | Low | SRE lead 2026-03-20 | SRE lead | 2026-05-15 | Next review |
| R-008 | 3×2 = 6 | Medium | CTO 2026-03-20 | CTO (retain) | 2026-03-20 | 2026-09-20 |
| R-009 | 2×4 = 8 | Medium | CTO 2026-03-20 | CTO (CEO informed) | 2026-03-20 | 2026-09-20 |
| R-011 | 2×2 = 4 | Low | Support lead 2026-03-20 | Support lead | 2026-05-22 | Next review |
| R-012 | 2×3 = 6 | Medium | HR manager 2026-03-20 | HR manager | 2026-04-30 | 2026-10-30 |

Remaining risks (R-005, R-006, R-010, R-013, R-014) are awaiting closure of their actions; plan approved by their owners on {{2026-03-20}}.

Signed for the plan as a whole: **{{CEO}}**, {{2026-03-20}} — approval recorded in Jira `SEC-400`.

## 8. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.4}} | {{2026-06-30}} | Monthly status; RTP-05 escalated; RTP-01 interim extended | CEO |
| {{1.3}} | {{2026-05-29}} | Monthly status; RTP-10, RTP-14 closed | ISMS Manager |
| {{1.2}} | {{2026-04-30}} | Monthly status; RTP-08, RTP-17 closed | ISMS Manager |
| {{1.1}} | {{2026-03-31}} | Added RTP-11 from Annex A comparison | ISMS Manager |
| {{1.0}} | {{2026-03-20}} | Plan approved after risk review v2026.1 | CEO |
