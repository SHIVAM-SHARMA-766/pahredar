---
slug: corrective-action-register
title: Nonconformity and Corrective Action Register
kind: register
mandatory: true
clauses: ["10.2", "10.1", "9.2", "9.3"]
controls: ["A.5.26", "A.5.27"]
owner: ISMS Manager
approver: CTO
review: Reviewed monthly in the ISMS meeting; trends reported at each management review; procedure section reviewed annually
purpose: Records every nonconformity from every source with the immediate correction, root cause, extent check, corrective action, owner, due date and effectiveness review, and defines how Example Co handles nonconformities proportionately — the documented information required for corrective action.
audience: ISMS Manager, action owners, top management, internal and external auditors
tips:
  - Keep correction and corrective action in separate columns — auditors look for both.
  - Close an entry only after the effectiveness check passes, never on the day the task is done.
  - Write the effectiveness test when you define the action, so the goalposts cannot move.
  - One register for all sources — audits, incidents, metrics, complaints, management review.
  - Never accept "human error" as a root cause on its own; ask what let the error happen.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. In practice this register usually lives in Jira (project ISMS, issue type "Corrective action") or a spreadsheet; this document holds the procedure and an export.

# Nonconformity and Corrective Action Register

| | |
|---|---|
| Document ID | ISMS-DOC-18 |
| Version | {{1.3}} (procedure) · register export as at {{2026-12-20}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-03-10}} |
| Classification | Internal — Confidential |
| Next review | {{2027-03-10}} (procedure); register monthly |

## 1. Purpose

To make sure that whenever Example Co fails to meet a requirement — of ISO/IEC 27001, its own policies, a contract or the law — the problem is contained and corrected, its cause is found and removed, similar problems elsewhere are found, and the fix is proven to work (clause 10.2). The register also records opportunities for improvement (clause 10.1).

## 2. Sources

Entries are raised from: internal audits (IA), external/certification audits (EA), incidents and post-mortems (INC), metrics breaching red thresholds (MET), customer or staff complaints (CMP), management review (MR), risk assessment (RSK) and self-identified issues (SELF). Anyone may raise a nonconformity by creating a Jira issue in project ISMS; the ISMS Manager triages within 3 working days.

## 3. Procedure

| Step | What | Who | When |
|---|---|---|---|
| 1 Log | Record source, requirement, description and evidence | Raiser / ISMS Manager | Within 5 working days of the finding |
| 2 Grade | Major / minor (audit grade or ISMS Manager's assessment); observations and OFIs logged as type "Improvement" | ISMS Manager | At logging |
| 3 Correct | Contain and fix the immediate problem; deal with consequences (data exposure check, customer or CERT-In notification if required — 6 hours for reportable incidents) | Owner | Within 5 working days (immediately for incidents) |
| 4 Analyse | Root cause by 5 whys (default) or fishbone (multiple causes); categorise the cause | Owner with ISMS Manager | Before action is agreed |
| 5 Extent | Check whether the same problem exists or could occur elsewhere — other systems, accounts, teams, suppliers | Owner | With step 4 |
| 6 Act | Define and implement corrective action proportionate to the effect; update ISMS documents, risks or training as needed | Owner | Major ≤30 days; minor ≤90 days |
| 7 Verify | Effectiveness check defined at step 6 and performed after a suitable interval (30–90 days) | ISMS Manager (not the owner) | As scheduled |
| 8 Close | Close only if the check passes; otherwise reopen and repeat from step 4 | ISMS Manager | After step 7 |

**Proportionality.** Full RCA (written 5 whys or fishbone, extent check, formal effectiveness test) is required for majors, incident-driven NCs, complaints, red metrics and any repeat. Minors from audits need a 5-whys summary and extent check. Isolated trivial lapses (e.g. one expired visitor badge) may be closed with correction and a one-line cause, at the ISMS Manager's discretion, recorded as such.

**Escalation.** Overdue by more than 14 days → CTO; more than 30 days → CEO and next management review. Due dates may be changed only with a recorded reason and CTO approval.

**Root cause categories.** Process · Tooling/automation · Training/awareness · Resourcing · Governance (ownership, policy gap) · Supplier.

## 4. Register (export)

Columns: ID · Raised · Source · Grade · Requirement · Nonconformity (evidence) · Correction · Root cause (category) · Extent check · Corrective action · Owner · Due · Effectiveness check (method / date / result) · Status.

### CA-2026-004 — Laptop screen-lock setting drifted (repeat)

| Field | Entry |
|---|---|
| Raised · Source · Grade | {{2026-03-02}} · MET (M-08 red) then IA-2026-05 MIN-1 · Minor |
| Requirement | A.8.1; Endpoint Standard §3 — screen lock ≤5 min |
| Nonconformity | 7 of 42 laptops reported screen lock of 15 min or "never" in the MDM export ({{2026-02-28}}) |
| Correction | MDM profile re-pushed to the 7 devices {{2026-03-03}}; all compliant {{2026-03-04}} |
| Root cause | **1st analysis:** users changed setting locally (training). **2nd analysis after recurrence:** the developer MDM profile allowed local override of power settings, so users could change lock time (Tooling) |
| Extent | All 4 MDM profiles checked for override permissions; 1 other (design team) had same flaw |
| Corrective action | 1st: awareness reminder (ineffective). 2nd: lock screen-saver settings in all profiles, remove local override ({{2026-07-15}}) |
| Owner · Due | Support lead · {{2026-07-31}} |
| Effectiveness | 1st check {{2026-06-30}}: 4 devices non-compliant → **failed, reopened {{2026-07-12}}**. 2nd check {{2026-10-15}}: 45/45 compliant for 3 consecutive monthly exports → **effective** |
| Status | **Closed** {{2026-10-15}} |

### CA-2026-009 — Phishing click rate above threshold

| Field | Entry |
|---|---|
| Raised · Source · Grade | {{2026-04-10}} · MET (M-07 red, Q1 11% then Q2 trend) · Minor |
| Requirement | 6.2 OBJ-05 ≤8%; 7.3 awareness |
| Nonconformity | Q1 simulation: 5 of 44 clicked (11%), 2 entered credentials on the fake page |
| Correction | The 2 staff reset passwords (precaution) and completed the phishing module within 1 week |
| Root cause | Awareness training is annual only; new joiners (4 of the 5 clickers had less than 6 months' service) wait up to 11 months for training (Process) |
| Extent | Checked all other annual-only training (secure coding, privacy) — same joiner gap for privacy module |
| Corrective action | Security and privacy modules added to day-1 onboarding; monthly 5-minute micro-lessons; "Report phish" button deployed in Gmail |
| Owner · Due | HR manager · {{2026-06-30}} |
| Effectiveness | Q3 simulation {{2026-09-18}}: 6% clicks, 0 credential entries, 61% reported → target met → **effective** |
| Status | **Closed** {{2026-09-30}} |

### CA-2026-010 — Status page update delayed during incident

| Field | Entry |
|---|---|
| Raised · Source · Grade | {{2026-07-03}} · CMP (customer complaint) + INC-2026-031 post-mortem · Minor |
| Requirement | A.5.26; Incident Response Procedure §5 — status page updated within 15 min of SEV-1 declaration |
| Nonconformity | SEV-1 declared 09:12; first status page update 09:52 (40 min). Customer complaint received 10:05 |
| Correction | Apology and incident summary sent to the customer {{2026-07-04}} |
| Root cause | Status page update was the incident commander's task alongside technical triage; no separate communications role defined for SEV-1 (Process) |
| Extent | Reviewed last 6 SEV-1/2 incidents: 2 more updates later than 15 min |
| Corrective action | Communications lead role (Support lead / deputy) added to the SEV-1 rota; PagerDuty response play pages them automatically; status page templates prepared |
| Owner · Due | Support lead · {{2026-08-15}} |
| Effectiveness | Next two SEV-1/2 incidents (INC-2026-037, -041): first update at 8 and 11 min → **effective** |
| Status | **Closed** {{2026-10-20}} |

### CA-2026-012 — Missing data processing agreement with a supplier

| Field | Entry |
|---|---|
| Raised · Source · Grade | {{2026-09-24}} · IA-2026-03 MIN-1 · Minor |
| Requirement | A.5.20; DPDP Act 2023 (processor contract); Supplier Security Policy §4 |
| Nonconformity | Product analytics vendor {{analytics vendor}} processes customer end-user identifiers; no signed DPA on file (supplier register row 17) |
| Correction | Event payloads changed to send hashed IDs only from {{2026-09-26}} while DPA is negotiated |
| Root cause | The vendor was onboarded by the product team on a self-serve plan, bypassing procurement; supplier onboarding is triggered only by purchase orders (Governance) |
| Extent | Finance export of all card-paid SaaS subscriptions compared with supplier register: 3 more unregistered tools, none processing personal data |
| Corrective action | Card spend on new SaaS requires a supplier intake form; monthly finance-to-ISMS report of new vendors; DPA signature |
| Owner · Due | Finance head · {{2026-11-08}} → **revised {{2026-12-15}}** (vendor legal delay, approved by CTO {{2026-11-06}}) |
| Effectiveness | Planned: {{2027-01}} — compare January card spend with supplier register (0 unregistered) and DPA on file |
| Status | **Open — overdue escalated to MR-2026-02 (A-2026-02-5)** |

### CA-2026-014 — DR backup failures unnoticed for 9 days

| Field | Entry |
|---|---|
| Raised · Source · Grade | {{2026-10-08}} · MET (M-05 red) · Minor (graded major-equivalent for RCA because it affects OBJ-04 and a top-5 risk) |
| Requirement | A.8.13; Backup Standard §2 — failed backups alerted and fixed within 1 working day |
| Nonconformity | AWS Backup DR copy jobs for `billing-db` failed {{2026-08-11}} to {{2026-08-19}}; no alert reached anyone |
| Correction | Failed jobs re-run {{2026-08-20}} after manual discovery; DR copy current; restore of the latest copy tested successfully |
| Root cause | 5 whys: failures unseen → SNS failure topic had no live subscriber → only subscriber was a former SRE's email, deleted at offboarding → alert destinations tied to individuals → Monitoring Standard silent on alert routing and offboarding has no step to reassign alerts (Governance) |
| Extent | All 14 AWS SNS topics and 6 OCI Notifications topics checked {{2026-11-04}}; 3 more with personal email subscribers (cost alerts, Cloud Guard, WAF) |
| Corrective action | All security and backup alerts routed to PagerDuty services; Monitoring Standard v1.2 prohibits personal addresses; offboarding checklist step 9 "reassign alert subscriptions"; new metric M-13 (alert topics with non-PagerDuty subscribers = 0) |
| Owner · Due | SRE lead · {{2026-11-30}} |
| Effectiveness | {{2026-12-01}}: M-13 = 0; test failure injected on a non-production backup plan paged on-call in 2 min; November backup success 100% → **effective** (re-check at Q1 2027 metrics) |
| Status | **Closed** {{2026-12-01}} |

### CA-2026-016 — Competence records missing for contractors

| Field | Entry |
|---|---|
| Raised · Source · Grade | {{2026-10-09}} · IA-2026-08 MIN-1 · Minor |
| Requirement | 7.2 — evidence of competence retained |
| Nonconformity | 2 contract developers with production read access had no CV, skills record or security training record in the competence records |
| Correction | Records collected and added {{2026-10-16}}; both completed security awareness training {{2026-10-15}} |
| Root cause | Contractors are onboarded by the vendor agency and the competence checklist is only attached to the HR employee onboarding template (Process) |
| Extent | All 5 current contractors checked; the other 3 complete |
| Corrective action | Contractor onboarding template created in Jira with the same competence and training steps; agency contract amended to supply CVs |
| Owner · Due | HR manager · {{2026-11-15}} |
| Effectiveness | {{2026-11-28}}: 1 new contractor onboarded via new template — complete record → **effective** |
| Status | **Closed** {{2026-11-28}} |

### CA-2026-017 — Leaver retained GitHub access for 9 days

| Field | Entry |
|---|---|
| Raised · Source · Grade | {{2026-10-24}} · IA-2026-02 NC-1 (also M-09 red) · Minor |
| Requirement | A.5.18; Access Control Policy §6.4 — all access removed within 1 working day |
| Nonconformity | Leaver `{{leaver-03}}` remained in GitHub org `{{example-co}}` until {{2026-10-05}}, 9 days after exit; no activity after exit |
| Correction | Membership already removed {{2026-10-05}}; all personal access tokens and SSH keys authorised for the org reviewed — none remaining for leavers |
| Root cause | 5 whys: removal late → manual checklist step missed → step owner on leave with no backup → GitHub not linked to the identity provider lifecycle (SCIM off) → identity design assumed SSO alone removes access (Tooling) |
| Extent | All SaaS apps checked for SSO-without-provisioning: Jira (SCIM on), PagerDuty (manual — added), AWS Identity Center (SCIM on), OCI (federated, groups synced) |
| Corrective action | Enable GitHub Enterprise SCIM with Google Workspace; enable PagerDuty provisioning; until live, HR manager manually confirms GitHub and PagerDuty removal for every leaver (MR-2026-02 A-2026-02-8) |
| Owner · Due | Head of Engineering · {{2026-11-15}} |
| Effectiveness | Planned {{2027-01-20}}: 5 random Q4 leavers, GitHub removal within 1 working day per org audit log (pass = 5/5) |
| Status | **Action done {{2026-11-10}} — awaiting effectiveness check** |

### CA-2026-019 — Certification Stage 2 minor: SoA justification out of date

| Field | Entry |
|---|---|
| Raised · Source · Grade | {{2026-12-10}} · EA Stage 2, finding 1 · Minor |
| Requirement | 6.1.3 d) — SoA justification for inclusion and implementation status |
| Nonconformity | SoA v1.3 marks A.8.11 data masking "planned" but masking of production data in staging went live in {{2026-09}}; implementation status not updated |
| Correction | SoA v1.4 issued {{2026-12-12}} |
| Root cause | SoA update not part of the change process — completed risk treatment actions do not trigger an SoA review (Process) |
| Extent | All 12 controls marked "planned" or "partial" checked against the risk treatment plan; 2 more out of date |
| Corrective action | Closing a risk treatment action in Jira now requires an "SoA updated?" field; ISMS Manager monthly reconciliation |
| Owner · Due | ISMS Manager · {{2027-01-31}} — **plan submitted to certification body {{2026-12-20}}** |
| Effectiveness | Planned {{2027-03-31}}: reconcile SoA against risk treatment plan — 0 differences; verified by certification body at surveillance |
| Status | **Open** |

## 5. Summary dashboard (as at {{2026-12-20}})

| Status | Count |
|---|---|
| Open — action in progress | 2 (CA-2026-012 overdue, CA-2026-019) |
| Action done — awaiting effectiveness check | 1 (CA-2026-017) |
| Closed — effective (2026) | 14 |
| Reopened in 2026 (ineffective first action) | 1 (CA-2026-004) |
| On-time closure rate H2 2026 (P-02) | 86% |

| Root cause category (2026) | Count |
|---|---|
| Process | 6 |
| Tooling | 4 |
| Governance | 3 |
| Training/awareness | 2 |
| Supplier | 1 |
| Resourcing | 1 |

## 6. Improvement items (opportunities for improvement and observations)

| ID | Source | Improvement | Decision | Owner | Status |
|---|---|---|---|---|---|
| IMP-2026-07 | IA-2026-02 OFI-1 | Automate quarterly access review | Adopt (MR-2026-02) | SRE lead | In progress |
| IMP-2026-08 | IA-2026-02 OBS-1 | Semi-annual break-glass account test with alert on use | Adopt | SRE lead | Done {{2026-11-20}} |
| IMP-2026-09 | Staff / RTP | Hardware security keys for admins | Adopt (D-3) | SRE lead | In progress |
| IMP-2026-11 | Staff | Replace phishing simulation vendor | Rejected — current tool adequate; revisit {{2027-08}} | — | Closed |
| IMP-2026-12 | IA-2026-02 OBS-2 | Fine-grained GitHub tokens with 90-day maximum lifetime | Adopt | Head of Engineering | Done {{2026-11-05}} |

## 7. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.3}} | {{2026-03-10}} | Added proportionality rules and escalation thresholds | CTO |
| {{1.2}} | {{2025-12-01}} | Added improvement items section (10.1) | CTO |
| {{1.1}} | {{2025-10-15}} | Added root cause categories | CTO |
| {{1.0}} | {{2025-09-01}} | First issue | CTO |
