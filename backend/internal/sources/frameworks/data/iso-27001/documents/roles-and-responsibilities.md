---
slug: roles-and-responsibilities
title: ISMS Roles, Responsibilities and Authorities
kind: record
mandatory: false
clauses: ["5.1", "5.3", "4.4", "7.2", "9.3"]
controls: ["A.5.2", "A.5.3", "A.5.4", "A.6.2"]
owner: ISMS Manager
approver: CEO
review: Annually at the management review, and whenever a role holder changes or the organisation is restructured
purpose: Defines the roles relevant to information security at Example Co, their responsibilities and authorities, who holds them, how ISMS processes are divided (RACI) and how conflicting duties are separated or compensated.
audience: All staff with ISMS roles, managers, HR, the certification body
tips:
  - Use role titles in the body and keep the role-to-person mapping in one small table so staff changes do not force a rewrite.
  - Every row in the RACI needs exactly one A — two accountable roles means nobody is.
  - Write authorities as things the role can actually do ("may require evidence within 5 working days"), not vague phrases like "oversees security".
  - In a small team you cannot separate every duty - record the conflict and the compensating control instead of pretending it does not exist.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own.

# ISMS Roles, Responsibilities and Authorities

| | |
|---|---|
| Document ID | ISMS-DOC-04 |
| Version | {{1.3}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-03-18}} |
| Classification | Internal |
| Next review | {{2027-01-22}} (management review) |

## 1. Purpose

This document records how top management has assigned responsibility and authority for information security at Example Co, as required by ISO/IEC 27001:2022 clause 5.3 and Annex A controls A.5.2 (roles and responsibilities) and A.5.3 (segregation of duties). It answers three questions for every ISMS activity: who does it, who is accountable, and what are they allowed to decide.

## 2. Scope

All roles inside the ISMS scope (ISMS-DOC-01): employees, contractors and interns of Example Co Pvt Ltd, and the external internal auditor while engaged.

## 3. ISMS roles

### 3.1 Top management — CEO (with the leadership team: CTO, Finance head)

**Responsibilities**
- Accountable for the ISMS achieving its intended outcomes.
- Approves the Information Security Policy (ISMS-DOC-03), the scope, security objectives and the ISMS budget.
- Chairs the management review at least twice a year and makes the decisions recorded there.
- Communicates the importance of information security to all staff at least once a year.
- Accepts residual risks rated **High** and approves High-risk policy exceptions.

**Authorities**
- Final decision on security priorities, spend and risk acceptance.
- May suspend any activity, product release or supplier relationship on security grounds.

### 3.2 ISMS Manager

Appointed by the CEO on {{2025-09-22}} (leadership minute {{LM-2025-09}} item 2); {{60%}} of working time allocated; reports directly to the CEO. Deputy: CTO.

**Responsibilities**
- Ensures the ISMS conforms to ISO/IEC 27001 and to Example Co's own requirements.
- Reports ISMS performance to the CEO monthly (one-page report) and formally at each management review.
- Maintains the ISMS documents: policy set, context register, risk methodology, risk register, SoA, risk treatment plan, objectives.
- Runs the annual risk assessment with risk owners and tracks treatment actions.
- Plans the internal audit programme and coordinates the external auditor; manages the certification body relationship.
- Runs the corrective action process and the improvement log.
- Coordinates awareness and policy acknowledgement with HR.

**Authorities**
- May request information and evidence from any team, which must be provided within 5 working days.
- May raise nonconformities and require a corrective action plan within 10 working days.
- May escalate any overdue High-risk action directly to the CEO without going through line management.
- May recommend halting a production change that introduces an unaccepted High risk; the CTO decides within 24 hours, or the CEO if the CTO is unavailable.
- Approves Low and Medium risk exceptions jointly with the risk owner.

### 3.3 CTO

**Responsibilities**: owner of technology risks and the security architecture of ExampleCloud; owns Access Control, Cryptography and Remote Working policies; approves privileged access to OCI and AWS; deputy for the ISMS Manager.
**Authorities**: approves architecture and technology choices for security; decides on halted changes (see 3.2); approves supplier onboarding for technical services.

### 3.4 Head of Engineering

**Responsibilities**: secure development lifecycle, code review rules, change management, dependency and SBOM management, GitHub organisation administration, quarterly GitHub access review; risk owner for application risks.
**Authorities**: approves access to engineering systems; may block merges that fail security checks.

### 3.5 SRE lead

**Responsibilities**: production operations in OCI and AWS, monitoring and alerting, logging with 180-day retention, backups and restore tests, quarterly production access review, incident commander for P1/P2 incidents, CERT-In report preparation.
**Authorities**: may take containment action on production (isolate hosts, revoke keys, block traffic) during an incident without prior approval, informing the CTO immediately.

### 3.6 HR manager

**Responsibilities**: background verification before joining, security clauses in employment and contractor terms, joiner/mover/leaver process (accounts removed within 24 hours of exit), policy acknowledgement tracking, disciplinary process, competence records.
**Authorities**: may withhold system access until screening and acknowledgement are complete.

### 3.7 Support lead

**Responsibilities**: secure handling of customer data in support tools, access reviews for support tools, first-line reporting of customer-reported incidents.

### 3.8 Finance head

**Responsibilities**: contract register and security clauses with the ISMS Manager, cyber insurance, ISMS budget tracking, approval of supplier payments.

### 3.9 Risk owners and asset owners

**Risk owners** (assigned per risk in the risk register, always a role): decide on treatment, approve treatment plans, accept Low/Medium residual risk for their risks.
**Asset owners** (assigned in the asset inventory): classify their assets, approve access, confirm the inventory entry at least every 90 days.

### 3.10 Internal auditor

An independent external consultant ({{Example Audit Services}}) engaged annually. Must not audit work they have done or advised on. Reports findings to the ISMS Manager and the CEO.

### 3.11 All employees, contractors and interns

Follow the Information Security Policy and topic-specific policies; complete awareness training; protect information they handle; report incidents, weaknesses and suspicious events in `#security` immediately.

## 4. Current role holders

| Role | Current holder (role title) | Deputy | Since |
|---|---|---|---|
| Top management | CEO | CTO | {{2019-04-01}} |
| ISMS Manager | {{Senior Security Engineer}} | CTO | {{2025-10-01}} |
| Incident commander | SRE lead | Head of Engineering | {{2026-03-15}} |
| Data protection contact (DPDP) | ISMS Manager | HR manager | {{2025-10-01}} |
| Internal auditor | {{Example Audit Services}} (external) | — | {{2026-01-05}} |
| Policy acknowledgement and screening | HR manager | Finance head | {{2024-06-01}} |

Role holders confirm acceptance of their role in writing (Confluence comment or signed form) when assigned.

## 5. RACI for ISMS processes

R = does the work · A = accountable (exactly one) · C = consulted · I = informed

| ISMS process | CEO | CTO | ISMS Mgr | Head Eng | SRE lead | HR mgr | Support lead | Finance head | Risk owner |
|---|---|---|---|---|---|---|---|---|---|
| Context and interested parties (4.1, 4.2) | A | C | R | C | I | C | C | C | I |
| Scope (4.3) | A | C | R | I | I | I | I | I | I |
| Information security policy (5.2) | A | C | R | I | I | I | I | I | I |
| Risk assessment (6.1.2) | I | C | A | C | C | C | C | C | R |
| Risk treatment and SoA (6.1.3) | I | C | A | C | C | I | I | I | R |
| Residual risk acceptance — High | A | C | R | I | I | I | I | I | R |
| Security objectives (6.2) | A | C | R | C | C | C | C | C | I |
| Resources and budget (7.1) | A | C | R | I | I | I | I | C | I |
| Competence and awareness (7.2, 7.3) | I | I | A | C | C | R | C | I | I |
| Document control (7.5) | I | I | A/R | C | C | C | I | I | I |
| Change management (8.1, A.8.32) | I | A | C | R | R | I | I | I | I |
| Production access review (A.5.18) | I | A | C | R | R | I | I | I | I |
| Joiner / mover / leaver (A.5.16, A.6.5) | I | I | C | C | R | A/R | C | I | I |
| Incident response (A.5.24–A.5.26) | I | A | C | R | R | I | C | I | I |
| CERT-In / DPDP notification | A | C | R | I | C | I | I | I | I |
| Supplier security (A.5.19–A.5.22) | I | C | A | C | C | I | I | R | I |
| Backup and DR test (A.8.13, A.5.30) | I | A | I | C | R | I | I | I | I |
| Monitoring and metrics (9.1) | I | C | A/R | C | R | I | I | I | I |
| Internal audit (9.2) | I | I | A | C | C | C | C | C | C |
| Management review (9.3) | A/R | R | R | C | I | I | I | C | I |
| Corrective action (10.2) | I | C | A | R | R | R | R | I | C |

## 6. Delegation of authority for security decisions

| Decision | Low | Medium | High | Critical |
|---|---|---|---|---|
| Accept residual risk | Risk owner | Risk owner + ISMS Manager | CEO | CEO, reported to the board |
| Approve policy exception (max 6 months) | ISMS Manager | ISMS Manager + risk owner | CEO | Not permitted |
| Unplanned security spend | Head of function up to {{₹50,000}} | CTO up to {{₹2,00,000}} | CEO | CEO |
| Halt a production change | SRE lead / Head Eng | CTO | CTO or CEO | Any of the above immediately |

Risk levels follow the risk methodology (ISMS-DOC-05).

## 7. Segregation of duties

| Conflicting duties | Separated? | How / compensating control | Checked |
|---|---|---|---|
| Write code vs approve merge to `main` | Yes | GitHub branch protection: 1 approving review from someone other than the author; CODEOWNERS for infra | Quarterly by Head of Engineering |
| Deploy to production vs approve the change | Yes | Deploys only via GitHub Actions after approved PR; no direct console changes | Monthly sample by ISMS Manager |
| OCI tenancy administration vs review of OCI admin access | No (SRE lead does both) | CTO reviews the quarterly OCI IAM export and OCI Audit log of admin actions | Quarterly |
| Create user accounts vs review user access | Partly | HR triggers, SRE lead creates; ISMS Manager reconciles HR list to Google Workspace monthly | Monthly |
| Raise vs approve supplier payments | Yes | Finance head approves; requester cannot approve | Per payment |
| Operate ISMS vs audit ISMS | Yes | External internal auditor; ISMS Manager never audits own processes | Annual |
| Incident commander vs post-incident review | Partly | Postmortem facilitated by someone not on the incident; reviewed by CTO | Per P1/P2 incident |

## 8. Communication of roles

- This document is published on Confluence under "ISMS → Governance" and linked from the onboarding checklist.
- Each role holder is briefed individually (30 minutes) on assignment and confirms acceptance in writing.
- Security responsibilities are included in job descriptions for the CTO, ISMS Manager, Head of Engineering, SRE lead, HR manager, Support lead and Finance head, and reviewed in annual performance reviews.
- Changes to role holders are announced in Slack `#general` and this document is updated within 5 working days.

## 9. Review

The ISMS Manager reviews this document at least yearly before the management review and whenever a role holder leaves or changes role, a team is restructured, or an audit finds a responsibility gap. The CEO approves each version.

## 10. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.3}} | {{2026-03-18}} | New SRE lead; incident commander deputy changed | CEO |
| {{1.2}} | {{2026-01-22}} | Added delegation of authority table and SoD checks | CEO |
| {{1.1}} | {{2025-10-01}} | ISMS Manager appointed; RACI extended to 21 processes | CEO |
| {{1.0}} | {{2025-01-10}} | First issue | CEO |
