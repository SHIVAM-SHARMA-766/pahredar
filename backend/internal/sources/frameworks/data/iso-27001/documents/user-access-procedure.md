---
slug: user-access-procedure
title: User Access Management Procedure (Joiner, Mover, Leaver and Access Review)
kind: procedure
mandatory: false
clauses: []
controls: ["A.5.16", "A.5.17", "A.5.18", "A.5.15", "A.6.1", "A.6.5", "A.8.2"]
owner: ISMS Manager
approver: CTO
review: Annually, after any access-related incident or audit finding, and when a system is added to or removed from scope
purpose: Describes step by step how identities and access rights are created, changed, reviewed and removed at Example Co — who triggers each step, who approves, who implements, the time targets and the records kept — so that the Access Control Policy is applied the same way every time.
audience: HR manager, line managers, system owners, CTO and SRE team (implementers), ISMS Manager, auditors
tips:
  - Make the leaver checklist list every in-scope system by name, including the ones not on SSO — that is where orphans come from.
  - Measure the leaver target from the actual last working moment, not from when HR files the paperwork.
  - Send each reviewer only their own system's list with anomalies highlighted; whole-company spreadsheets get rubber-stamped.
  - Keep raw exports with each review; auditors re-perform from system output, not from typed lists.
  - Feed every systematic review finding into the corrective action register with a root cause.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Time targets shown are Example Co's; set yours in the Access Control Policy and keep both documents consistent.

# User Access Management Procedure

| | |
|---|---|
| Document ID | ISMS-DOC-27 |
| Version | {{1.3}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-04-02}} |
| Classification | Internal |
| Next review | {{2027-04-02}} |
| Implements | Access Control Policy (ISMS-DOC-26) §5, §6, §9, §10 |

## 1. Purpose
To make sure that every identity belongs to a real person or an owned service, that access matches the role matrix, that changes happen promptly when people join, move or leave, and that access is checked regularly by the people who own the systems.

## 2. Scope
All in-scope systems listed in ISMS-DOC-26 §2 (Google Workspace, OCI `example-prod`, AWS 1111-2222-3333, GitHub `example-co`, production database, ExampleCloud support console, Jira/Confluence, PagerDuty, password manager, MDM, accounting/payroll), all employees, contractors and supplier staff, and all non-human identities.

## 3. Roles

| Role | Does |
|---|---|
| HR manager | Raises joiner/mover/leaver (JML) tickets with correct dates; confirms the HR roster for reviews |
| Line manager | Requests role access; confirms movers; answers the 30-day mover check |
| System owner | Approves access to their system; reviews their system's entitlements |
| Implementer (CTO / SRE team) | Creates, changes, suspends identities and group memberships exactly as approved; records completion |
| ISMS Manager | Runs the review cycle, keeps registers, measures targets, raises corrective actions |

## 4. Service levels

| Event | Target | Measured from → to |
|---|---|---|
| Joiner ready | Accounts ready by 09:00 on start date; ticket raised ≥ 3 working days before | HR ticket → all role groups active |
| Access request (inside role matrix) | 1 working day | System-owner approval → implemented |
| Access request (exception) | 2 working days | Request → decision |
| Mover | Same working day for removal of old-role access | Effective date → old groups removed |
| Leaver (normal) | ≤ 24 hours | Last working moment → every system removed |
| Leaver (dismissal / suspected misconduct) | ≤ 1 hour, ideally before the person is told | Decision time → Workspace suspended and sessions revoked |
| Shared credential rotation after leaver | ≤ 5 working days | Last day → rotation recorded |
| Review removals | ≤ 5 working days | Owner decision → removed and verified |
| Temporary / JIT access | Removed at expiry (automatic) | Expiry time → removed |

## 5. Joiner procedure

| Step | Who | What | Record |
|---|---|---|---|
| J1 | HR manager | Raise Jira `JML-Joiner` ticket: name, role (from the role matrix), department, line manager, start date, employment type, contract end date (contractors), personal mobile number for credential delivery | JML ticket |
| J2 | Line manager | Confirm role; list any access beyond the role row (each becomes an access request/exception) | Ticket comment |
| J3 | Implementer | One working day before start: create Workspace user `firstname.lastname@example.co` in OU `/Staff/<Dept>` (or `/Contractors` with expiry); add to role groups only | Workspace audit log CREATE_USER |
| J4 | Implementer | Set random 20-character temporary password, change at next sign-in, valid 48 h; send password by SMS to personal number; send username to manager | Ticket checklist |
| J5 | System (SCIM/SSO) | GitHub, Jira, PagerDuty and AWS Identity Center accounts created from group membership; OCI access via SSO group | SCIM logs |
| J6 | Implementer | Day 1: in person (or video), new hire sets passphrase, enrols 2SV; engineers and admins register two FIDO2 keys; MDM enrols laptop; password manager invite accepted | Ticket checklist; 2SV report |
| J7 | New hire | Acknowledge Acceptable Use Policy and Access Control Policy | HR acknowledgement record |
| J8 | Implementer | Close ticket only when J3–J7 are complete | Resolved timestamp |

Joiner rules: no identity without a ticket; no access beyond the role row without a separate approved request; contractors always get an end date.

## 6. Access request procedure (inside or outside the role matrix)
1. Requester (line manager or the person) raises Jira `Access request`: beneficiary, system, role/permission, reason, duration (permanent or end date).
2. Jira assigns the **system owner** as approver from the role matrix. The validator blocks approval by the beneficiary.
3. System owner checks the request against the role matrix:
   - inside the matrix → approve;
   - outside → approve only as an **exception** (record in the exceptions register with compensating control and expiry ≤ 90 days; tenancy-wide or break-glass access also needs CEO approval);
   - otherwise reject with a reason.
4. Implementer adds the beneficiary to the relevant group (never a direct per-user grant), sets an expiry job for temporary access, and pastes the ticket ID into the group change note.
5. Implementer resolves the ticket with the time of the change.

**Just-in-time production access:** engineers request `prod-operator` for a stated task; the SRE lead (or on-call SRE lead delegate) approves; membership is added for 4 hours and removed automatically by the scheduled job; PagerDuty incidents may justify retroactive approval within 24 hours.

## 7. Mover procedure

| Step | Who | What |
|---|---|---|
| M1 | Line manager (new) | Raise `JML-Mover` ticket with old role, new role, effective date |
| M2 | System owners | Approve new-role groups |
| M3 | Implementer | On the effective date: add new-role groups **and remove every old-role group not in the new role row**; transfer ownership of service accounts and shared vault items if needed |
| M4 | Implementer | Attach a before/after group list to the ticket |
| M5 | Line manager | 30 days later: confirm nothing from the old role remains (Jira reminder sub-task) |

## 8. Leaver procedure
HR raises a `JML-Leaver` ticket as soon as the resignation is accepted or the termination decided, with the exact last working date and time. For dismissals HR calls the CTO directly and the ticket is raised afterwards with the decision time.

### 8.1 Leaver checklist (attached to every JML-Leaver ticket)

| # | Item | System / owner | Done at |
|---|---|---|---|
| 1 | Suspend Workspace user; sign out all sessions; reset sign-in cookies; revoke OAuth tokens and app passwords | Workspace / Implementer | |
| 2 | Confirm SCIM removed GitHub org membership; also remove any personal GitHub account linked to the person; revoke their PATs/SSH keys authorised for the org | GitHub / CTO | |
| 3 | Remove from OCI groups; delete any OCI API keys, auth tokens and customer secret keys on their user | OCI / SRE lead | |
| 4 | Remove Identity Center assignments; confirm no IAM user or access key exists for them | AWS / SRE lead | |
| 5 | Remove PagerDuty user and reassign schedules and escalation policies | PagerDuty / SRE lead | |
| 6 | Remove Jira/Confluence access (SCIM) and reassign open tickets | Jira / ISMS Manager | |
| 7 | Remove ExampleCloud support-console and production DB accounts | Support lead / SRE lead | |
| 8 | Remove from password manager; list shared vault items they could see; rotate those credentials (≤ 5 working days) | Password manager / ISMS Manager | |
| 9 | Transfer ownership of service accounts, scheduled jobs, Drive files, GitHub repos they own | Each system owner | |
| 10 | Disable office access card; collect keys | Office / HR manager | |
| 11 | Collect laptop and security keys; MDM lock then wipe after data handover; remove keys from the account | MDM / CTO | |
| 12 | Remove from external tools not on SSO ({{list them}}) and from customer-provided accounts | Line manager | |
| 13 | Transfer mailbox to manager; set auto-reply; schedule account deletion after 90 days; identifier never reused | Workspace / Implementer | |
| 14 | Confidentiality reminder and exit acknowledgement | HR manager | |
| 15 | ISMS Manager verifies against fresh exports of Workspace, GitHub, OCI, AWS, PagerDuty that no account remains | ISMS Manager | |

### 8.2 Completed sample

```
JML-249  Leaver — Support agent S-07 · last working moment 2026-04-10 18:00 IST · normal resignation
 1 Workspace suspended, sessions reset, tokens revoked .......... 2026-04-10 18:06  CTO
 2 GitHub — no account (role has none) ............................ n/a
 3 OCI — no access (role has none) ................................ n/a
 4 AWS — no access ................................................ n/a
 5 PagerDuty observer removed ..................................... 2026-04-10 18:10  SRE-2
 6 Jira SUP access removed via SCIM; 4 open tickets reassigned ...... 2026-04-10 18:12  Support lead
 7 Support console account disabled ............................... 2026-04-10 18:08  Support lead
 8 Password manager removed; vault "Support-vendors" 3 items rotated 2026-04-14 11:30  ISMS Manager
 9 Drive files transferred to Support lead ........................ 2026-04-11 10:02  CTO
10 Badge disabled ................................................. 2026-04-10 18:01  HR manager
11 Laptop + key returned; MDM wipe ................................ 2026-04-11 09:40  CTO
12 {{Vendor}} portal named login removed ............................. 2026-04-10 18:20  Support lead
13 Mailbox → Support lead; deletion scheduled 2026-07-09 ............ 2026-04-10 18:07  CTO
14 Exit acknowledgement signed .................................... 2026-04-10 16:30  HR manager
15 Verification exports clean ..................................... 2026-04-11 10:15  ISMS Manager
Result: all access removed 20 minutes after last working moment — target met.
```

## 9. Non-human identity procedure
1. Request via `Access request` with type *Service account*: system, purpose, scope, owner, credential type, review date.
2. System owner approves; prefer workload identity (OIDC, instance/resource principals) over stored secrets.
3. Implementer creates `svc-<system>-<purpose>` with no interactive login, stores any secret in OCI Vault or GitHub environment secrets, records it in the asset inventory with rotation date.
4. Reviewed in every quarterly access review; disabled if the owner cannot explain its current use.

## 10. Credential issue and reset
- First-time credentials: see Joiner J4/J6.
- Lost key / forgotten password / MFA reset: raise SEC ticket from a verified session (colleague or manager). Implementer verifies identity by video against the HR photo **and** confirms with the line manager by phone. Revoke the lost factor first, then issue backup codes or a temporary password (48 h). Resets of admin identities need a second admin's approval recorded on the ticket.
- Never reset on the basis of an email, chat message or phone call alone.

## 11. Access review procedure

### 11.1 Schedule

| Review | Systems | Frequency | Window |
|---|---|---|---|
| Privileged & production | Workspace admins, OCI groups, AWS IAM + Identity Center, GitHub owners/teams with production-repo write, prod DB users, PagerDuty admins, service accounts | Quarterly | Weeks 1–3 of Jan, Apr, Jul, Oct |
| General | Jira/Confluence, password manager vaults, support console, MDM, accounting, payroll, other SaaS | Semi-annual | Weeks 1–4 of Apr and Oct |
| Registers | Shared accounts, exceptions | Quarterly | With privileged review |

### 11.2 Steps
1. **Prepare (ISMS Manager, day 1–3):** export from each system (commands below), join with the HR roster and role matrix, and flag anomalies — not on HR roster, role mismatch, admin, dormant > 45 days, outside collaborator, service account without current owner, exception expired.
2. **Review (system owners, day 4–10):** for each line choose *Keep*, *Change* or *Remove*; anomalies need a comment. Sign and date.
3. **Act (implementers, ≤ 5 working days):** open a ticket per change/removal and execute.
4. **Verify (ISMS Manager):** re-export and confirm every decision is reflected; close the review record.
5. **Learn:** if the same type of finding recurs or indicates a broken step (e.g. mover not removing old groups), raise a corrective action with root cause and update this procedure.
6. **Report:** results go to the security metrics and the next management review.

### 11.3 Export commands

```bash
# Google Workspace
gam print users fields primaryemail,suspended,orgunitpath,isadmin,lastlogintime > ws-users.csv
gam print admins > ws-admins.csv
gam print groups members > ws-groups-members.csv
# GitHub
gh api orgs/example-co/members --paginate --jq '.[].login' > gh-members.txt
gh api "orgs/example-co/members?role=admin" --paginate --jq '.[].login' > gh-owners.txt
gh api orgs/example-co/outside_collaborators --paginate --jq '.[].login' > gh-outside.txt
# OCI
for g in $(oci iam group list --all --query 'data[].id' --raw-output | jq -r '.[]'); do
  n=$(oci iam group get --group-id "$g" --query 'data.name' --raw-output)
  oci iam group list-users --group-id "$g" --all --query 'data[].name' --raw-output | jq -r ".[] | \"$n,\(.)\""
done > oci-groups.csv
# AWS
aws iam generate-credential-report >/dev/null; sleep 5
aws iam get-credential-report --query Content --output text | base64 -d > aws-cred.csv
```

### 11.4 Sample quarterly access review record

**Access Review AR-2026-Q1 — privileged and production access**

| Field | Value |
|---|---|
| Prepared by | {{ISMS Manager}}, {{2026-03-27}} |
| HR roster date | {{2026-03-27}} (45 staff) |
| Systems | Workspace admins, GitHub, OCI, AWS, PagerDuty, production DB |
| Entitlements reviewed | 112 |
| Reviewers | {{CTO}} (Workspace, GitHub), {{SRE lead}} (OCI, AWS, PagerDuty, DB) |

| # | System | Account / entitlement | Anomaly | Decision | Done | Ticket |
|---|---|---|---|---|---|---|
| 1 | GitHub | `e11-dev`, team engineering (write) | Leaver 2026-02-27; personal account not linked to SAML | Remove | 2026-03-28 | SEC-461 |
| 2 | PagerDuty | e11@example.co (Responder) | Leaver; PagerDuty not on SCIM yet | Remove | 2026-03-28 | SEC-462 |
| 3 | OCI | e07 in `eng-staging` and `sre` | Moved to SRE 2026-03-16; old group kept | Change: remove `eng-staging` | 2026-03-29 | SEC-463 |
| 4 | OCI | sales-s02 in `eng-staging` | Moved to Sales 2025-11 | Remove | 2026-03-28 | SEC-464 |
| 5 | AWS | IAM user `legacy-backup`, key 212 days, last used 2025-09-02 | Pre-OIDC leftover | Remove user | 2026-03-30 | SEC-465 |
| 6 | Workspace | 4 Super Admins | Policy maximum 3 | Change: Head of Eng → Groups Admin | 2026-03-28 | SEC-466 |
| 7 | GitHub | auditor-ro (outside collaborator, read) | Exception EXC-007 valid to 2026-06-30 | Keep | — | — |
| 8 | OCI | svc-oci-ci-deploy | Owner left; transferred to SRE lead in JML-236 | Keep | — | — |
| 9 | Prod DB | 3 named users + `app_rw` service user | None | Keep | — | — |

**Totals:** keep 105 · change 2 · remove 5 (4.5% of entitlements changed).

**Root cause and actions:** two findings (1, 2) came from one leaver whose PagerDuty account and personal GitHub account were outside SSO; two (3, 4) from mover tickets that only added groups. Corrective action CAR-2026-04: leaver checklist items 2 and 5 added explicitly; mover step M3 rewritten to remove old-role groups; 30-day mover check added; PagerDuty SCIM (RTP-05) prioritised; GitHub SAML SSO enforcement enabled. Risk R-005 likelihood stays 4 until SCIM is complete.

**Verification:** fresh exports on {{2026-04-01}} confirm all 7 actions. 

| Sign-off | Name / role | Date |
|---|---|---|
| Workspace, GitHub | {{CTO}} | {{2026-03-28}} |
| OCI, AWS, PagerDuty, DB | {{SRE lead}} | {{2026-03-29}} |
| Review closed | {{ISMS Manager}} | {{2026-04-01}} |

## 12. Records

| Record | Where | Retention |
|---|---|---|
| JML tickets and leaver checklists | Jira project JML | Employment period + 3 years |
| Access request and exception tickets | Jira project SEC | 3 years after closure |
| Access review workbooks, exports, sign-offs | Confluence ISMS › Access reviews (restricted) | 3 years |
| Shared-account and exceptions registers | Confluence ISMS | 3 years after closure |
| IdP and cloud audit logs | Workspace, OCI Audit → archive bucket (ap-mumbai-1) | ≥ 365 days (CERT-In minimum 180 days) |

## 13. Measures
Reported quarterly in Security Metrics (ISMS-DOC-14): leavers removed within target (target 100%), reviews completed on time (100%), orphan accounts found per review (target 0), mover 30-day checks completed, exceptions past expiry (0). Q1 {{2026}}: leaver target 2 of 3 met (67%); one review on time; 2 orphans found; 0 expired exceptions.

## Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.3}} | {{2026-04-02}} | CAR-2026-04: mover step M3 removes old groups; 30-day mover check; leaver checklist names PagerDuty and personal GitHub accounts | CTO |
| {{1.2}} | {{2026-02-10}} | Dismissal target 1 h; security keys in joiner flow | CTO |
| {{1.1}} | {{2025-08-18}} | Added non-human identity procedure | CTO |
| {{1.0}} | {{2025-01-15}} | First issue | CTO |
