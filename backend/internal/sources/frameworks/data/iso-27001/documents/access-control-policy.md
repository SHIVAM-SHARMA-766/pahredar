---
slug: access-control-policy
title: Access Control Policy
kind: policy
mandatory: false
clauses: []
controls: ["A.5.15", "A.5.16", "A.5.17", "A.5.18", "A.8.2", "A.8.3", "A.8.5"]
owner: ISMS Manager
approver: CEO
review: Annually, and when systems, organisation structure or the threat picture change (e.g. a new cloud account, an acquisition, an identity-related incident)
purpose: Sets the rules for who may access Example Co's information, systems and premises, on what basis, how identities and authentication secrets are managed, and how access is granted, reviewed and removed — so that every entitlement can be justified against a role and a business need.
audience: All staff and contractors; system owners and approvers; IT/SRE who implement access; auditors and customers asking how access is controlled
tips:
  - Name your real systems and roles; the auditor will compare each sentence with live configuration, so do not promise what you do not enforce.
  - Keep the role matrix as an annex or a linked page with its own version — it changes more often than the policy.
  - State concrete numbers (password length, review frequency, leaver target in hours) so compliance can be measured.
  - Align password rules with current guidance (length, breached-password screening, no forced rotation) and say so explicitly; auditors still trained on old rules may ask why.
  - Keep procedures (how to request, how to run a review) in the User Access Procedure (ISMS-DOC-27) so this policy stays short and stable.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Do not adopt a rule you cannot enforce technically — an auditor will test each one.

# Access Control Policy

| | |
|---|---|
| Document ID | ISMS-DOC-26 |
| Version | {{1.2}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-02-10}} |
| Classification | Internal |
| Next review | {{2027-02-10}} |
| Related | Information Security Policy (ISMS-DOC-03), User Access Procedure (ISMS-DOC-27), Information Classification Policy (ISMS-DOC-24), Acceptable Use Policy (ISMS-DOC-23), Roles and Responsibilities (ISMS-DOC-04) |

## 1. Purpose
This policy defines how Example Co decides who may access its information and systems, how identities and authentication secrets are managed, and how access is granted, changed, reviewed and removed. It applies the principle that access is a privilege granted for a business need, not a default.

## 2. Scope
- **People:** all employees, contractors, interns, consultants and supplier staff who access Example Co information or systems.
- **Non-human identities:** service accounts, CI/CD identities, API users, bots and integrations.
- **Systems:** everything in the ISMS scope (ISMS-DOC-01), in particular:

| System | Purpose | System owner (approves access) |
|---|---|---|
| Google Workspace (identity provider, mail, Drive) | Identity source of truth, collaboration | {{CTO}} |
| OCI tenancy `example-prod` (ap-mumbai-1) | Production and staging for ExampleCloud | {{SRE lead}} |
| AWS account 1111-2222-3333 (ap-south-1) | Encrypted backups and DR | {{SRE lead}} |
| GitHub org `example-co` + Actions | Source code, CI/CD | {{CTO}} |
| Production database | Customer data | {{SRE lead}} |
| ExampleCloud admin/support console | Customer tenant support | {{Support lead}} |
| Jira / Confluence | Tickets, documentation, ISMS records | {{ISMS Manager}} |
| PagerDuty | On-call and incident alerting | {{SRE lead}} |
| Password manager | Shared credentials, personal vaults | {{ISMS Manager}} |
| MDM | Laptop management | {{CTO}} |
| Accounting / payroll tools | Finance and HR data | {{Finance head}} / {{HR manager}} |

- **Physical access:** office access is governed by the Physical Security Policy; this policy sets only the principle that physical access follows the same grant/review/remove rules.

## 3. Principles
1. **Deny by default.** Nobody has access to anything unless it is granted through a role in the role matrix (Annex A) or an approved, recorded, time-limited exception.
2. **Least privilege.** Grant the lowest permission level that allows the job to be done; read before write, write before admin.
3. **Need-to-know and need-to-use.** Access to information depends on its classification (ISMS-DOC-24): *Restricted* (customer personal data, secrets) needs a named business need; *Confidential* needs role membership; *Internal* is available to all staff; *Public* to anyone.
4. **Role-based access.** Access is granted to groups that represent roles, never directly to individuals where the system supports groups.
5. **Separate privileged identities.** Administrative work is done with a separate admin identity, never with the everyday account used for email and browsing.
6. **Time-bound elevation.** Write access to production is granted just in time for a task or an on-call shift, not as standing access, except for the SRE role.
7. **Segregation of duties.** Conflicting duties are split (section 8).
8. **One front door.** All systems that support it use single sign-on from Google Workspace; local accounts are disabled except documented break-glass accounts.
9. **Accountability.** Every identity belongs to one person or, for non-human identities, has one named human owner.
10. **Verify, then trust a little.** Access to admin consoles requires a managed device and phishing-resistant MFA.

## 4. Roles and responsibilities

| Role | Responsibility |
|---|---|
| CEO | Approves this policy; approves exceptions involving tenancy-wide or break-glass access |
| ISMS Manager | Owns this policy and the role matrix; runs access reviews; keeps the exceptions register |
| System owners (section 2 table) | Approve access to their system; perform their part of each access review |
| Line managers | Request access for their staff; confirm movers and leavers; review their team's access |
| HR manager | Triggers joiner, mover and leaver events with accurate dates |
| CTO / SRE lead (implementers) | Provision and remove access exactly as approved; maintain SSO, SCIM and IAM configuration as code |
| All users | Use only the access granted; protect credentials; report suspected misuse or compromise immediately |

## 5. Identity management
5.1 Each person has exactly one standard identity `firstname.lastname@example.co` and, if their role requires administration, one admin identity `admin-firstname@example.co`. Identifiers are never reassigned to another person.

5.2 Google Workspace is the **source of truth** for identities. Downstream systems use SSO and, where available, SCIM provisioning. An account that exists in a downstream system without a matching active Workspace identity is an orphan and is removed.

5.3 Identities are created only from an HR joiner record (or a contractor engagement approved by the hiring manager and HR) and are disabled from an HR leaver record. Contractor identities carry an end date and sit in the `/Contractors` organisational unit.

5.4 **Shared and generic accounts** are prohibited for interactive use except where technically unavoidable. Each allowed shared account is listed in the shared-account register with owner, justification, where its credential is vaulted and how use is monitored. Break-glass accounts are used only for emergencies or scheduled tests, and each use is recorded.

5.5 **Non-human identities** are named `svc-<system>-<purpose>`, have a named human owner, a documented purpose and scope, no interactive login, and are listed in the asset inventory. Workload identity (GitHub OIDC to AWS, OCI instance or resource principals) is preferred over stored secrets. When an owner leaves, ownership is transferred in the leaver ticket.

## 6. Authentication information
6.1 **Multi-factor authentication** is mandatory for every system that supports it. SMS is not an accepted factor.

6.2 **Passwords and passphrases** (aligned with NIST SP 800-63B principles):

| Rule | Standard identity | Admin identity |
|---|---|---|
| Minimum length | 12 characters | 16 characters |
| Maximum length accepted | at least 64 | at least 64 |
| Composition rules | none forced; passphrases encouraged | none forced |
| Breached / common password screening | required where the system supports it; password manager health reports reviewed quarterly | required |
| Periodic forced change | no — change only on suspected compromise | no |
| Reuse on other sites | prohibited | prohibited |
| Storage | company password manager only | password manager; never on paper outside the break-glass safe |

6.3 **Phishing-resistant MFA** (FIDO2 security key or passkey) is mandatory for admin identities, all engineers and SREs, the Finance head and anyone with access to Restricted data in bulk. Each such user holds two registered keys.

6.4 **First-time credentials** are random, unique, valid for at most 48 hours, must be changed at first sign-in, and are delivered over a channel separate from the username. Security keys are handed over in person or activated only after a video verification.

6.5 **Resets and MFA re-enrolment** require identity verification by video call against the HR photo and confirmation from the line manager over a separate channel. Resets of admin identities need a second admin's approval.

6.6 **Machine secrets** (API keys, SSH keys, database passwords, tokens) are stored only in OCI Vault, GitHub encrypted environment secrets or the password manager's engineering vault — never in source code, tickets, chat, email or wiki pages. Secret scanning with push protection is enabled on all repositories. Static secrets are rotated at least every 90 days (180 days for low-risk third-party tokens) and immediately on suspected exposure.

6.7 Vendor default credentials are changed before any system goes live.

## 7. Privileged access
7.1 Privileged roles and their maximum holders:

| Privilege | Maximum holders | Current holders (role) |
|---|---|---|
| Google Workspace Super Admin | 3 | {{CTO admin}}, {{SRE lead admin}}, break-glass |
| OCI Administrators (tenancy) | 3 | break-glass, {{2 SRE admins}} |
| AWS root / break-glass role | sealed | {{CTO}} (custodian) |
| GitHub org owner | 3 | {{CTO}}, {{SRE lead}}, break-glass |
| Production DB admin | JIT only | via ticket, 4-hour grant |

7.2 Wildcard grants are prohibited outside the Administrators/break-glass roles — including OCI statements of the form `manage all-resources in tenancy` and AWS policies allowing `"Action": "*"` on `"Resource": "*"`.

7.3 Privileged access is reviewed **quarterly**; all privileged actions are logged and logs are retained at least 365 days (and never less than 180 days in India, per CERT-In directions).

## 8. Segregation of duties

| Rule | Enforced by |
|---|---|
| Nobody merges their own change to a protected branch | GitHub branch protection, 1 approving review, CODEOWNERS, admins included |
| Production deploys only through the pipeline | Only `svc-oci-ci-deploy` can update production instances outside JIT |
| Log administrators cannot delete log archives | Locked retention rule on the audit-archive bucket |
| Access approver is not the beneficiary | Jira workflow validator |
| Vendor creation and payment approval are split | Accounting tool roles (Finance head vs CEO) |

Where a small team makes a split impossible, the ISMS Manager records a compensating control (e.g. after-the-fact review of the log) in the exceptions register.

## 9. Granting, changing and removing access
9.1 Access is requested through the Jira *Access request* workflow and approved by the system owner before it is implemented. Grants inside the role matrix need system-owner approval; grants outside it are exceptions (section 11).

9.2 When a person changes role, access for the new role is granted and access no longer needed is removed **on the same day**; the line manager confirms after 30 days that nothing from the old role remains.

9.3 On leaving, **all access is removed within 24 hours of the last working moment**, and **within 1 hour** for dismissals or where misconduct is suspected. Shared credentials the person knew are rotated within 5 working days. The leaver checklist in ISMS-DOC-27 is mandatory.

9.4 Temporary access is granted with an expiry date and removed automatically or tracked to removal.

## 10. Access reviews

| Scope | Frequency | Reviewer |
|---|---|---|
| Privileged and production access (Workspace admins, OCI, AWS, GitHub owners and production-repo write, prod DB, PagerDuty admins, service accounts) | Quarterly | System owners, coordinated by ISMS Manager |
| All other in-scope systems | Semi-annually | System owners and line managers |
| Shared-account and exceptions registers | Quarterly | ISMS Manager |
| This policy and the role matrix | Annually | ISMS Manager, approved by CEO |

Reviews are based on dated exports from the systems, joined with the HR roster. Each entitlement is marked keep, change or remove; removals are completed within 5 working days and verified by a new export.

## 11. Exceptions
Any access outside this policy or the role matrix needs a recorded exception: requester, reason, compensating control, approver (system owner; CEO for privileged or tenancy-wide access), expiry of at most 90 days. Exceptions are reviewed quarterly and expire automatically.

## 12. Remote and third-party access
- Remote access to company systems is through SSO-protected web consoles or OCI Bastion sessions; no inbound SSH or RDP from the internet to production.
- Supplier staff receive named identities, never shared accounts, with an end date matching the contract, and are covered by the same reviews.

## 13. Compliance and monitoring
Compliance is measured by the indicators in the Security Metrics (ISMS-DOC-14): leaver removal within target, review completion on time, number of orphan accounts found, 2SV enrolment, secret-scanning alerts closed within 24 hours. Breaches of this policy are handled under the disciplinary process.

## Annex A — Role matrix (summary; full version {{Confluence link}})

| Role \ System | Workspace | GitHub | OCI | AWS | Prod DB | Jira/Confluence | PagerDuty |
|---|---|---|---|---|---|---|---|
| Engineer | User | Write (team repos) | Staging manage; prod none | None | None | User | Responder |
| SRE | User | Maintain (infra) | Prod compartment manage | BackupOperator | Read; JIT write | User | Manager |
| SRE lead | User + admin identity | Maintain (all) | Prod + network | BackupAdmin | JIT admin | User | Admin |
| Support agent | User | None | None | None | None (support console, own tickets) | User (SUP) | Observer |
| Support lead | User | None | None | None | Support console supervisor | Admin (SUP) | Observer |
| Finance head | User | None | Cost reports | Billing read | None | User | None |
| HR manager | User | None | None | None | None | User | None |
| ISMS Manager | User + audit | Read (security) | Inspect all + audit events | SecurityAudit | None | Admin (ISMS) | Observer |
| Contractor (staging) | User (/Contractors, end date) | Write (named repo) | Staging read | None | None | User (project) | None |

## Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.2}} | {{2026-02-10}} | Security keys mandatory for engineers; admin identities separated; leaver target 24 h / 1 h for dismissals | CEO |
| {{1.1}} | {{2025-08-18}} | Added non-human identity rules and AWS DR account | CEO |
| {{1.0}} | {{2025-01-15}} | First issue | CEO |
