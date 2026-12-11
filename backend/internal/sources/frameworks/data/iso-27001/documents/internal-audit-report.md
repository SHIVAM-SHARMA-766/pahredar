---
slug: internal-audit-report
title: Internal Audit Report
kind: report
mandatory: true
clauses: ["9.2", "10.2", "9.3"]
controls: ["A.5.15", "A.5.16", "A.5.17", "A.5.18", "A.8.2", "A.8.3", "A.8.4", "A.8.5", "A.5.35"]
owner: Lead internal auditor
approver: ISMS Manager (acceptance), CTO (distribution)
review: Issued per audit within 10 working days of the closing meeting; not revised after issue except to correct errors
purpose: Records the scope, criteria, method, samples, conclusion and graded findings of one internal ISMS audit, with objective evidence references, so that management can act and the certification body can rely on the internal audit.
audience: Auditees and process owners, ISMS Manager, CTO, top management via management review, certification body
tips:
  - Each finding needs three parts — the requirement, the evidence you saw, and the gap — plus an evidence reference another auditor could open.
  - Record the population and how you chose the sample, not just the items tested.
  - Grade consistently using the definitions in section 4; a minor that keeps recurring may become a major.
  - Positive findings matter too — they show the auditor tested and confirm what works.
  - A report with zero findings will make the external auditor doubt the audit's rigour.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Account names and evidence references are illustrative.

# Internal Audit Report — IA-2026-02 Identity and Access Management

| | |
|---|---|
| Document ID | ISMS-DOC-16 / IA-{{2026-02}} |
| Version | 1.0 (final) |
| Lead auditor | {{Finance head}} (internal auditor) |
| Audit dates | Opening {{2026-10-13}} 10:00 · fieldwork {{2026-10-13}} to {{2026-10-14}} · closing {{2026-10-14}} 16:30 |
| Report issued | {{2026-10-24}} |
| Accepted by | {{ISMS Manager}} on {{2026-10-27}} |
| Distribution | CTO, Head of Engineering, SRE lead, HR manager, ISMS Manager; summary to CEO at MR-2026-02 |
| Classification | Internal — Confidential (contains account names) |

## 1. Audit objective

To determine whether Example Co's identity and access management controls conform to ISO/IEC 27001:2022 and the Access Control Policy, and whether they are effectively implemented across the systems that hold customer data and source code, for the period {{2026-04-01}} to {{2026-09-30}}.

## 2. Scope

| Item | In scope |
|---|---|
| Controls | A.5.15 Access control, A.5.16 Identity management, A.5.17 Authentication information, A.5.18 Access rights, A.8.2 Privileged access rights, A.8.3 Information access restriction, A.8.4 Access to source code, A.8.5 Secure authentication |
| Clauses | 7.5.3 (control of the access records), 10.2 (follow-up of IA-2025-02 findings) |
| Systems | Google Workspace (identity provider), GitHub org `{{example-co}}`, OCI tenancy `{{example-prod}}` IAM, AWS account `{{1111-2222-3333}}` IAM Identity Center, Jira/Confluence |
| Locations | Remote (all fieldwork performed by screen-share and read-only exports); Pune office for interviews |
| Period covered | {{2026-04-01}} to {{2026-09-30}} |
| Out of scope | Customer-facing application user management in ExampleCloud (audited in IA-2026-07); physical access (IA-2026-05) |

## 3. Audit criteria

1. ISO/IEC 27001:2022 — the controls and clauses listed in section 2.
2. Access Control Policy ISMS-POL-05 v{{2.1}} (approved {{2026-01-15}}) — in particular: leaver access removed within 1 working day; quarterly access review of all privileged accounts; MFA mandatory for all human accounts; production access through named accounts only.
3. Joiner–Mover–Leaver Procedure ISMS-PRO-03 v{{1.4}}.
4. Customer MSA security schedule clause {{7.2}} (named-user access to customer data, reviewed quarterly).

## 4. Method and grading

**Method.** Document review of the policy and procedure; interviews; technical re-performance using read-only exports pulled by the auditor; random sampling from complete populations exported by the auditor (sampling rules from ISMS-DOC-15 section 7).

**Independence.** The lead auditor has no administrative rights on any in-scope system and no role in joiner/leaver processing. Signed independence statement in `ISMS/Audits/IA-2026-02/00_plan.pdf`. The SRE lead answered questions but did not select samples or assess results.

**Grading.**

| Grade | Meaning |
|---|---|
| Major nonconformity (MAJ) | A requirement is not addressed at all, or a failure that raises serious doubt about the ISMS achieving its outcomes, or several minors in one area pointing to a systemic breakdown |
| Minor nonconformity (MIN) | An isolated or limited failure to meet a requirement within an otherwise working process |
| Observation (OBS) | No requirement breached yet, but a weakness likely to lead to a nonconformity if not addressed |
| Opportunity for improvement (OFI) | A suggestion to improve efficiency or effectiveness; no weakness implied |

## 5. Interviews

| Role | Topics | Date |
|---|---|---|
| CTO | Policy ownership, privileged access approvals | {{2026-10-13}} |
| SRE lead | OCI/AWS IAM, break-glass, access reviews | {{2026-10-13}} |
| HR manager | Leaver notifications, HR exit tickets | {{2026-10-13}} |
| Head of Engineering | GitHub org, branch protection, source code access | {{2026-10-14}} |
| Two engineers (randomly chosen) | MFA use, password manager, how they request access | {{2026-10-14}} |

## 6. Populations and samples

| Ref | Population | Source (exported by auditor) | Size | Sample | Selection |
|---|---|---|---|---|---|
| S-1 | Joiners in period | HR system export | 9 | 5 | `shuf -n 5` seeded 2026, list in E-02 |
| S-2 | Leavers in period | HR system export | 11 | 5 → extended to 10 | Random; extended after one exception |
| S-3 | Role changes (movers) | HR system export | 4 | 4 | All (population ≤5) |
| S-4 | Privileged accounts | Workspace super admins, GitHub owners, OCI Administrators group, AWS AdministratorAccess | 11 | 11 | All |
| S-5 | Quarterly access reviews | Jira SEC tickets | 2 (Q2, Q3) | 2 | All |
| S-6 | Human Workspace accounts — MFA | GAM export {{2026-10-13}} | 45 | 45 | All (query) |

Commands used (auditor-run, read-only):

```bash
gam print users fields primaryemail,isenforcedin2sv,isadmin,suspended,lastlogintime > E-06_users.csv
gh api /orgs/{{example-co}}/members?role=admin --paginate -q '.[].login' > E-04_github_owners.txt
gh api "/orgs/{{example-co}}/audit-log?phrase=action:org.remove_member+created:2026-04-01..2026-09-30" \
  --paginate -q '.[] | [.created_at,.user] | @tsv' > E-07_github_removals.tsv
oci iam group list-users --group-id "$ADMIN_GROUP_OCID" --all --query 'data[].name' > E-04_oci_admins.json
aws identitystore list-group-memberships --identity-store-id "$IDS" --group-id "$ADMIN_GROUP" > E-04_aws_admins.json
```

## 7. Overall conclusion

The identity and access management controls **conform** to the criteria and are **largely effective**. MFA is enforced for every human account, privileged access is limited and reviewed quarterly, and joiners and movers are handled correctly. One **minor nonconformity** was raised — a late GitHub removal for a leaver — which matches red metric M-09 and indicates a dependency on a manual step. Two observations and one opportunity for improvement were noted. The previous audit's two findings were verified as closed and effective.

| Grade | Count |
|---|---|
| Major | 0 |
| Minor | 1 |
| Observation | 2 |
| OFI | 1 |
| Previous findings verified closed | 2 of 2 |

## 8. Positive findings

- P-1 — MFA enforced for 45 of 45 human Workspace accounts; both service accounts are restricted to their OU with no interactive login (E-06).
- P-2 — Privileged accounts reduced from 17 to 11 since IA-2025-02; each has a documented business reason (E-04).
- P-3 — Both quarterly access reviews completed within 10 working days of quarter end with owner sign-off in Jira (SEC-412, SEC-488; E-08).
- P-4 — All 5 sampled joiners received access only after a Jira access request approved by their manager (E-02).

## 9. Findings

### NC-1 — Minor nonconformity — leaver access not removed within one working day

| | |
|---|---|
| Requirement | ISO/IEC 27001:2022 A.5.18; Access Control Policy ISMS-POL-05 §6.4 — all access removed within 1 working day of the last working day |
| Evidence | Of an initial sample of 5 leavers, 1 (`{{leaver-03}}`, last working day {{2026-09-26}}) remained a member of GitHub org `{{example-co}}` until {{2026-10-05}} — 9 days (E-07 line 14). Workspace was suspended on {{2026-09-26}} and OCI user deleted on {{2026-09-29}} (E-07, E-09). The sample was extended by 5 more leavers; all 5 were compliant. Total 9 of 10 compliant. The GitHub audit log shows no activity by the account after {{2026-09-26}}. |
| Gap | GitHub removal is a manual step on the offboarding checklist, performed by the Head of Engineering, and was missed while they were on leave. No backup owner is defined. Workspace suspension does not remove GitHub org membership because SAML SSO is enforced but SCIM provisioning is not enabled. |
| Risk | A former employee could retain access to source code using a personal access token or SSH key created before exit. |
| Raised as | **CA-2026-017** (owner Head of Engineering, due {{2026-11-15}}) |

### OBS-1 — Observation — break-glass account credentials not tested

| | |
|---|---|
| Requirement | A.8.2, A.5.17 — Access Control Policy §7.3 requires break-glass accounts for OCI and AWS with credentials held in the sealed vault |
| Evidence | Break-glass accounts exist (`{{bg-oci-admin}}`, `{{bg-aws-root}}`) and the credentials are in the password manager's restricted vault (E-10). There is no record of the credentials being tested since creation in {{2025-06}}; the SRE lead could not confirm the OCI break-glass MFA device is still enrolled. |
| Gap | Not a nonconformity — the policy does not specify a test frequency — but an untested emergency account may fail when needed. |
| Recommendation | Add a semi-annual break-glass test with alerting on use; log in ISMS-DOC-18 as an improvement item. |

### OBS-2 — Observation — personal access tokens without expiry

| | |
|---|---|
| Requirement | A.8.5, A.5.17 — Secure Development Standard §4.2 recommends fine-grained tokens with expiry |
| Evidence | GitHub org settings allow classic personal access tokens without expiry. 6 classic tokens with org access exist; 2 created over 12 months ago (E-11). |
| Gap | Recommendation only in the standard, so not a breach; combined with NC-1, long-lived tokens extend the window of risk for leavers. |
| Recommendation | Require fine-grained tokens with maximum 90-day lifetime via org policy; revoke the two old tokens. |

### OFI-1 — Opportunity for improvement — automate the quarterly access review

The quarterly review takes about 2 days of manual export and spreadsheet work (SRE lead interview). Pulling Workspace, GitHub, OCI and AWS user lists automatically into one sheet with the owner column pre-filled would cut effort and copy errors. Logged as IMP-2026-07.

## 10. Follow-up of previous findings

| Previous finding | CA | Verification | Result |
|---|---|---|---|
| IA-2025-02 MIN-1 — OCI shared `admin` user in use | CA-2025-011 | OCI audit log {{2026-04-01..2026-09-30}}: no logins by `admin`; user deleted {{2025-12-04}} (E-12) | Closed and effective |
| IA-2025-02 MIN-2 — Q4 2025 access review late by 5 weeks | CA-2025-012 | Q2 and Q3 2026 reviews on time (E-08) | Closed and effective |

## 11. Evidence index

| Ref | Description | Location |
|---|---|---|
| E-02 | Joiner sample and approved Jira access requests | `ISMS/Audits/IA-2026-02/E-02/` |
| E-04 | Privileged account lists (Workspace, GitHub, OCI, AWS) | `.../E-04/` |
| E-06 | Workspace user export with 2SV status | `.../E-06_users.csv` |
| E-07 | GitHub org removal events and leaver comparison sheet | `.../E-07/` |
| E-08 | Access review tickets SEC-412, SEC-488 | Jira |
| E-09 | OCI audit events for user deletion | `.../E-09_oci_audit.json` |
| E-10 | Screenshot of restricted vault entries (values redacted) | `.../E-10.png` |
| E-11 | GitHub token inventory (org settings → personal access tokens) | `.../E-11.csv` |
| E-12 | OCI audit log query for `admin` user | `.../E-12.json` |

## 12. Closing meeting

Held {{2026-10-14}} 16:30 with CTO, Head of Engineering, SRE lead, HR manager and ISMS Manager. All findings were presented and accepted; no disagreements recorded. The Head of Engineering agreed to propose a correction and corrective action for NC-1 within 5 working days.

## 13. Sign-off

| Role | Date |
|---|---|
| Lead auditor — {{Finance head}} | {{2026-10-24}} |
| Accepted — {{ISMS Manager}} | {{2026-10-27}} |

## 14. Version history

| Version | Date | Change | By |
|---|---|---|---|
| 1.0 | {{2026-10-24}} | Final report issued | Lead auditor |
| 0.9 | {{2026-10-20}} | Draft for factual accuracy check by auditees | Lead auditor |
