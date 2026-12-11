---
slug: risk-register
title: Information Security Risk Register
kind: register
mandatory: true
clauses: ["6.1", "8.2", "8.3"]
controls: []
owner: ISMS Manager
approver: CEO
review: Every 6 months (full review), monthly for Critical/High risks, and after any trigger listed in the risk methodology
purpose: Records every identified information security risk in scope with its owner, existing controls, likelihood, impact, score, treatment decision, linked controls and residual risk, as the retained result of each risk assessment.
audience: Risk owners, ISMS Manager, top management, auditors
tips:
  - Save a dated snapshot after every review — the history of score changes is evidence that assessment happens at planned intervals and on change.
  - Every row needs an owner who can actually decide and fund the treatment, not just whoever raised it.
  - Write scenarios as events with a cause and a consequence; "malware" alone is not a risk.
  - Check coverage — every Critical or High asset in the inventory should appear in at least one risk.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Scores use the scales in the Risk Methodology (ISMS-DOC-05): L × I, Low 1–4, Medium 5–9, High 10–14, Critical 15–25.

# Information Security Risk Register

| | |
|---|---|
| Document ID | ISMS-DOC-07 |
| Snapshot | {{v2026.1}} — periodic review of {{2026-03-12}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-03-20}} |
| Classification | Confidential — internal only |
| Next review | {{2026-09-10}} |

## 1. Summary

| Level | Inherent | Target residual (after treatment) |
|---|---|---|
| Critical (15–25) | 3 | 0 |
| High (10–14) | 6 | 0 |
| Medium (5–9) | 5 | 7 |
| Low (1–4) | 0 | 7 |
| **Total** | **14** | **14** |

Treatment progress is tracked in the Risk Treatment Plan (ISMS-DOC-08). Until a risk's actions close, its inherent score stands, except where an interim acceptance is recorded (R-001).

Inputs to this review: asset inventory export {{2026-03-10}}; incidents INC-2025-014 to INC-2026-002; Q4 2025 penetration test; GitHub Dependabot and endpoint scan results; CERT-In advisories Jan–Mar 2026; Context Register ISMS-DOC-02 v1.2. Participants: CTO, ISMS Manager, SRE lead, Head of Engineering, HR manager, Support lead.

## 2. Information security risks

| ID | Risk scenario | Assets | Owner | Existing controls | L | I | Inh. | Treatment | Controls / actions | Res. L×I | Residual | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| R-001 | Engineer or admin phished via adversary-in-the-middle page; session stolen; attacker reaches OCI console and Workspace admin | Google Workspace, OCI tenancy | CTO | TOTP MFA, SSO, audit logs | 4 | 4 | 16 C | Modify | FIDO2 keys (RTP-01), managed-device access (RTP-02); A.5.17, A.8.5, A.6.3 | 2×4 | 8 M | In treatment — interim 3×4=12 accepted by CEO to 2026-06-30 |
| R-002 | Production database destroyed by ransomware, malicious insider or operator error; backups deleted or unrestorable | Prod DB (OCI), backups (AWS) | SRE lead | Nightly backups to AWS S3 | 3 | 5 | 15 C | Modify | Object Lock (RTP-03), quarterly restore test (RTP-04); A.8.13, A.5.30 | 2×3 | 6 M | Treated; accepted 2026-04-02 |
| R-003 | Exploitable vulnerability in ExampleCloud API or a dependency not patched before exploitation | ExampleCloud app, public API | Head of Engineering | Dependabot alerts (unenforced) | 4 | 4 | 16 C | Modify | CI SBOM scanning + SLA 7/30 days (RTP-07); A.8.8, A.8.28, A.8.29 | 2×4 | 8 M | In treatment |
| R-004 | Cloud API keys or DB passwords committed to GitHub or printed in Actions logs and used by an attacker | GitHub org `example-co`, OCI/AWS keys | Head of Engineering | Code review | 3 | 4 | 12 H | Modify | Push protection, OIDC federation, key rotation (RTP-08); A.8.4, A.5.17, A.8.24 | 1×4 | 4 L | Treated; accepted 2026-04-25 |
| R-005 | Leavers or role-changers keep access to OCI, GitHub, PagerDuty or Jira (3 orphaned accounts found in Q4 review) | IAM across SaaS | CTO | Manual leaver checklist | 4 | 3 | 12 H | Modify | SCIM from Workspace (RTP-05), quarterly access review (RTP-06); A.5.18, A.6.5 | 2×3 | 6 M | In treatment |
| R-006 | Reportable incident not reported to CERT-In within 6 hours or affected parties not notified under DPDP, leading to regulatory action | Incident process | ISMS Manager | Generic incident procedure | 3 | 4 | 12 H | Modify | Playbook with regulatory clock + tabletop drill (RTP-09); A.5.24, A.5.26, A.5.5, A.5.31 | 1×4 | 4 L | In treatment |
| R-007 | Logs kept less than 180 days or outside India, so incidents cannot be investigated and CERT-In directions are breached | OCI Logging, SaaS audit logs | SRE lead | OCI default retention (90 days) | 4 | 3 | 12 H | Modify | Archive to Object Storage 365 days in ap-mumbai-1 (RTP-10); A.8.15, A.8.16 | 1×3 | 3 L | Treated |
| R-008 | Company laptop lost or stolen containing source code or a customer data export | Laptops | CTO | MDM, enforced disk encryption, remote wipe | 3 | 3 | 9 M | Retain | Existing controls sufficient; A.8.1, A.7.9 | 3×2 | 6 M | Accepted by CTO 2026-03-20 |
| R-009 | Extended OCI ap-mumbai-1 region outage takes ExampleCloud down beyond the 99.9% SLA | OCI region, prod platform | CTO | Multi-AD not available in region; backups in AWS | 2 | 5 | 10 H | Modify (partly) | DR runbook to rebuild in AWS ap-south-1, RTO 24 h, annual DR test (RTP-12); A.5.30, A.8.14 | 2×4 | 8 M | Planned; residual accepted by CTO, CEO informed |
| R-010 | Copies of production customer data used in staging, exposing personal data to all engineers | Staging env, prod DB | Head of Engineering | Staging access limited to engineers | 3 | 3 | 9 M | Modify | Synthetic data generator, masking (RTP-13); A.8.33, A.8.11, A.8.31 | 1×3 | 3 L | Not started |
| R-011 | Support staff export customer data to personal drives or share via unmanaged channels | Support tooling, Workspace | Support lead | Acceptable use policy | 3 | 3 | 9 M | Modify | Workspace DLP and external-sharing restrictions (RTP-14); A.8.12, A.5.14 | 2×2 | 4 L | Treated |
| R-012 | Payroll provider breached, exposing employee personal and bank data | HR data at {{Payroll provider}} | HR manager | Contract | 2 | 3 | 6 M | Share + retain | DPA with breach clause and annual questionnaire (RTP-17); A.5.19, A.5.20 | 2×3 | 6 M | Accepted by HR manager 2026-04-30 |
| R-013 | Only the SRE lead knows how to restore or fail over; absence during an incident extends outage | Runbooks, SRE team | Head of Engineering | Partial wiki notes | 3 | 3 | 9 M | Modify | Runbooks + cross-training two engineers (RTP-15); A.5.37, A.5.29 | 2×2 | 4 L | In treatment |
| R-014 | Insecure OCI change made in the console (public bucket, SSH open to 0.0.0.0/0) and not noticed | OCI tenancy config | SRE lead | Terraform for most resources | 3 | 4 | 12 H | Modify | Terraform-only policy with PR review, Cloud Guard, daily inventory diff (RTP-16); A.8.9, A.8.32, A.8.20 | 1×4 | 4 L | In treatment |

L = likelihood, I = impact, Inh. = inherent score, Res. = residual. Letters: C Critical, H High, M Medium, L Low.

## 3. ISMS-level risks and opportunities (clause 6.1.1)

| ID | Type | Description | Source (4.1/4.2) | Action | Owner | How effectiveness is checked |
|---|---|---|---|---|---|---|
| IR-01 | Risk | ISMS Manager has 30% of their time; recurring activities slip | Internal issue: small team | ISMS calendar with Jira recurring tickets; CTO as deputy | CEO | % of calendar tasks on time (target ≥ 90%) |
| IR-02 | Risk | Engineers see the ISMS as paperwork; evidence arrives late | Internal issue: engineering culture | Automate evidence capture (CI exports, Pahredar inventory) | ISMS Manager | Evidence on time at internal audit |
| IR-03 | Risk | New DPDP rules change obligations mid-cycle | External issue: regulation | Quarterly legal update from counsel; triggered risk review | ISMS Manager | Legal register updated within 30 days of new rules |
| IO-01 | Opportunity | Certification unlocks 3 enterprise deals (≈ ₹1.2 crore ARR) | Customer requirement | Target Stage 2 audit by {{2026-09}} | CEO | Certificate issued |
| IO-02 | Opportunity | Reuse SoA and evidence to answer security questionnaires faster | Customer requirement | SoA-to-questionnaire answer library | Support lead | Median questionnaire turnaround < 3 days |

## 4. Asset coverage check

| Critical/High asset (inventory) | Covered by |
|---|---|
| Production database (OCI) | R-002, R-010 |
| ExampleCloud application and API | R-003 |
| Google Workspace (identity) | R-001, R-005, R-011 |
| GitHub org and CI | R-004, R-014 |
| Backups (AWS 1111-2222-3333) | R-002, R-009 |
| Logs and audit trails | R-007 |
| Laptops | R-008 |
| HR / payroll data | R-012 |

No Critical or High asset is uncovered in this snapshot.

## 5. Changes since previous snapshot ({{v2025.2}}, {{2025-09-15}})

| ID | Change | Reason |
|---|---|---|
| R-012, R-013, R-014 | New | Raised in workshop #2: supplier review, key-person dependency, console change found in Q4 |
| R-005 | Re-scored 9 → 12 | Q4 access review found 3 orphaned GitHub accounts — likelihood 3 → 4 |
| R-007 | Re-scored 9 → 12 | CERT-In 180-day retention not met for SaaS audit logs |
| R-015 (old) | Closed | Legacy FTP import retired (avoid) on {{2026-01-31}} |
| All | Re-scored on 5×5 scales | Methodology v2.0 (old 3×3 scores kept in archive column) |

## 6. Approval

| Role | Decision | Date |
|---|---|---|
| ISMS Manager | Prepared and checked against methodology | {{2026-03-15}} |
| CEO | Approved snapshot; accepted interim High residual for R-001 until 2026-06-30 | {{2026-03-20}} |

## 7. Version history

| Snapshot | Date | Change | Approved by |
|---|---|---|---|
| {{v2026.1}} | {{2026-03-12}} | Periodic review; 3 new, 1 closed, moved to 5×5 | CEO |
| {{v2025.2}} | {{2025-09-15}} | Periodic review | CEO |
| {{v2025.1}} | {{2025-03-14}} | Periodic review | CEO |
| {{v2024.1}} | {{2024-11-28}} | Initial assessment | CEO |
