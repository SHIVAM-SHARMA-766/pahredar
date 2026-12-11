---
slug: project-security-procedure
title: Information Security in Projects Procedure
kind: procedure
mandatory: false
clauses: ["6.1", "8.1"]
controls: ["A.5.8", "A.5.19", "A.5.23", "A.8.25", "A.8.26", "A.8.27", "A.8.29"]
owner: ISMS Manager
approver: CTO
review: Annually, and when lessons learned from a project, an incident or an audit show the triage, gates or requirement sets need to change
purpose: Makes sure every project at Example Co — engineering, infrastructure, new SaaS tools, HR, finance, facilities or marketing — identifies its information security requirements and risks early, passes proportionate security gates, and does not go live until agreed controls are in place and verified.
audience: Product managers, project leads, engineering managers, SRE, HR, Finance and anyone who starts an initiative
tips:
  - Define "project" broadly and simply (every Jira epic, every new supplier or tool) so nobody can avoid the procedure by not calling work a project.
  - Keep the triage under ten questions; push effort only into Medium and High projects.
  - Enforce the gates in Jira so they cannot be forgotten; a procedure that relies on memory fails at the first deadline.
  - Sample one non-IT project in every internal audit — that is where coverage usually breaks.
  - Feed every recurring lesson into the requirement sets so the next project starts smarter.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own.

# Information Security in Projects Procedure

| | |
|---|---|
| Document ID | ISMS-DOC-21 |
| Version | {{1.2}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-05-20}} |
| Classification | Internal |
| Next review | {{2027-05-20}} |

## 1. Purpose

Most new information security risk enters Example Co through change: a new feature that handles customer data, a migration, a new supplier, a new tool for a business team. This procedure builds security into all such work from the start, using the way we already plan and deliver work (Jira epics and workflows), so that security requirements shape the design rather than being discovered on release day. It implements Annex A control A.5.8 and supports A.5.19–A.5.23 (suppliers and cloud), A.5.34 (privacy) and A.8.25–A.8.29 (secure development).

## 2. Scope — what counts as a project

This procedure applies to any of the following, whichever team runs it:

| Type | Examples |
|---|---|
| Product and engineering | Any Jira epic in projects `EC` (ExampleCloud), `MOB` (mobile), `API` |
| Infrastructure | Any epic in `OPS`; migrations, new environments, new regions, network or IAM redesigns |
| New supplier or tool | Any new SaaS, cloud service, AI service, open-source component used in production or holding company data |
| Business initiatives | HR (new HRIS or payroll provider), Finance (new billing or banking platform), Sales/Marketing (new CRM, campaign using personal data), Support (new helpdesk tool) |
| Facilities | Office move, new office, building access system |
| Customer-specific | Custom integrations, data migrations or on-site work for a customer |

Routine changes (standard changes under the change management policy, bug fixes, dependency bumps) are covered by the change process and secure development policy, not by this procedure. **If in doubt, it is a project — run the triage; it takes five minutes.**

## 3. Roles

| Role | Responsibility |
|---|---|
| Project lead (product manager, team lead or business owner) | Runs the triage, owns the security requirements as project deliverables, completes the go-live checklist |
| ISMS Manager | Advises on triage, approves High project design reviews and go-live, records accepted risks |
| Security champion (one per engineering squad) | Supports Medium projects; facilitates threat modelling |
| CTO | Approver for High projects when the ISMS Manager is unavailable; resolves disputes |
| Risk owner (per risk methodology) | Accepts residual risks the project cannot treat, within their authority |
| Finance head | Ensures no purchase order for a new supplier/tool is raised without the triage reference |

## 4. Security impact triage (at project creation)

Every project epic has a required **Security impact** field, set from these questions:

| # | Question | Y/N |
|---|---|---|
| T1 | Will it create, store or process customer data or personal data covered by the DPDP Act? | |
| T2 | Does it change authentication, authorisation, tenant isolation or admin functions? | |
| T3 | Does it add or change an internet-facing endpoint, API, integration or webhook? | |
| T4 | Does it introduce a new supplier, SaaS tool, cloud service, AI service or open-source component? | |
| T5 | Does it change production infrastructure, network rules, IAM, keys or encryption? | |
| T6 | Does it move or copy data between environments, regions, companies or customers? | |
| T7 | Does it affect logging, monitoring, backups or disaster recovery? | |
| T8 | Is there a specific legal, regulatory or contractual requirement (customer MSA, CERT-In, DPDP, data residency in India)? | |

| Result | Rule | What it requires |
|---|---|---|
| **Low** | All "No", or only T7/T8 with no data involved | Standard definition of done; no further security gate |
| **Medium** | Any "Yes" not meeting High | Security requirements list (section 5) + go-live checklist (section 7) |
| **High** | T1 or T2 "Yes" together with T3, T5 or T6 "Yes"; or any project the ISMS Manager classifies as High | Medium + design review / threat model (section 6) + ISMS Manager sign-off at design and go-live |

The ISMS Manager reviews all triage results weekly (Jira filter "Epics created last 7 days") and may raise — never lower — the classification.

## 5. Security requirements

For Medium and High projects the project lead creates a **Security requirements** sub-task within 5 working days of triage, using the relevant requirement sets below and adding project-specific items from the risk check.

| Requirement set | Use when | Based on |
|---|---|---|
| RS-WEB | New or changed web feature or API | OWASP ASVS Level 2 (selected items), secure development policy |
| RS-SAAS | Adopting a SaaS / cloud / AI service | Supplier security policy (ISMS-DOC-28), cloud services policy (ISMS-DOC-30) |
| RS-INFRA | Infrastructure changes and migrations | Terraform-only, logging ≥ 180 days in India, backup, IAM least privilege |
| RS-DATA | New personal data use or data movement | DPDP notice/consent, minimisation, retention, masking for non-prod (R-010) |
| RS-BIZ | Business system change (HR, Finance, CRM) | SSO + MFA, role-based access, export controls, supplier DPA |

### 5.1 Example requirements (RS-SAAS excerpt)

| ID | Requirement | Verified by |
|---|---|---|
| SAAS-1 | Supplier security assessment completed and risk rated (A.5.19) | Supplier register entry |
| SAAS-2 | Contract includes security, breach notification ≤ 24 h, DPA and data location (A.5.20) | Signed contract |
| SAAS-3 | Login through Google Workspace SSO with MFA; no local passwords except break-glass | SSO config screenshot |
| SAAS-4 | Admin roles limited to named owners; quarterly access review set up (A.5.18) | Admin list export |
| SAAS-5 | Audit logs available and retained or exported ≥ 180 days | Log settings |
| SAAS-6 | Data export and deletion on exit understood and documented (A.5.23) | Exit section in supplier record |

### 5.2 Risk check

The project lead and security champion (Medium) or ISMS Manager (High) identify project risks using the scales in the Risk Methodology (ISMS-DOC-05). Risks that remain after the project's own treatment are added to the Risk Register (ISMS-DOC-07) with an owner who has authority to accept them; the project lead may not accept risks on the company's behalf.

## 6. Design review and threat model (High projects)

1. Before development or build starts, the project lead books a 60-minute review with the ISMS Manager and security champion.
2. The team brings a data-flow diagram showing trust boundaries, data stores and external parties.
3. Threats are identified with STRIDE per element; each threat gets a decision — mitigate (new requirement), accept (risk register) or transfer.
4. The outcome is recorded on a Confluence page "DR-YYYY-NN" linked to the epic, and approved by the ISMS Manager (or CTO).
5. Jira automation blocks the transition to "In development" until the "Design review" field is "Approved".

## 7. Go-live security checklist (Medium and High)

Completed as a Jira sub-task; each line links to its evidence. Release is blocked while any line is open, unless the gap is recorded as an accepted risk or time-limited exception.

| # | Check | Evidence |
|---|---|---|
| G1 | Security requirements all Done or explicitly accepted | Requirements sub-task |
| G2 | Access: least-privilege roles, no shared accounts, SSO/MFA for new tools | Role export / screenshot |
| G3 | Secrets in OCI Vault or GitHub OIDC; none in code, images or config | Secret scan result |
| G4 | Logs to OCI Logging / SaaS audit log, ≥ 180 days in India; alerts to PagerDuty | Log config |
| G5 | Backups configured and one restore tested for any new data store | Restore test record |
| G6 | SBOM scan: no Critical/High open, or accepted | Pahredar SBOM scanner report |
| G7 | Endpoint scan of new hostnames: TLS, headers, no exposed admin paths | Pahredar endpoint scanner report |
| G8 | Application security test (DAST/manual) for High web projects; findings fixed or accepted | Test report |
| G9 | Supplier assessment, contract and DPA complete (if new supplier) | Supplier register |
| G10 | Privacy notice / DPDP consent and retention updated (if new personal data use) | Privacy review |
| G11 | Asset inventory updated with owner and criticality | Pahredar asset entry |
| G12 | Runbook and on-call handover complete | Runbook link |

Sign-off: project lead (all Medium/High) and ISMS Manager (High).

## 8. Jira workflow

```
Idea → Triage → Discovery → Design review → In development → Go-live check → Released → Closed
         │          │             │                                 │                    │
  Security impact  Medium/High:  High: DR page approved      Medium/High: checklist   High: lessons
  field required   requirements  (automation blocks next     Done, no open High       learned comment
                   sub-task      transition otherwise)       findings unaccepted      required
```

Automation rules (Jira Cloud):

```text
Rule PS-1  WHEN Epic created                  → require "Security impact"; if empty after 2 days, comment to reporter
Rule PS-2  WHEN Security impact = Medium/High → create sub-task "Security requirements" (assignee = epic owner)
Rule PS-3  WHEN transition to In development
           IF Security impact = High AND Design review != Approved → block, comment link to ISMS-DOC-21 §6
Rule PS-4  WHEN transition to Released
           IF Security impact in (Medium, High) AND sub-task "Go-live checklist" != Done → block
Rule PS-5  WHEN Purchase request created in FIN IF no linked epic with triage → notify Finance head and ISMS Manager
```

## 9. Worked examples

### 9.1 High — Customer bulk export API (EC-881)

| Stage | Date | Outcome |
|---|---|---|
| Triage | {{2026-03-11}} | T1 Y, T2 Y, T3 Y → **High** |
| Requirements | {{2026-03-12}} | RS-WEB + RS-DATA; 8 requirements (EC-884) |
| Design review | {{2026-03-30}} | DR-2026-04: STRIDE, 6 threats; 2 changes — signed expiring URLs (24 h), per-tenant rate limit 5 exports/hour; export files encrypted and deleted after 7 days; every export audit-logged |
| Development | {{2026-04-01}} → {{2026-04-24}} | — |
| Go-live check | {{2026-04-28}} | 12/12; ZAP scan 0 High, 1 Medium (missing `Cache-Control` on export) fixed; cross-tenant test passed; asset `export-api` added (criticality High) |
| Closure | {{2026-05-15}} | Lesson: rate-limit requirement added to RS-WEB as default for bulk endpoints |

### 9.2 Medium — New payroll provider (HR-12)

| Stage | Date | Outcome |
|---|---|---|
| Triage | {{2026-04-06}} | T1 Y, T4 Y, T6 Y; no internet-facing change by us → **Medium** |
| Requirements | {{2026-04-08}} | RS-SAAS + RS-BIZ; supplier assessment, DPA with breach notice ≤ 24 h, SSO+MFA, access limited to HR manager and Finance head, encrypted migration and deletion certificate from old provider, staff privacy notice updated |
| Go-live check | {{2026-05-31}} | All done; old provider deletion certificate received {{2026-06-20}} (tracked as follow-up) |
| Risk | {{2026-05-31}} | R-012 updated with the new provider: L2 × I3 = 6, share + retain, accepted by HR manager |

### 9.3 Low — Dark mode for the web app (EC-902)

Triage: all "No" → **Low**; standard definition of done (peer review, CI tests, SBOM scan in pipeline). No further gate.

### 9.4 High — Database migration to OCI MySQL HeatWave (OPS-77)

Triage: T1, T5, T6, T7 Y → **High**. Design review DR-2026-02 required private endpoint only, TDE with customer-managed key in OCI Vault, DB audit logging, backups replicated to AWS DR. Go-live check found DB audit logging not yet enabled → fixed before cut-over. Lesson: DB audit logging added to RS-INFRA.

## 10. Monitoring and reporting

The ISMS Manager reports monthly to the CTO, and quarterly in the security metrics (ISMS-DOC-14):

| Metric | Target | {{2026-Q1}} | {{2026-Q2}} |
|---|---|---|---|
| Epics with security impact set within 2 days | 100% | 94% | 100% |
| High projects with approved design review before development | 100% | 2/2 | 3/3 |
| Medium/High releases with completed go-live checklist | 100% | 7/8 | 9/9 |
| Security findings found after release that a gate should have caught | 0 | 1 | 0 |
| New suppliers/tools without triage (from Finance purchase requests) | 0 | 1 (design tool) | 0 |

Q1 gaps — one Medium release (`MOB-40`) skipped the checklist before PS-4 was switched on; one design tool bought on a card without triage. Both recorded as CA-2026-04; PS-4 and PS-5 enabled {{2026-02-05}}.

## 11. Records

| Record | Where | Retention |
|---|---|---|
| Triage, requirements, checklist | Jira epic and sub-tasks | 3 years after project closure |
| Design reviews / threat models | Confluence "Design reviews" | 3 years after project closure |
| Accepted risks | Risk Register (ISMS-DOC-07) | Per risk register |
| Lessons learned | Epic closure comment; requirement set changes in this document's version history | 3 years |

## 12. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.2}} | {{2026-05-20}} | Lessons learned: DB audit logging added to RS-INFRA (OPS-77); per-tenant rate limit default in RS-WEB (EC-881) | CTO |
| {{1.1}} | {{2026-01-30}} | Added RS-BIZ for non-IT projects; automation rules PS-4/PS-5 (enabled {{2026-02-05}}) | CTO |
| {{1.0}} | {{2025-07-01}} | First issue | CTO |
