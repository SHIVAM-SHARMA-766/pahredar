---
slug: security-metrics
title: Security Metrics Catalogue and Quarterly Performance Report
kind: report
mandatory: true
clauses: ["9.1", "9.3", "10.1", "6.2"]
controls: ["A.5.36", "A.8.16"]
owner: ISMS Manager
approver: CTO
review: Catalogue reviewed annually; results collected monthly and analysed quarterly
purpose: Defines what Example Co measures to evaluate information security performance and ISMS effectiveness — method, frequency, collector, analyst and target for each metric — and records the analysed results each quarter.
audience: ISMS Manager, control owners, top management (management review), internal and external auditors
tips:
  - Every security objective needs at least one metric here; check the link both ways.
  - Write exclusions and edge cases into the method so a different person gets the same number.
  - Keep the raw data for each period — the auditor may ask you to recompute one figure.
  - Ten to fifteen metrics that drive decisions beat fifty that nobody reads.
  - A red metric with a corrective action is better evidence than a wall of green.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Figures in the sample report are illustrative.

# Security Metrics Catalogue and Quarterly Performance Report

| | |
|---|---|
| Document ID | ISMS-DOC-14 |
| Version | {{2.1}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-04-02}} |
| Classification | Internal |
| Next review | {{2027-04-02}} (catalogue); results quarterly |

## 1. Purpose

This document sets out how Example Co monitors, measures, analyses and evaluates information security performance and the effectiveness of its ISMS, as required by ISO/IEC 27001:2022 clause 9.1. Part A is the **metrics catalogue** — the fixed definitions. Part B is the **quarterly performance report** — the retained results and their evaluation, which is an input to management review (ISMS-DOC-17).

## 2. Scope

All metrics relate to the ISMS scope in ISMS-DOC-01: the ExampleCloud platform, OCI tenancy `{{example-prod}}`, AWS DR account `{{1111-2222-3333}}`, corporate SaaS (Google Workspace, GitHub `{{example-co}}`, Jira/Confluence, PagerDuty), company laptops and all staff.

## 3. Roles

| Role | Responsibility |
|---|---|
| Collector | Pulls the data from the source on the defined date and saves it to `ISMS/metrics/<YYYY-MM>/` with a collection log line |
| Analyst | Computes the metric, compares to target, investigates amber/red, writes the analysis. Never the person whose own performance the metric measures where avoidable |
| ISMS Manager | Compiles the quarterly report, raises corrective actions, presents at management review |
| CTO | Approves the catalogue and any change to a metric definition |

## 4. General method rules

1. **Period** — calendar month for monthly metrics; calendar quarter for quarterly. The quarterly value of a monthly metric is computed over the whole quarter unless the definition says otherwise.
2. **Cut-off** — data collected on the 3rd working day after period end.
3. **RAG** — Green meets target; Amber between target and red threshold; Red at or beyond the red threshold.
4. **Action rule** — Red in any period → analysis within 10 working days; Red two periods running, or any Red on a metric tied to a top-5 risk → corrective action in ISMS-DOC-18.
5. **Definition changes** — need CTO approval and a new catalogue version; the previous period is recalculated under the new definition where possible and the change is noted in the report.
6. **Data quality** — the analyst checks denominators against HR headcount and inventory counts; manual adjustments are logged with reason.

## Part A — Metrics catalogue

### A.1 Control performance metrics

| ID | Metric | Formula / method | Source | Collector · freq | Analyst | Target | Amber | Red | Serves |
|---|---|---|---|---|---|---|---|---|---|
| M-01 | MFA coverage | Active human accounts with 2-Step Verification enforced ÷ active human accounts. Excludes service accounts in OU `/Service` and new joiners within a 7-day enrolment grace period (logged by ID) | Google Workspace via GAM export | SRE lead · monthly | ISMS Manager | 100% | 98–99.9% | <98% | OBJ-01, R-02 |
| M-02 | Privileged accounts reviewed | Privileged accounts (Workspace super admin, GitHub owners, OCI admins, AWS admin) with a signed-off quarterly review ÷ total privileged accounts | Access review sheet, Jira SEC tickets | ISMS Manager · quarterly | CTO | 100% | 90–99% | <90% | R-02 |
| M-03 | Critical/high patch latency | Median days from vendor fix release to deployment on production hosts, for CVEs CVSS ≥7.0 deployed in the period | OCI inventory collector package versions + CVE publish dates | SRE lead · monthly | ISMS Manager | ≤14 days | 15–21 | >21 | OBJ-02, R-04 |
| M-04 | Vulnerable dependencies past SLA | Open critical/high dependency vulnerabilities older than SLA (critical 7 d, high 30 d) across production applications, at period end | SBOM scanner, GitHub Dependabot | Head of Engineering · monthly | ISMS Manager | 0 | 1–3 | >3 | OBJ-03, R-05 |
| M-05 | Backup success | Successful scheduled backup jobs ÷ scheduled backup jobs (OCI Autonomous DB backups + AWS Backup DR copies + object storage replication) | OCI CLI, AWS Backup job list | SRE lead · monthly | ISMS Manager | ≥99% | 98–98.9% | <98% | OBJ-04, R-06 |
| M-06 | Restore test success | Tier-1 services with a successful documented restore test in the last 12 months ÷ tier-1 services | DR test records | SRE lead · quarterly | CTO | 100% | 75–99% | <75% | OBJ-04, R-06 |
| M-07 | Phishing click rate | Staff who clicked in the quarterly simulation ÷ staff who received it | Phishing simulation tool report | HR manager · quarterly | ISMS Manager | ≤8% | 8.1–12% | >12% | OBJ-05, R-01 |
| M-08 | Laptop compliance | Company laptops reporting disk encryption on, OS within one major version and screen lock ≤5 min ÷ enrolled laptops | MDM compliance export | Support lead · monthly | ISMS Manager | ≥98% | 95–97.9% | <95% | R-08 |
| M-09 | Leaver access removal on time | Leavers with all accounts (Workspace, GitHub, OCI, AWS, Jira) removed within 1 working day ÷ leavers in period | HR exit list + Workspace/GitHub/OCI audit logs | HR manager · monthly | ISMS Manager | 100% | 90–99% | <90% | R-02 |
| M-10 | Mean time to acknowledge SEV-1/2 | Mean minutes from PagerDuty trigger to acknowledgement for SEV-1 and SEV-2 incidents | PagerDuty analytics / Pahredar Incidents | SRE lead · monthly | ISMS Manager | ≤15 min | 16–30 | >30 | R-07 |
| M-11 | CERT-In reportable incidents reported within 6 h | Reportable incidents reported to CERT-In within 6 hours of detection ÷ reportable incidents (n/a if none) | Incident register | ISMS Manager · per event, reported quarterly | CTO | 100% | — | <100% | Legal, R-09 |
| M-12 | External exposure findings | High findings from the weekly endpoint scan (TLS, missing headers, exposed services, matched CVEs) open more than 14 days, at period end | Pahredar endpoint scanner | SRE lead · monthly | ISMS Manager | 0 | 1–2 | >2 | R-04 |

### A.2 ISMS process effectiveness metrics

| ID | Metric | Formula / method | Source | Collector · freq | Analyst | Target | Red |
|---|---|---|---|---|---|---|---|
| P-01 | Security awareness training completion | Staff (incl. contractors) who completed annual training within 30 days of due date ÷ staff due | HR LMS export | HR manager · quarterly | ISMS Manager | ≥95% | <85% |
| P-02 | Corrective actions closed on time | CAs closed (effectiveness verified) by due date ÷ CAs due in period | CA register ISMS-DOC-18 | ISMS Manager · quarterly | CTO | ≥85% | <70% |
| P-03 | Internal audit programme delivery | Audits completed in the quarter planned ÷ audits planned in the quarter | Audit programme ISMS-DOC-15 | ISMS Manager · quarterly | CEO | 100% | <75% |
| P-04 | Risk treatment actions on track | Risk treatment plan actions not overdue ÷ open actions | Risk treatment plan ISMS-DOC-08 | ISMS Manager · quarterly | CTO | ≥90% | <75% |
| P-05 | Supplier reviews on schedule | Critical suppliers with annual security review done in the last 12 months ÷ critical suppliers | Supplier register | Finance head · quarterly | ISMS Manager | 100% | <80% |
| P-06 | Objectives on track | Security objectives rated on track or achieved ÷ objectives | ISMS-DOC-09 | ISMS Manager · quarterly | CEO | 100% | <60% |

Note the separation of duties: the ISMS Manager collects the process metrics about their own work (P-02 to P-04, P-06), so the CTO or CEO analyses them.

### A.3 Worked calculations (method illustration)

**M-03, Q3 2026.** The OCI inventory collector shows 9 packages with CVSS ≥7.0 fixes deployed during the quarter across production VMs. Days from vendor release to deployment, sorted: 4, 6, 8, 9, **11**, 12, 15, 19, 27. The median (5th of 9 values) is **11 days** → Green (target ≤14). The 27-day item (`openssl` on the legacy reporting VM) is noted in the analysis because on its own it exceeds the 21-day red threshold; it is tracked as an exception in the risk treatment plan.

**M-05, Q3 2026.** Scheduled jobs in the quarter (92 days): OCI ADB daily backups for 2 databases = 184; AWS Backup DR copies for the same 2 databases = 184; weekly object storage replication = 13. Population = **381** (one duplicate job ID in the AWS export was removed first and logged). Failed: 9 DR copy jobs for `billing-db` (2026-08-11 to 08-19) + 1 replication job (2026-07-20). Catalogue rule: *a scheduled job that did not complete counts as failed; a later manual re-run does not change the original result.* Result = (381 − 10) ÷ 381 = **97.4%** → **Red** (below 98%).

**M-01, September 2026.** Workspace shows 47 active accounts; 2 are service accounts in `/Service` (excluded). Of 45 human accounts, 44 have 2SV enforced. 44 ÷ 45 = **97.8%**. The one gap is a joiner on day 3 of the grace period, so under the method the correct figure is 44 ÷ 44 = 100%. The report shows 97.8% with the explanation because the collection script did not yet apply the rule — see B.3.

### A.4 Collection commands (reference)

```bash
# M-01 MFA coverage — Google Workspace via GAM
gam print users fields primaryemail,isenforcedin2sv,suspended,orgunitpath > M-01_users_$(date +%F).csv

# M-05 backup jobs — AWS DR account, counts by state
aws backup list-backup-jobs --region ap-south-1 \
  --by-created-after {{2026-07-01}} --by-created-before {{2026-10-01}} \
  --query 'BackupJobs[].[State]' --output text | sort | uniq -c

# M-05 backup jobs — OCI Autonomous Database
oci db autonomous-database-backup list --autonomous-database-id "$ADB_OCID" --all \
  --query 'data[].{t:"time-started",state:"lifecycle-state"}' --output table

# M-09 leaver removals — GitHub org audit log
gh api "/orgs/{{example-co}}/audit-log?phrase=action:org.remove_member+created:{{2026-07-01..2026-09-30}}" \
  --jq '.[] | [.created_at,.user] | @tsv'
```

## Part B — Quarterly performance report: Q3 2026 (July–September)

| | |
|---|---|
| Report ID | ISMS-PERF-{{2026-Q3}} |
| Data cut-off | {{2026-10-05}} |
| Analysed by | {{ISMS Manager}} on {{2026-10-08}} (P-metrics analysed by CTO/CEO) |
| Reviewed by | {{CTO}} on {{2026-10-09}} |
| Presented at | Management review MR-{{2026-02}} ({{2026-10-21}}) |

### B.1 Summary

Twelve control metrics and six process metrics were collected. **13 Green, 3 Amber, 2 Red.** Overall performance is improving: patch latency met target for the first time, phishing click rate is at its lowest, and the internal audit programme is on schedule. The two Red results (backup success, leaver removal) both have corrective actions. The ISMS is judged **effective, with two specific weaknesses in alert routing and offboarding automation**.

### B.2 Results and trend

| ID | Metric | Q4-25 | Q1-26 | Q2-26 | Q3-26 | Target | RAG | Trend |
|---|---|---|---|---|---|---|---|---|
| M-01 | MFA coverage | 93.0% | 96.0% | 100% | 97.8% | 100% | Amber | ↓ (explained) |
| M-02 | Privileged accounts reviewed | 80% | 100% | 100% | 100% | 100% | Green | → |
| M-03 | Critical/high patch latency | 26 d | 19 d | 15 d | 11 d | ≤14 d | Green | ↑ |
| M-04 | Vulnerable deps past SLA | 9 | 6 | 2 | 1 | 0 | Amber | ↑ |
| M-05 | Backup success | 98.1% | 99.6% | 100% | 97.4% | ≥99% | **Red** | ↓ |
| M-06 | Restore test success | 50% | 50% | 75% | 100% | 100% | Green | ↑ |
| M-07 | Phishing click rate | 14% | 11% | 9% | 6% | ≤8% | Green | ↑ |
| M-08 | Laptop compliance | 94% | 97% | 98.5% | 98.9% | ≥98% | Green | ↑ |
| M-09 | Leaver removal on time | 100% | 83% | 100% | 80% | 100% | **Red** | ↓ |
| M-10 | MTTA SEV-1/2 | 22 min | 14 min | 11 min | 9 min | ≤15 min | Green | ↑ |
| M-11 | CERT-In 6-h reporting | n/a | n/a | 1/1 | n/a | 100% | Green | → |
| M-12 | External exposure >14 d | 5 | 3 | 1 | 0 | 0 | Green | ↑ |
| P-01 | Training completion | 82% | 91% | 96% | 97% | ≥95% | Green | ↑ |
| P-02 | CAs closed on time | 60% | 75% | 80% | 86% | ≥85% | Green | ↑ |
| P-03 | Audit programme delivery | n/a | 100% | 100% | 100% | 100% | Green | → |
| P-04 | Risk treatment on track | 70% | 82% | 88% | 87% | ≥90% | Amber | → |
| P-05 | Supplier reviews | 40% | 60% | 100% | 100% | 100% | Green | ↑ |
| P-06 | Objectives on track | 3/5 | 4/5 | 4/5 | 4/5 | 5/5 | Green* | → |

\*P-06 is 80%, above the red threshold of 60%; OBJ-04 (backup and restore) is the objective off track because of M-05.

### B.3 Analysis of Amber and Red results

| ID | Result | Analysis | Action |
|---|---|---|---|
| M-05 | 97.4% Red | AWS Backup DR copy jobs failed 2026-08-11 to 08-19 (9 days). Failures were not noticed because the SNS failure topic's only subscriber was a former employee's email. No data was lost — OCI primaries were intact — but the DR copy was up to 9 days stale in that window. | **CA-2026-014** raised (owner SRE lead, due {{2026-11-30}}): route alerts to PagerDuty; extent check of all alert topics |
| M-09 | 80% Red | 4 of 5 leavers compliant. One engineer's GitHub org membership was removed 9 days late; Workspace and OCI were removed on time. Same issue found by internal audit IA-2026-02. Cause: GitHub removal is a manual step in the offboarding checklist. | **CA-2026-017** raised (owner Head of Engineering, due {{2026-11-15}}) |
| M-01 | 97.8% Amber | 44 of 45 human accounts enforced. The gap is a joiner within the 7-day grace window, which the method excludes, but the export ran before the exclusion was applied. Correct figure 100%. | No CA; collection script updated to apply the grace-window rule automatically |
| M-04 | 1 Amber | One high-severity transitive dependency (`{{example-lib}}`) in the billing service with no upstream fix; mitigated by a WAF rule. | Risk accepted until fix available (risk register R-05, review {{2026-12-31}}) |
| P-04 | 87% Amber | Two of 15 treatment actions overdue: hardware keys for admins (budget) and DLP pilot (resourcing). | Escalated to management review for a budget decision |

### B.4 Evaluation of ISMS effectiveness

- **Objectives:** 4 of 5 on track. OBJ-04 off track only because of M-05.
- **Process health:** Audit programme on schedule, CA on-time rate passed target for the first time, training completion above target two quarters running.
- **Trend:** 10 of 18 metrics improved on the previous quarter; 3 declined, each with a cause identified and, where needed, an action raised.
- **Data quality:** One collection error (M-01 grace window) corrected; one duplicate job ID removed from M-05 data; no missing collections.
- **Recommendations for management review:** (1) approve budget for admin hardware security keys; (2) raise OBJ-03 target from 90% to 95% now that M-04 is consistently low; (3) add a metric for alert-routing hygiene after CA-2026-014.

### B.5 Retained data

Raw exports for July, August and September 2026 are stored in `ISMS/metrics/2026-07/`, `2026-08/` and `2026-09/` with collection logs. This report is stored as a PDF export with the Confluence page history. Retention: 3 years.

## 5. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{2.1}} | {{2026-07-01}} | Added M-11 (CERT-In 6-hour reporting) and M-12 (external exposure) | CTO |
| {{2.0}} | {{2026-04-02}} | Annual review: M-03 changed from mean to median (Q4-25 and Q1-26 recalculated); retired "number of policies published" | CTO |
| {{1.1}} | {{2025-12-15}} | Added process metrics P-01 to P-06 | CTO |
| {{1.0}} | {{2025-10-01}} | First issue | CTO |
