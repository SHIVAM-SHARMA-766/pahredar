---
slug: business-continuity-plan
title: Business Continuity and ICT Disaster Recovery Plan
kind: plan
mandatory: false
clauses: []
controls: ["A.5.29", "A.5.30", "A.8.13", "A.8.14", "A.5.26", "A.7.11"]
owner: CTO
approver: CEO
review: Annually, after every BCP invocation or SEV-1 outage, after each DR test, and when a tier-1 service, its architecture or a key supplier changes
purpose: Identifies Example Co's critical services through a business impact analysis, sets recovery time and recovery point objectives for each, and describes how services are recovered — while keeping information security in place — after disruptions such as cloud region loss, database destruction, ransomware, loss of identity provider, office loss or key-person absence, together with the test programme that proves the plan works.
audience: CTO, SRE lead and engineers, ISMS Manager, CEO, Support lead, Finance head; recovery procedures for responders
tips:
  - Derive RTO and RPO from the business impact analysis and customer contracts, then prove them with timed tests — an untested RTO is a wish.
  - Write recovery steps as runnable runbooks (commands, not prose) and keep a copy outside the systems they recover.
  - Plan security for the disrupted state too — break-glass access, logging and encryption in the DR environment — not only the return to normal.
  - Record every test with start/end times, data checks, problems found and actions; the test record is the evidence auditors ask for.
  - Keep the plan small enough to use; detailed runbooks live in the runbook repo and are referenced by ID.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Figures (RTO, RPO, costs, test timings) are illustrative and must come from your own impact analysis and tests.

# Business Continuity and ICT Disaster Recovery Plan

| | |
|---|---|
| Document ID | ISMS-DOC-33 |
| Version | {{1.4}} |
| Owner | {{CTO}} |
| Approved by | {{CEO}} on {{2026-09-15}} |
| Classification | Confidential — internal only |
| Next review | {{2027-09-15}} or after the next invocation / DR test |
| Related | Incident Response Plan ISMS-DOC-31, Risk Register ISMS-DOC-07 (R-002, R-009, R-013), Security Objectives OBJ-03, Backup Standard, runbook repo `{{example-co/dr-runbooks}}` |

## 1. Purpose and scope

This plan keeps ExampleCloud and the activities that support it running, or restores them within agreed times, after a disruption, and makes sure that information security is not dropped while doing so. It covers the ISMS scope: the ExampleCloud platform in OCI tenancy `{{example-prod}}` (ap-mumbai-1), backups and the DR environment in AWS account `{{1111-2222-3333}}` (ap-south-1), corporate SaaS (Google Workspace, GitHub `{{example-co}}`, Jira/Confluence, PagerDuty), laptops, the Pune office and remote staff.

Out of scope: disruptions of customers' own systems; personal safety and evacuation (covered by the Office Safety Procedure).

## 2. Invocation and roles

| Role | Primary | Deputy | Responsibilities |
|---|---|---|---|
| BCP lead (decides to invoke DR) | CTO | CEO | Declares disaster, chooses recovery strategy, approves security exceptions |
| Recovery lead | SRE lead | Senior SRE ({{name}}) | Runs recovery runbooks, assigns engineers |
| Incident commander | Per IRP | — | If the cause is a security incident, the IRP runs in parallel; evidence first |
| Communications lead | Support lead | CTO | Status page, customer notices per contract |
| Security assurance | ISMS Manager | CTO | Checks security controls in the recovered/DR state (section 7), logs exceptions |
| Business lead | CEO | Finance head | Customers, regulators, spend, insurer |

**Invocation criteria** — the BCP lead invokes DR when any of these is true or expected: a tier-1 service will exceed half its RTO with in-place recovery; OCI ap-mumbai-1 is unavailable with no provider ETA within {{4 h}}; production data is destroyed or untrustworthy (ransomware, corruption); Google Workspace is unavailable or compromised beyond {{2 h}}; the Pune office is unusable. Invocation is logged with time and reason in the incident ticket.

## 3. Business impact analysis (BIA)

Method: workshop with CEO, CTO, SRE lead, Support lead and Finance head on {{2026-08-28}}; impact scored over time for customers/contract (SLA 99.9%, credits), revenue, legal/regulatory (CERT-In, DPDP), and reputation; inputs — customer contracts, incident history (INC-2026-031), risk register.

### 3.1 Impact over time (ExampleCloud platform)

| Outage duration | Customer / contract | Revenue | Legal / regulatory | Reputation | Overall |
|---|---|---|---|---|---|
| ≤ 1 h | SLA budget partly used (43 min/month at 99.9%) | Negligible | None | Low | Low |
| 1–8 h | SLA breached; service credits ~{{₹2 lakh}}; Customer A (bank) escalation | ~{{₹1.5 lakh}} | Customer A requires notice within 6 h | Social media complaints | High |
| 8–24 h | Credits ~{{₹8 lakh}}; contractual termination rights for 2 customers | ~{{₹5 lakh}} | Customer contractual reports | Trade press possible | Severe |
| > 48 h | Loss of key customers likely | Material | Possible regulatory interest | Lasting damage | Unacceptable → **MTPD 48 h** |

### 3.2 Services, priorities and recovery objectives

| # | Service / activity | Tier | MTPD | RTO | RPO | Depends on | Recovery strategy |
|---|---|---|---|---|---|---|---|
| S1 | ExampleCloud web app and public API | 1 | 48 h | 8 h in-region · 24 h region loss | — (stateless) | S2, S3, OCI LB, DNS | Terraform redeploy in OCI; rebuild in AWS ap-south-1 for region loss |
| S2 | `core-db` (OCI Autonomous Database) | 1 | 48 h | 8 h in-region · 24 h region loss | 1 h in-region (PITR) · 24 h region loss (daily AWS copy) | OCI, AWS Backup | Point-in-time clone; restore DR copy into AWS |
| S3 | Identity for staff (Google Workspace SSO) | 1 | 24 h | 2 h (workaround) | n/a (supplier) | Google | Break-glass accounts (section 7.1); supplier recovery |
| S4 | Alerting and on-call (PagerDuty) | 1 | 4 h | 1 h (fallback) | n/a | PagerDuty | OCI Notifications SMS/email to on-call phone list |
| S5 | Status page | 1 | 2 h | 30 min | n/a | {{Status page provider}} (externally hosted) | Provider's own redundancy; fallback banner on website |
| S6 | `billing-db` and invoicing | 2 | 5 days | 24 h | 24 h | OCI ADB, AWS Backup | Restore from latest backup |
| S7 | Source code and CI/CD (GitHub + Actions) | 2 | 5 days | 24 h (deploy) | 0 (distributed clones) | GitHub | Signed release artifacts mirrored to OCI Object Storage; manual deploy runbook |
| S8 | Customer support (helpdesk, support mailbox) | 2 | 3 days | 8 h | 24 h | Google, helpdesk SaaS | Shared mailbox via break-glass; phone line |
| S9 | Jira / Confluence (incl. runbooks) | 3 | 5 days | 48 h | 24 h | Atlassian | Weekly PDF export of runbooks and IRP to OCI bucket and responders' laptops |
| S10 | Payroll and finance | 3 | 10 days | 5 days | 24 h | {{Payroll provider}}, bank | Supplier recovery; manual payroll by Finance head |
| S11 | Staff laptops | 3 | per user 2 days | 1 day per user | 24 h (Drive sync) | MDM | 2 pre-enrolled spare laptops; zero-touch enrolment |
| S12 | Pune office | 3 | 30 days | n/a | n/a | — | Remote working (all staff already equipped) |

RTO/RPO for S1 and S2 are referenced in customer contracts and Security Objective OBJ-03 (RTO 8 h, RPO 1 h in-region). Region-loss targets follow the R-009 treatment decision (RTO 24 h accepted by CTO, CEO informed).

## 4. Recovery architecture (ICT readiness)

```
        OCI ap-mumbai-1 (primary)                      AWS ap-south-1 (DR, account 1111-2222-3333)
  ┌───────────────────────────────────┐          ┌─────────────────────────────────────────┐
  │ LB → app instances (Terraform)    │          │ Terraform module "dr-stack" (not running)│
  │ core-db / billing-db (ADB, PITR)  │──daily──►│ AWS Backup vault (Vault Lock) DR copies  │
  │ Object Storage (release artifacts)│──weekly─►│ S3 example-prod-backups (Object Lock 35d)│
  │ log-archive-prod (365 d, India)   │          │ example-forensics (Object Lock 365 d)    │
  └───────────────────────────────────┘          └─────────────────────────────────────────┘
        DNS: TTL 300 s on api.example.com; failover record prepared (manual switch)
```

DR copies are nightly Data Pump exports (`expdp`) of `core-db` and `billing-db`, encrypted and written to S3, with SHA-256 checksums recorded at export; AWS Backup protects the S3 recovery points in `example-dr-vault`. Readiness controls: backups encrypted and immutable (Object Lock / Vault Lock) so a compromised admin cannot delete them (R-002); backup success monitored daily with failures paged via PagerDuty (since CA-2026-014); Terraform state and DR modules in GitHub with a mirrored copy in OCI Object Storage; DNS TTL kept at 300 s; secrets for the DR stack held in AWS Secrets Manager in the DR account, rotated quarterly.

## 5. Recovery procedures

Each procedure has a runbook in `{{example-co/dr-runbooks}}`; the summaries below are for decision makers.

### RP-01 — Production database corrupted or destroyed (S2) — target 8 h, RPO 1 h

1. IC/recovery lead stops writes (maintenance mode via feature flag) to prevent further damage.
2. If a security incident is possible: preserve evidence first (IRP Appendix C).
3. Choose recovery point — latest time before the damage (from audit log / application logs).
4. Create a point-in-time clone:
   ```bash
   oci db autonomous-database create-from-backup-timestamp \
     --autonomous-database-id "$CORE_DB_OCID" --timestamp "2026-07-02T03:25:00Z" \
     --clone-type FULL --db-name coredbr1 --display-name core-db-restore-$(date +%F) \
     --compartment-id "$PROD_COMPARTMENT" --admin-password "$(oci secrets secret-bundle get --secret-id $ADB_ADMIN_SECRET --query 'data."secret-bundle-content".content' --raw-output | base64 -d)"
   ```
5. Run data integrity checks (row counts against last known metrics, application smoke tests, checksum of reference tables).
6. Repoint application (wallet and connection secret in OCI Vault — runbook step 6 updated after INC-2026-031), replay queued requests, lift maintenance mode.
7. Keep the damaged database for investigation for {{30 days}}, access restricted.

### RP-02 — OCI ap-mumbai-1 unavailable (S1, S2, S6) — target 24 h, RPO 24 h

1. BCP lead invokes DR; communications lead posts status page update and customer notices per contract.
2. Recovery lead applies Terraform `dr-stack` in AWS ap-south-1 (VPC, ALB, EC2 app tier and an RDS for Oracle instance created only when DR is invoked — runbook DR-02).
3. Restore the latest DR copy (nightly Data Pump export of each database, written to S3 and protected by an AWS Backup plan with Vault Lock), then import it:
   ```bash
   aws backup list-recovery-points-by-backup-vault --backup-vault-name example-dr-vault \
     --query 'RecoveryPoints[?Status==`COMPLETED`]|sort_by(@,&CreationDate)[-1].RecoveryPointArn' \
     --output text --profile dr
   aws backup start-restore-job --recovery-point-arn "$RP_ARN" \
     --iam-role-arn arn:aws:iam::111122223333:role/dr-restore --metadata file://restore-core-db.json --profile dr
   aws backup describe-restore-job --restore-job-id "$JOB_ID" --profile dr --query '[Status,PercentDone]'
   # verify the dump checksum recorded at export time, then import into the DR database
   sha256sum -c core-db_$(date -d yesterday +%F).dmp.sha256
   impdp admin@dr-core-db directory=DATA_PUMP_DIR dumpfile=core-db_%U.dmp parallel=4 logfile=imp_core.log
   ```
4. Security checks before go-live (section 7.2), then switch DNS for `api.example.com` to the AWS ALB.
5. Data residency is preserved — ap-south-1 is in India; customers with residency clauses are told the DR location in advance (contract schedule).
6. Failback to OCI after provider recovery, under a planned change with data reconciliation.

### RP-03 — Ransomware or destructive attack (S1–S7)

Runs with IRP playbook PB-03. Key differences from RP-01/02: assume the primary environment and admin credentials are untrusted; rebuild from Terraform into clean compartments with new credentials; restore only from immutable backups taken before the earliest indicator of compromise; scan restored data before go-live; never pay or negotiate without CEO, counsel and law-enforcement involvement.

### RP-04 — Google Workspace unavailable or compromised (S3, S8)

Use break-glass accounts (section 7.1) for OCI, AWS, GitHub and PagerDuty; communicate on the out-of-band channel ({{Signal group "EC-IR"}}); switch support to the helpdesk's native login and the support phone line.

### RP-05 — PagerDuty or alerting unavailable (S4)

OCI Notifications topic `oncall-fallback` (SMS + email to the on-call phone list) is subscribed to the same critical alarms; the SRE lead runs a manual watch rota until PagerDuty returns.

### RP-06 — GitHub unavailable (S7)

Deploy signed artifacts from `oci://release-artifacts` using runbook DR-06; code changes freeze except emergency fixes from local clones, pushed when GitHub returns.

### RP-07 — Key person unavailable (R-013)

At least two trained engineers per tier-1 runbook (SRE lead plus {{2}} cross-trained engineers, see competence records); runbooks are executable without tribal knowledge — verified by having a non-author run them in each test.

### RP-08 — Pune office unusable (S12)

All staff work remotely on managed laptops; no production access depends on the office network.

## 6. Communication during disruption

Follows the Communication Plan (ISMS-DOC-12) rows I7, I8 and I10 and the IRP notification table: status page first post within 15 minutes of a SEV-1, updates every 30 minutes; customers notified per contract; suppliers via support cases. If the cause is a CERT-In reportable incident, the 6-hour reporting clock runs regardless of recovery progress.

## 7. Information security during disruption

### 7.1 Break-glass access

| Account | System | Storage of credential | MFA | Use alerting | Last test |
|---|---|---|---|---|---|
| bg-oci-admin | OCI tenancy (local IAM user, not federated) | Sealed envelope in office safe + password manager emergency vault (2 of 3 holders) | Hardware key (2 keys, held by CTO and CEO) | OCI Events → Notifications on any login → PagerDuty + email to CEO | {{2026-10-06}} |
| bg-aws-root / bg-aws-admin | AWS 1111-2222-3333 | Same | Hardware key | CloudTrail + EventBridge on ConsoleLogin → PagerDuty | {{2026-10-06}} |
| bg-gws-admin | Google Workspace super admin (separate from daily admins) | Same | Hardware key | Workspace alert on login | {{2026-10-06}} |
| bg-github-owner | GitHub org owner (machine user) | Same | Hardware key + recovery codes in sealed envelope | Audit log stream alert | {{2026-10-06}} |

Rules: use only on BCP lead or IC instruction; every use is logged in the incident ticket; passwords rotated and envelopes resealed after each use or test; quarterly test = log in, verify alert fired, log out, rotate.

### 7.2 Security controls that must hold in the disrupted / DR state

| Control | Requirement in DR | Check before go-live | Who may approve an exception |
|---|---|---|---|
| Access | Only named recovery team; MFA on all consoles | IAM users/roles in DR account match the DR access list | CTO, time-boxed, logged |
| Encryption | Data at rest encrypted (KMS keys in DR account); TLS on public endpoints | `aws rds describe-db-instances` / volume encryption flags; TLS check with Pahredar `/scan` | No exception |
| Logging | CloudTrail, ALB and application logs on from the first minute; retained ≥ 180 days in India | Trail status and log delivery verified | No exception |
| Network | Only 443 exposed; admin via SSM Session Manager, no SSH from the internet | Security groups reviewed | CTO |
| Data residency | Region ap-south-1 only | Terraform region pinned | No exception |
| Secrets | DR secrets from AWS Secrets Manager; rotate production secrets after failover if compromise suspected | Secrets inventory checked | CTO |
| Change control | Emergency change route; all changes recorded in the incident ticket and back-filled into Terraform within 5 working days | Post-recovery review | — |

Any exception approved during disruption is entered in the incident ticket and in the risk register (temporary acceptance with expiry) and reviewed at closure.

## 8. Testing and exercising

### 8.1 Test programme

| Test | Scope | Frequency | Owner | Success criteria |
|---|---|---|---|---|
| T1 Database restore test | `core-db` PITR clone + integrity checks; alternating with `billing-db` | Quarterly | SRE lead | Restored and verified within RTO 8 h; data at or within RPO 1 h |
| T2 DR copy restore test | Restore latest AWS Backup copy in ap-south-1; verify | Quarterly | SRE lead | Restore completes; checksums match; within 24 h |
| T3 Full region DR exercise | Rebuild S1+S2 in AWS ap-south-1 from Terraform and DR copy; synthetic traffic | Annually | CTO | Service usable within 24 h; section 7.2 checks pass |
| T4 Break-glass test | All break-glass accounts | Quarterly | CTO | Login works; alert fires; credential rotated |
| T5 Tabletop | Scenario walk-through with leadership (e.g. region loss + ransomware) | Annually | ISMS Manager | Decisions and communications within plan targets |
| T6 Fallback alerting test | RP-05 OCI Notifications path | Semi-annually | SRE lead | On-call phone receives SMS within 5 min |

### 8.2 Test record (FY 2026-27)

| Test ID | Date | Type | What was done | Start → end | Result vs target | Issues found | Actions |
|---|---|---|---|---|---|---|---|
| DR-2026-04 | {{2026-04-18}} | T1 | `core-db` PITR clone to T-2 h, row-count and smoke tests | 09:30 → 15:40 (6 h 10 m) | Pass — RTO 8 h, RPO achieved 0 h 05 m | Smoke test suite took 2 h; manual | ISMS-520 automate smoke tests |
| DR-2026-06 | {{2026-06-20}} | T1 | `core-db` PITR, automated smoke tests | 10:00 → 15:40 (5 h 40 m) | Pass | Wallet location in runbook out of date (fixed during test) | Runbook v1.3 |
| DR-2026-07 | {{2026-07-02}} | Real event | INC-2026-031 restore | 10:20 → 15:10 (restore 4 h 50 m; outage 6 h 05 m) | RTO met for restore; customer impact 6 h | Runbook referenced old wallet again — fix from DR-2026-06 not merged | PB-09 rewrite; runbook in Git with review |
| DR-2026-08 | {{2026-08-20}} | T2 | `billing-db` DR copy restore after 9-day copy failure (CA-2026-014) | 11:00 → 13:35 | Pass — restored and checksummed | Alert routing gap (personal email) | CA-2026-014 |
| DR-2026-09 | {{2026-09-19}} | T1 + T2 | `billing-db` PITR + `core-db` DR copy restore in ap-south-1 | 09:00 → 14:20 | Pass — both within targets | None | — |
| BG-2026-10 | {{2026-10-06}} | T4 | 4 break-glass accounts | 30 min | Pass — 4/4 alerts fired in < 2 min | One envelope reseal undated | Envelope log template |
| DR-2026-12 | {{2026-12-12}} | T3 | Full region rebuild in AWS ap-south-1 | Planned | — | — | ISMS-594 (rescheduled from 11-30) |

Metric M-06 (restore test success for tier-1 services) is reported quarterly in the Security Metrics report (ISMS-DOC-14).

### 8.3 Test report format

Each test produces a short report in Confluence `ISMS / DR Tests / {{Test ID}}` with: scope and scenario; participants; timeline with timestamps; recovery point achieved vs RPO; recovery time vs RTO; data integrity checks performed and results (row counts, checksums, application tests); section 7.2 security checks (for T2/T3); issues and actions with Jira links; sign-off by the SRE lead and CTO.

## 9. Maintenance

- Review annually and after every invocation, SEV-1 outage or test that found a plan defect.
- Re-run the BIA when a new tier-1 service, major customer contract or architecture change appears.
- Runbooks are code-reviewed in Git; a change to production architecture is not complete until the matching runbook and Terraform DR module are updated (change checklist item).
- Offline copies: PDF of this plan, the IRP and tier-1 runbooks synced weekly to responders' laptops and to `oci://bcp-offline` and `s3://example-bcp-offline`.

## 10. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.4}} | {{2026-09-15}} | BIA re-run after INC-2026-031; RP-01 wallet step fixed; section 7.2 DR security checks; test record FY 2026-27 | CEO |
| {{1.3}} | {{2026-04-02}} | Immutable backups (Object Lock / Vault Lock); break-glass table; quarterly restore tests (RTP-04) | CEO |
| {{1.2}} | {{2025-10-10}} | Added region-loss strategy in AWS ap-south-1 (R-009) | CEO |
| {{1.0}} | {{2025-03-20}} | First issue | CEO |
