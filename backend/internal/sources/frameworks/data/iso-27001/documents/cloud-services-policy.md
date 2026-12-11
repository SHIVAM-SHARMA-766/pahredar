---
slug: cloud-services-policy
title: Cloud Services Policy
kind: policy
mandatory: false
clauses: []
controls: ["A.5.23", "A.5.19", "A.5.21", "A.5.30", "A.8.9", "A.8.13", "A.8.15", "A.8.20", "A.8.24"]
owner: SRE lead
approver: CTO
review: Annually, after any new cloud provider, region or account is added, and after a significant cloud security incident
purpose: Defines how Example Co acquires, uses, manages and exits cloud services — approved providers and regions, permitted data, the shared responsibility split, tenancy and account guardrails, the secure configuration baseline, monitoring and the exit plan — so that the customer side of every cloud service is deliberately controlled.
audience: Engineers, SRE, anyone administering a SaaS tool, the ISMS Manager, auditors
tips:
  - Write the guardrails as checkable statements (an SCP, a security zone, a CLI query) so the auditor can test them live and so can you.
  - Keep a shared responsibility matrix per provider you actually use - the generic provider diagram is not enough.
  - Treat SaaS (Workspace, GitHub, Jira) as cloud services too - their admin settings are your responsibility.
  - Make the exit plan something you exercise - tie it to the annual DR test instead of writing it once.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. CLI examples are illustrative; check them against the current provider documentation.

# Cloud Services Policy

| | |
|---|---|
| Document ID | ISMS-DOC-30 |
| Version | {{1.2}} |
| Owner | {{SRE lead}} |
| Approved by | {{CTO}} on {{2026-01-29}} |
| Classification | Internal |
| Next review | {{2027-01-29}} |
| Related | Supplier Security Policy (ISMS-DOC-28), Supplier Register (ISMS-DOC-29), Information Classification Policy (ISMS-DOC-24), Access Control Policy (ISMS-DOC-26), Business Continuity Plan (ISMS-DOC-33) |

## 1. Purpose

ExampleCloud runs entirely on cloud services: production and staging in Oracle Cloud Infrastructure, backups and disaster recovery in Amazon Web Services, and our corporate tools as SaaS. Providers secure their infrastructure; almost everything else — who can log in, what is exposed to the internet, where data lives, whether logs exist and whether we could leave — is ours. This policy sets those rules for the whole lifecycle: **acquire, use, manage, exit**.

## 2. Scope

All cloud services used to store or process Example Co or customer information, or used to build and run ExampleCloud: infrastructure and platform services (OCI, AWS), software-as-a-service (Google Workspace, GitHub, Atlassian, PagerDuty and others in the Supplier Register), and any trial or personal cloud account used for company work.

## 3. Approved cloud services and permitted data

| Service | Purpose | Permitted classification | Region / location | Account structure |
|---|---|---|---|---|
| OCI tenancy `{{example-prod}}` | Production, staging | Up to **Restricted** (customer data) | **ap-mumbai-1 only** | Compartments: `prod`, `staging`, `network`, `security`, `sandbox` (no customer data) |
| AWS organisation `{{example-org}}`, account `{{1111-2222-3333}}` | Encrypted backups, DR, log archive copy | Up to Restricted (encrypted) | **ap-south-1 only** | Management account (billing only) + DR account |
| Google Workspace | Identity, email, documents | Up to Confidential; **no customer data exports** | Global | Single tenant |
| GitHub `{{example-co}}` | Source, CI/CD, images | Up to Confidential; **no customer data** | Global | Single organisation |
| Jira / Confluence | Work tracking, documentation | Up to Confidential; no customer attachments | {{per data-residency setting}} | Single site |
| Other SaaS | As approved in the Supplier Register | As recorded for each supplier | As recorded | — |

Using any other cloud service, region or account for company information requires approval under the Supplier Security Policy (ISMS-DOC-28) and an update to this table.

## 4. Lifecycle

### 4.1 Acquire

- New cloud services follow supplier due diligence (ISMS-DOC-28 §6): tiering, assurance review (SOC 2/ISO scope covering the service and region), terms and DPA review, data location check.
- Before approval the owner records: the shared responsibility matrix (§5), the identity integration (SSO/MFA), logging available, data export capability and the exit approach (§9).
- New accounts, tenancies or subscriptions are created **only** by the SRE lead through the defined process (AWS: Organizations; OCI: compartments in the existing tenancy). Personal or credit-card cloud accounts for company work are prohibited.

### 4.2 Use

- People access cloud consoles only through Google Workspace SSO with phishing-resistant MFA (security keys). Local users are limited to documented break-glass accounts.
- Data is placed only in the permitted service and region for its classification (§3).
- Production changes are made through Terraform with pull-request review; console changes in `prod` are for emergencies only and are recorded in an incident or change ticket.
- Secrets are kept in OCI Vault (or GitHub encrypted secrets for CI); long-lived cloud keys in CI are replaced by OIDC federation.

### 4.3 Manage

Guardrails (§6), baseline (§7) and monitoring (§8) apply continuously. Each cloud service has an owner in the Supplier Register who runs the annual supplier review (A.5.22) and keeps the shared responsibility matrix current.

### 4.4 Exit

Covered by §9. Exit planning is reviewed every year with the DR test.

## 5. Shared responsibility

Each significant cloud service has a matrix stored with this policy. The OCI matrix (excerpt) shows the format:

| Area | Provider | Example Co | Example Co control / evidence |
|---|---|---|---|
| Data centres, hardware, hypervisor | ✔ | – | Provider SOC 2/ISO reviewed annually |
| Region availability | ✔ | Design for failure; DR to AWS | DR runbook; annual DR test |
| IAM policies, groups, federation | – | ✔ | Terraform IAM; quarterly access review |
| Guest OS patching (compute VMs) | – | ✔ | Patch SLA; daily OCI inventory collection |
| VCN, security lists, NSGs, load balancers | – | ✔ | Network Standard; Cloud Guard; external scan |
| Encryption at rest | Default keys | Customer-managed keys for prod DB and buckets | OCI Vault key inventory, rotation yearly |
| Audit logging | Service provided | Enable, archive ≥ 180 days in India | Log archive 365 days, ap-mumbai-1 |
| Backups | Tools | Configure, copy to AWS, test restores | Quarterly restore tests |
| Application security | – | ✔ | SDLC, dependency scanning, pen test |

SaaS matrices are shorter and focus on admin settings: SSO/SCIM, MFA, admin roles, sharing settings, audit log retention, data export and the provider's CUECs.

## 6. Tenancy and account guardrails

| ID | Guardrail | Implementation | How it is checked |
|---|---|---|---|
| G1 | No daily use of tenancy admin / AWS root | OCI `Administrators` group holds only 2 break-glass users with hardware MFA, credentials sealed; AWS root has MFA, no access keys | Quarterly: group membership; IAM credential report |
| G2 | Region restriction | AWS SCP denies all regions except ap-south-1 (global services excepted); OCI tenancy subscribed to ap-mumbai-1 only | `aws organizations list-policies`; `oci iam region-subscription list` |
| G3 | Separation of environments | OCI compartments with separate IAM policies; staging users cannot read prod; AWS DR account separate from management account | Policy review in Terraform PRs |
| G4 | Preventive policies on production | OCI Security Zone on `prod` (no public buckets, encryption required); SCP denies disabling CloudTrail and leaving the organisation | Security zone list; SCP content |
| G5 | Audit trail protected | OCI Audit + Logging archived to an Object Storage bucket with retention rule; AWS organisation trail to S3 with Object Lock | Retention rule and trail status |
| G6 | Threat detection on | OCI Cloud Guard (managed recipes) on tenancy; AWS GuardDuty in ap-south-1 | Configuration status; open problems reviewed weekly |
| G7 | Backups immutable | S3 Object Lock (compliance mode, 35 days) on `example-dr-backups` | Bucket Object Lock configuration |
| G8 | No unmanaged accounts | Accounts only via Organizations/compartments; billing reconciled monthly against inventory | Monthly reconciliation |
| G9 | Budget and anomaly alerts | Budgets in both clouds alert SRE at 80% and on anomalies (a sign of compromise as well as cost) | Alert configuration |

Example check (run quarterly, output attached to the evidence folder):

```bash
# G1 – AWS root: MFA on, no access keys
aws iam generate-credential-report >/dev/null; sleep 5
aws iam get-credential-report --query Content --output text | base64 -d \
  | awk -F, '$1=="<root_account>" {print "mfa="$8, "key1="$9, "key2="$14}'

# G2 – OCI regions subscribed
oci iam region-subscription list --tenancy-id "$TENANCY_OCID" \
  --query 'data[].{region:"region-name",status:status}' --output table

# G7 – Object Lock on the backup bucket
aws s3api get-object-lock-configuration --bucket example-dr-backups
```

## 7. Secure configuration baseline

- Baselines: **CIS Oracle Cloud Infrastructure Foundations Benchmark** and **CIS Amazon Web Services Foundations Benchmark** (current versions), plus provider best-practice checks (Cloud Guard recipes, AWS Security Hub foundational standard). Compute images follow the CIS benchmark for their operating system at Level 1 where practical.
- The benchmark runs **monthly** (and after significant changes). Failed checks are ticketed in Jira (SEC) with remediation targets: Critical 7 days, High 30 days, Medium 90 days. A check may be marked not applicable or accepted only with a written reason approved by the CTO.
- Posture score (percentage of checks passing) is a security objective reported monthly — target ≥ 90% in both clouds.
- Terraform modules encode the baseline (encryption on, no public access, flow logs enabled) so new resources start compliant; daily drift detection compares deployed resources with Terraform state and the OCI inventory.
- SaaS baselines (Google Workspace, GitHub, Atlassian, PagerDuty) are kept as checklists — SSO enforced, MFA, admin count ≤ 3, external sharing restricted, audit log retention, third-party app controls — and reviewed quarterly.

## 8. Monitoring and provider changes

- Cloud Guard problems, GuardDuty findings and budget anomalies route to PagerDuty (High/Critical) or #sec-alerts (others).
- Provider announcements, deprecations and health events (OCI announcements, AWS Health, SaaS status pages and security bulletins) route to #sec-intel. The SRE lead assesses changes that affect our configuration and opens a ticket where action is needed.
- Logs needed for investigation and for the CERT-In 180-day retention requirement are kept for 365 days in India (ap-mumbai-1 primary, encrypted copy in ap-south-1).
- Cloud security incidents are handled under the Incident Response Plan (ISMS-DOC-31); the provider's support and incident channels are listed there.

## 9. Exit plan

| Item | OCI (production) | AWS (DR/backups) | SaaS (e.g. GitHub) |
|---|---|---|---|
| Triggers | Provider failure, unacceptable price/terms change, account suspension, regulatory demand | Same | Same, or product discontinued |
| Data retrieval | Nightly encrypted DB dumps and object data already in AWS ap-south-1 — no dependency on OCI cooperation | Copy to OCI Object Storage via rclone/S3-compatible API; or new provider | `git clone --mirror` of all repos weekly to OCI bucket; issues/wiki export via API |
| Alternative | AWS (Terraform modules kept buildable) | OCI Object Storage in a second region / other provider | GitLab or self-hosted Gitea |
| Estimated effort | Rebuild in 24 h (RTO); full migration 3 engineers × 2 weeks | 2 days | 1 week (CI pipelines to rewrite) |
| Keys | OCI Vault keys not exportable → data re-encrypted with AWS KMS during restore | KMS keys stay with AWS; data re-encrypted on copy | n/a |
| Deletion | Terminate resources, delete buckets, schedule key deletion, close tenancy, request deletion confirmation | Same, after Object Lock retention expires | Delete organisation; confirm per DPA |
| Last exercised | DR test {{2026-04-25}}: rebuild in AWS 19 h 40 min | Restore test {{2026-05-15}} | Mirror restore test {{2026-03-10}} |

The CTO owns the exit plan. It is reviewed every year with the DR test and whenever a provider materially changes its terms.

## 10. Roles

| Role | Responsibility |
|---|---|
| CTO | Approves new cloud services, guardrail exceptions and the exit plan; owns OCI and Google Workspace supplier relationships |
| SRE lead | Owns this policy, account and compartment structure, guardrails, benchmark runs and drift detection; owns AWS and PagerDuty relationships |
| Head of Engineering | Owns GitHub configuration and CI security; ensures teams use Terraform and OIDC |
| ISMS Manager | Checks compliance with this policy, tracks benchmark metrics, includes cloud posture in management review |
| Engineers | Follow §4.2; report any unknown account, exposed resource or suspicious activity at once |

## 11. Exceptions and compliance

Exceptions (e.g. a temporary public bucket for a customer file transfer) need a SEC ticket with reason, compensating controls, expiry (maximum 30 days for production guardrails) and CTO approval. Unapproved cloud accounts or data in unapproved regions are treated as security incidents. Compliance is checked by the monthly benchmark, the quarterly guardrail checks and internal audit.

## 12. Records

| Record | Frequency | Retention |
|---|---|---|
| Benchmark results and remediation tickets | Monthly | 3 years |
| Guardrail check outputs (G1–G9) | Quarterly | 3 years |
| Shared responsibility matrices | Annual | 3 years |
| Cloud inventory and billing reconciliation | Monthly | 1 year (annual snapshot 3 years) |
| Exit plan review and DR test report | Annual | 3 years |

## Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.2}} | {{2026-01-29}} | Added OCI Security Zone on prod, AWS Object Lock guardrail, SaaS baselines; exit plan linked to DR test | CTO |
| {{1.1}} | {{2025-06-20}} | AWS DR account added; region SCP | CTO |
| {{1.0}} | {{2025-02-10}} | First issue (as Cloud Security Standard) | CTO |
