---
slug: asset-inventory
title: Inventory of Information and Associated Assets
kind: register
mandatory: false
clauses: ["6.1.2"]
controls: ["A.5.9", "A.5.11", "A.5.12", "A.5.13", "A.7.9", "A.7.14", "A.8.1"]
owner: ISMS Manager
approver: CTO
review: Continuous; monthly reconciliation against discovery sources (endpoints, cloud), quarterly for SaaS and information assets; owners re-verify every 90 days
purpose: Lists every information asset and every associated asset (devices, tokens, cloud resources, SaaS, domains) in the ISMS scope with its owner, location, classification, criticality and status, and records how the list is kept accurate through discovery and reconciliation.
audience: ISMS Manager, asset owners and custodians, SRE lead, HR manager, auditors
tips:
  - Seed and reconcile from source systems (MDM, OCI search, AWS Resource Explorer, Google Workspace, GitHub) — never build it from memory.
  - Owners are roles, not people; the custodian column shows who holds or operates the asset day to day.
  - Keep retired assets with their disposal reference; deleting rows breaks the audit trail for A.5.11 and A.7.14.
  - Choose granularity you can maintain — group peripherals, list each laptop and each data store individually.
  - Restrict edit access and keep version history on; the register shows IPs and topology and is Confidential.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Criticality uses the impact scale of the Risk Methodology (ISMS-DOC-05): 1 Negligible … 5 Severe. Classification uses the Information Classification Policy (ISMS-DOC-24).

# Inventory of Information and Associated Assets

| | |
|---|---|
| Document ID | ISMS-DOC-22 |
| Snapshot | {{2026-12-01}} (monthly snapshot, register is live) |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-12-03}} (reconciliation sign-off) |
| Classification | Confidential — internal only |
| Location of live register | {{Google Sheet "ISMS Asset Register" in Shared Drive ISMS / Pahredar → Clients → Example Co → Accounts & assets}} |
| Next reconciliation | {{2027-01-02}} |

## 1. Purpose and scope

This register answers four questions for anything in the ISMS scope (ISMS-DOC-01): what it is, where it is, how sensitive and critical it is, and who is accountable for it. It covers:

- **Information assets** — data sets, documents, code, backups and logs, wherever they are stored.
- **Associated assets** — end-user devices, security keys, cloud tenancies and their resources (OCI `example-prod`, AWS `1111-2222-3333`), SaaS applications, domains and certificates, network equipment and approved removable media.

Out of scope: personal devices are not registered individually; BYOD phones enrolled in Workspace mobile management are listed from the Workspace report (section 5.4). Peripherals without storage (monitors, keyboards, mice) are recorded as one line per office.

## 2. Roles

| Role | Responsibility |
|---|---|
| Asset owner | Accountable for the asset: classifies it, approves access, ensures controls (backup, patching, logging) are in place, approves retirement. Re-verifies their assets every 90 days. |
| Custodian | Operates or holds the asset day to day (SRE lead for cloud, IT custodian for devices, the assigned employee for a laptop). |
| ISMS Manager | Maintains the register, runs reconciliation, chases differences, reports accuracy. |
| HR manager | Triggers issue and return of devices in joiner/leaver processes. |
| Finance head | Provides the monthly SaaS and hardware spend list for shadow-IT detection. |

## 3. Fields

| Field | Meaning / allowed values |
|---|---|
| Asset ID | `INF-` information, `END-` laptop/phone, `TOK-` security key, `CLD-` cloud resource, `SAS-` SaaS, `DOM-` domain/certificate, `NET-` network, `MED-` removable media |
| Type / name | Short, unambiguous description (include serial or OCID suffix where useful) |
| Owner | Role accountable |
| Custodian | Role or assigned person (role title only) |
| Location | Tenancy/account + region + compartment, SaaS vendor region, office, or "assigned" |
| Class. | Public / Internal / Confidential / Restricted |
| Crit. | 1–5 (impact if unavailable or compromised) |
| PII | Y if it stores personal data (DPDP Act); "staff" where only employee data |
| Status | Ordered / In use / In stock / Under repair / Retired (with disposal ref) |
| Verified | Date the owner last confirmed the entry |
| Links | Risk IDs, backup policy, supplier register entry, discovery source |

## 4. Information assets

| Asset ID | Information asset | Held in | Owner | Class. | Crit. | PII | Retention | Risks | Verified |
|---|---|---|---|---|---|---|---|---|---|
| INF-001 | ExampleCloud customer tenant data (production) | CLD-003 prod-db-01 | CTO | Restricted | 5 | Y | Contract term + 30 days | R-002, R-010 | {{2026-11-30}} |
| INF-002 | Database backups (nightly, encrypted) | CLD-011 example-dr-backups | SRE lead | Restricted | 5 | Y | 35 days rolling, Object Lock | R-002 | {{2026-11-30}} |
| INF-003 | Customer tenant exports (on request) | CLD-006 tenant-exports | Support lead | Restricted | 4 | Y | Deleted 7 days after download | R-011 | {{2026-11-30}} |
| INF-004 | ExampleCloud source code and IaC | SAS-002 GitHub `example-co` | Head of Engineering | Confidential | 4 | N | Life of product | R-003, R-004 | {{2026-11-30}} |
| INF-005 | Secrets, keys and certificates | CLD-008 OCI Vault, SAS-009 password manager | SRE lead | Restricted | 5 | N | Rotated per crypto standard | R-004 | {{2026-11-30}} |
| INF-006 | Security and system logs | CLD-009 audit-log-archive, OCI Logging | SRE lead | Confidential | 4 | Y | 365 days (≥180 in India) | R-007 | {{2026-11-30}} |
| INF-007 | Support tickets and customer correspondence | SAS-005 Jira Service Management | Support lead | Restricted | 3 | Y | 3 years | R-011 | {{2026-11-28}} |
| INF-008 | Customer contracts, MSAs, DPAs | Shared Drive "Legal" | CEO | Confidential | 3 | Y | Term + 8 years | — | {{2026-11-28}} |
| INF-009 | Employee HR files, payroll, ID documents | Shared Drive "HR", payroll provider | HR manager | Restricted | 3 | staff | Employment + 3 years (payroll 8) | R-012 | {{2026-12-01}} |
| INF-010 | Financial records and books of account | Accounting SaaS SAS-012 | Finance head | Confidential | 3 | Y | 8 years (Companies Act) | — | {{2026-11-28}} |
| INF-011 | ISMS records (risk register, audits, pentest reports) | Shared Drive "ISMS" | ISMS Manager | Restricted | 3 | N | Per document control procedure | — | {{2026-11-30}} |
| INF-012 | Internal knowledge base and runbooks | SAS-004 Confluence | Head of Engineering | Internal | 3 | N | Reviewed annually | — | {{2026-11-30}} |
| INF-013 | Marketing site content and public docs | CLD-012 web bucket, docs site | CEO | Public | 2 | N | — | — | {{2026-11-20}} |
| INF-014 | Staging data (synthetic) | CLD-004 stage-db-01 | Head of Engineering | Internal | 2 | N (verified synthetic) | Rebuilt weekly | R-010 | {{2026-11-30}} |

## 5. Associated assets

### 5.1 Cloud resources — OCI tenancy `example-prod` (ap-mumbai-1) and AWS account 1111-2222-3333 (ap-south-1)

Granularity: one row per data store, per internet-facing component, per compute group and per security service. Block volumes, VNICs and IAM policies are covered by their parent row.

| Asset ID | Resource | Location | Owner | Custodian | Class. | Crit. | PII | Status | Verified |
|---|---|---|---|---|---|---|---|---|---|
| CLD-001 | OCI tenancy `example-prod` (root, IAM, Cloud Guard) | OCI ap-mumbai-1 | CTO | SRE lead | Restricted | 5 | Y | In use | {{2026-11-30}} |
| CLD-002 | OKE cluster `prod-oke` (3 node pools, 9 nodes) | cmp prod | CTO | SRE lead | Restricted | 5 | Y | In use | {{2026-11-30}} |
| CLD-003 | Autonomous DB `prod-db-01` | cmp prod | CTO | SRE lead | Restricted | 5 | Y | In use | {{2026-11-30}} |
| CLD-004 | DB `stage-db-01` | cmp staging | Head of Engineering | SRE lead | Internal | 2 | N | In use | {{2026-11-30}} |
| CLD-005 | Public load balancer `prod-lb` + WAF policy | cmp prod-network | SRE lead | SRE lead | Confidential | 5 | N | In use | {{2026-11-30}} |
| CLD-006 | Object Storage bucket `tenant-exports` | cmp prod | Support lead | SRE lead | Restricted | 4 | Y | In use | {{2026-11-30}} |
| CLD-007 | Bastion service + VCN `prod-vcn` | cmp prod-network | SRE lead | SRE lead | Confidential | 4 | N | In use | {{2026-11-30}} |
| CLD-008 | OCI Vault `prod-vault` (KMS keys, secrets) | cmp security | SRE lead | SRE lead | Restricted | 5 | N | In use | {{2026-11-30}} |
| CLD-009 | Bucket `audit-log-archive` (retention rule 180 d) | cmp security | SRE lead | SRE lead | Confidential | 4 | Y | In use | {{2026-11-30}} |
| CLD-010 | AWS account 1111-2222-3333 (DR) | AWS ap-south-1 | CTO | SRE lead | Restricted | 4 | Y | In use | {{2026-11-30}} |
| CLD-011 | S3 bucket `example-dr-backups` (SSE-KMS, Object Lock) | AWS ap-south-1 | SRE lead | SRE lead | Restricted | 5 | Y | In use | {{2026-11-30}} |
| CLD-012 | Static web bucket + CDN for www.example.co | OCI ap-mumbai-1 | CEO | SRE lead | Public | 2 | N | In use | {{2026-11-20}} |
| CLD-013 | Compute `perf-test-a`, `perf-test-b` | cmp dev | Head of Engineering | Backend engineer | Internal | 1 | N | Retired {{2026-12-02}} (ISMS-413) | — |

### 5.2 SaaS applications

| Asset ID | Application | Purpose | Data region | Owner | Class. of data | Crit. | PII | SSO | Supplier entry | Verified |
|---|---|---|---|---|---|---|---|---|---|---|
| SAS-001 | Google Workspace | Identity (SSO/MFA), email, Drive | Global (data region policy: Asia where available) | CTO | Restricted | 5 | Y | IdP | SUP-03 | {{2026-11-30}} |
| SAS-002 | GitHub (org `example-co`) + Actions | Code, CI/CD | US | Head of Engineering | Confidential | 5 | N | SAML | SUP-04 | {{2026-11-30}} |
| SAS-003 | Jira Software | Work tracking, ISMS tickets | EU | Head of Engineering | Internal | 3 | staff | SAML | SUP-05 | {{2026-11-30}} |
| SAS-004 | Confluence | Knowledge base, policies | EU | ISMS Manager | Internal / Confidential | 3 | staff | SAML | SUP-05 | {{2026-11-30}} |
| SAS-005 | Jira Service Management | Customer support | EU | Support lead | Restricted | 4 | Y | SAML | SUP-05 | {{2026-11-28}} |
| SAS-007 | PagerDuty | On-call, alerting | US | SRE lead | Internal | 4 | staff | SAML | SUP-06 | {{2026-10-15}} |
| SAS-009 | Password manager (business) | Shared vaults, staff passwords | EU | SRE lead | Restricted | 4 | N | SAML | SUP-08 | {{2026-11-30}} |
| SAS-010 | MDM | Device management, wipe | US | CTO | Confidential | 4 | staff | SAML | SUP-09 | {{2026-11-30}} |
| SAS-011 | Payroll provider | Payroll, statutory filings | India | HR manager | Restricted | 3 | staff | Password + MFA | SUP-10 | {{2026-12-01}} |
| SAS-012 | Accounting SaaS | Books, invoicing | India | Finance head | Confidential | 3 | Y | Password + MFA | SUP-11 | {{2026-11-28}} |
| SAS-022 | Loom | Screen recordings (Sales) | US | — (pending) | Restricted data prohibited | 1 | ? | Workspace OAuth | Review ISMS-414 | Pending |

### 5.3 Domains and certificates

| Asset ID | Item | Registrar / issuer | Expiry | Owner | Auto-renew | Monitored |
|---|---|---|---|---|---|---|
| DOM-001 | example.co | {{Registrar}} | {{2028-04-11}} | CTO | Yes, registrar lock on | Pahredar endpoint scanner |
| DOM-002 | examplecloud.in | {{Registrar}} | {{2027-01-19}} | CTO | Yes | Pahredar endpoint scanner |
| DOM-003 | *.examplecloud.in TLS (prod LB) | Let's Encrypt via cert-manager | Rolling 90 d | SRE lead | Yes | Expiry alert 14 d |
| DOM-004 | api.examplecloud.in TLS | Let's Encrypt via cert-manager | Rolling 90 d | SRE lead | Yes | Expiry alert 14 d |

### 5.4 End-user devices, security keys and media (excerpt — full list 45 laptops, 26 keys)

| Asset ID | Item | Serial | Assigned to (role) | Issued | Owner | Class. | Encryption | MDM | Status | Verified |
|---|---|---|---|---|---|---|---|---|---|---|
| END-002 | MacBook Pro 14 | {{C02XXXX002}} | CTO | 2025-01-06 | HR manager | Confidential | FileVault | Enrolled | In use | {{2026-12-01}} |
| END-011 | MacBook Pro 14 | {{C02XXXX011}} | SRE lead | 2025-03-03 | HR manager | Restricted (prod admin) | FileVault | Enrolled | In use | {{2026-12-01}} |
| END-023 | MacBook Air 13 | {{C02XXXX023}} | Support lead | 2025-05-12 | HR manager | Confidential | FileVault | Enrolled | In use | {{2026-12-01}} |
| END-031 | MacBook Air 13 | {{C02XK1AAMD6M}} | — | 2025-06-02 | HR manager | — | Wiped | Enrolled | In stock (returned 2026-10-31, HR-LEAVE-31) | {{2026-11-02}} |
| END-038 | ThinkPad T14 (Windows) | {{PF3XXXX38}} | Finance head | 2025-09-01 | HR manager | Confidential | BitLocker | Enrolled | In use | {{2026-12-01}} |
| END-047 | MacBook Pro 14 | {{C02XXXX047}} | Backend engineer 9 | 2026-11-28 | HR manager | Confidential | FileVault | Enrolled | In use | {{2026-12-01}} |
| END-019 | MacBook Pro 13 (2021) | {{C02XXXX019}} | — | 2021-08-02 | HR manager | — | Destroyed | Removed | Retired 2026-08-15, shred cert SH-8812 | — |
| TOK-007 | YubiKey 5C NFC | {{18843007}} | — | 2025-02-10 | CTO | — | — | — | In stock (returned HR-LEAVE-33) | {{2026-12-02}} |
| TOK-012 | YubiKey 5C NFC | {{18843321}} | SRE engineer 2 | 2025-04-01 | CTO | — | — | — | In use | {{2026-12-01}} |
| MED-001 | Encrypted USB (IronKey) 64 GB | {{IK-55120}} | ISMS Manager (safe) | 2025-07-01 | ISMS Manager | Restricted | Hardware AES | — | In stock, sealed | {{2026-10-20}} |
| NET-001 | Pune office firewall | {{FGTXXXX}} | Office | 2024-11-01 | SRE lead | Confidential | — | — | In use | {{2026-10-20}} |
| NET-002 | Pune office Wi-Fi APs (×3) + switch | — | Office | 2024-11-01 | SRE lead | Internal | — | — | In use | {{2026-10-20}} |
| PER-001 | Pune office peripherals (monitors, docks, keyboards ~70 items) | — | Office | — | HR manager | — | — | — | In use (grouped) | {{2026-10-20}} |

BYOD: 31 personal phones enrolled with the Workspace management profile (Workspace mobile device report, {{2026-12-01}}); not registered individually; access limited to Gmail, Calendar, Chat and Drive with the work profile.

## 6. Discovery sources and reconciliation

| Asset type | Source of truth | How exported | Frequency | Run by |
|---|---|---|---|---|
| Cloud (OCI) | OCI resource search across all compartments | `oci search resource structured-search --all` in scheduled GitHub Action → `isms-evidence/asset-discovery/` | Monthly (and weekly tag report) | SRE lead |
| Cloud (AWS) | AWS Resource Explorer + tagging API | `aws resource-explorer-2 search`, `aws resourcegroupstaggingapi get-resources` | Monthly | SRE lead |
| Laptops | MDM device inventory | MDM console CSV export | Monthly | IT custodian |
| Security keys | Workspace 2SV report + register | Admin console export | Quarterly | IT custodian |
| Mobile (BYOD) | Workspace mobile devices | `gam print mobile` | Quarterly | IT custodian |
| SaaS | Workspace OAuth grants + Finance spend list | `gam all users print tokens`; card statement | Quarterly | ISMS Manager + Finance head |
| Code | GitHub org | `gh repo list example-co`, installations, runners | Quarterly | Head of Engineering |
| Domains/certs | Registrar + Pahredar endpoint scanner | Registrar export | Quarterly | SRE lead |
| Information assets | Owners' review | Owner confirmation ticket | Quarterly | ISMS Manager |

### 6.1 Reconciliation rules

1. Compare counts and identities per asset type between the source export and the register.
2. Every difference is recorded with cause and action — never silently corrected.
3. Unknown assets (in source, not in register) get an owner within 5 working days or are removed.
4. Missing assets (in register, not in source) are traced — returned, retired, lost (lost = incident assessment under A.5.24).
5. Accuracy = matched items ÷ (matched + differences). Target ≥ 97%; reported monthly in Security Metrics (ISMS-DOC-14).

### 6.2 Reconciliation log

| Month | Source vs register | Differences | Actions | Accuracy | Signed off |
|---|---|---|---|---|---|
| {{2026-09}} | 113 vs 111 | 5 (3 unknown, 2 missing) | 2 test VMs terminated; 1 laptop re-enrolled; 2 keys found in safe | 95.6% | CTO 2026-10-03 |
| {{2026-10}} | 112 vs 112 | 2 (1 unknown, 1 missing) | Retired laptop END-019 status corrected; Notion personal workspace revoked | 98.2% | CTO 2026-11-04 |
| {{2026-11}} | 115 vs 113 | 3 (3 unknown) | END-047 added (ISMS-412); perf-test-a/b terminated (ISMS-413); Loom review (ISMS-414, open) | 96.4% | CTO 2026-12-03 |

## 7. Owner verification

Owners confirm their assets through Pahredar "Mark verified" or a comment on the quarterly owner ticket. Any row with *Verified* older than 90 days appears in the monthly ISMS report.

| Owner role | Rows | Last confirmed | Method |
|---|---|---|---|
| CTO | 31 | {{2026-11-30}} | ISMS-405 |
| SRE lead | 42 | {{2026-11-30}} | Pahredar Mark verified |
| Head of Engineering | 9 | {{2026-11-30}} | ISMS-405 |
| HR manager | 48 | {{2026-12-01}} | ISMS-406 |
| Support lead | 3 | {{2026-11-28}} | ISMS-405 |
| Finance head | 3 | {{2026-11-28}} | Email (filed) |
| CEO | 3 | {{2026-11-20}} | ISMS-405 |

## 8. How this register is used

- **Risk assessment (6.1.2)** — every asset with criticality 4–5 must appear in at least one risk in the Risk Register (ISMS-DOC-07). Checked each review.
- **Access reviews (A.5.18)** — the SaaS and cloud tabs define the systems in the quarterly review.
- **Vulnerability management (A.8.8)** — internet-facing rows and OKE nodes define scanner scope.
- **Backups (A.8.13)** — every Restricted/criticality-5 data store has a backup policy reference.
- **Leavers (A.5.11)** — the device/key tab lists what each leaver must return.
- **Suppliers (A.5.19)** — every SaaS row links to the Supplier Register entry.

## 9. Version history

| Version | Date | Change | By |
|---|---|---|---|
| 1.0 | {{2025-06-15}} | First register seeded from MDM, OCI and Workspace exports | ISMS Manager |
| 1.4 | {{2025-12-01}} | AWS DR account and SaaS tab added; criticality aligned with risk methodology | ISMS Manager |
| 2.0 | {{2026-07-01}} | Classification changed to four levels (ISMS-DOC-24 v2.0); owner verification every 90 days | ISMS Manager, approved CTO |
| 2.3 | {{2026-12-03}} | November reconciliation; 3 differences actioned | ISMS Manager, approved CTO |
