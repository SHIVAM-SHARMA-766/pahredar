---
slug: supplier-register
title: Supplier Register
kind: register
mandatory: false
clauses: ["8.1"]
controls: ["A.5.19", "A.5.20", "A.5.21", "A.5.22", "A.5.23"]
owner: ISMS Manager
approver: CTO
review: Quarterly reconciliation against payments, SSO and OAuth apps; each row reviewed on the schedule set by its tier
purpose: Single list of every supplier that holds or can access Example Co information or that the service depends on, with tier, data, assurance held, contract terms, owner, review dates and supplier risks, used to plan reviews and as the audit population.
audience: ISMS Manager, supplier owners, Finance, CTO, internal and external auditors
tips:
  - Build and check it from facts - finance payments, card statements, SSO apps, Workspace OAuth grants and GitHub apps - not from memory.
  - Keep exited suppliers in a separate table with exit date and deletion evidence; auditors ask what happened to data at old suppliers.
  - Record the assurance period end and expiry dates, not just "SOC 2 - yes", so overdue reviews are visible.
  - One owner per row, a named role who can actually make the continue/exit decision.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Supplier names in braces are placeholders for the vendor you actually use. Assurance periods shown for real providers are illustrative — read the dates on the reports you download.

# Supplier Register

| | |
|---|---|
| Document ID | ISMS-DOC-29 |
| Snapshot | {{2026-Q2}} — reconciled {{2026-06-15}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-06-18}} |
| Classification | Confidential — internal only (contains contract terms and risk notes) |
| Next reconciliation | {{2026-09-15}} |
| Governing policy | Supplier Security Policy ISMS-DOC-28 v1.2 |

## 1. Summary

| Tier | Active suppliers | Reviews current | Reviews due ≤ 30 days | Overdue |
|---|---|---|---|---|
| Tier 1 | 8 | 7 | 1 (SUP-06 PagerDuty) | 0 |
| Tier 2 | 7 | 7 | 0 | 0 |
| Tier 3 | 2 | n/a (at renewal) | – | – |
| **Total** | **17** | | | |

Exited in the last 12 months: 1 (SUP-11). Quarterly reconciliation {{2026-06-15}}: 27 card/bank vendors, 43 Workspace OAuth apps, 9 GitHub apps, 14 SSO apps checked — 1 new unregistered tool found and registered (SUP-17), 2 OAuth grants revoked.

Tiering: Tier = max(data access score, criticality score) — see ISMS-DOC-28 §4. D/C scores shown as `D/C`.

## 2. Active suppliers — service, data and tier

| ID | Supplier | Service used | Data held / access | Class. | Region / location | D/C | Tier | Owner |
|---|---|---|---|---|---|---|---|---|
| SUP-01 | Oracle Cloud Infrastructure | Production and staging hosting (tenancy `example-prod`) | All customer data, production secrets, logs | Restricted | India — ap-mumbai-1 | 3/3 | 1 | CTO |
| SUP-02 | Amazon Web Services | Encrypted backups and DR (account 1111-2222-3333) | Encrypted DB dumps, object data, log archive copy | Restricted | India — ap-south-1 | 3/3 | 1 | SRE lead |
| SUP-03 | Google Workspace | SSO/MFA identity provider, email, Drive, Chat | Staff identities, email, internal docs; support exports prohibited by AUP | Confidential | Global (no data-region control on our edition) | 3/3 | 1 | CTO |
| SUP-04 | GitHub (Enterprise Cloud) | Source code, Actions CI/CD, GHCR images | Source, IaC, CI secrets (OIDC preferred), build logs | Confidential | US/global | 3/3 | 1 | Head of Engineering |
| SUP-05 | Atlassian (Jira, Confluence) | Work tracking, ISMS documents, runbooks | Ticket metadata, internal docs, ISMS records; customer attachments prohibited | Confidential | {{Data residency setting}} | 2/2 | 2 | ISMS Manager |
| SUP-06 | PagerDuty | On-call scheduling and alert escalation | On-call names, phone numbers, alert text (no customer PII by template rule) | Internal | US | 2/3 | 1 | SRE lead |
| SUP-07 | {{Payroll provider}} | Payroll processing, payslips, statutory filings | Employee PII: PAN, Aadhaar-masked, bank accounts, salary | Confidential | India | 2/2 | 2 | HR manager |
| SUP-08 | {{SMS-OTP provider}} | One-time password SMS for ExampleCloud login | End-user mobile numbers, OTPs | Confidential | India (DLT-registered sender) | 3/3 | 1 | Head of Engineering |
| SUP-09 | {{Transactional email provider}} | Password reset, invoices and notification email | End-user email addresses, names, message content | Confidential | India region ({{confirm}}) | 3/3 | 1 | Head of Engineering |
| SUP-10 | {{MDM vendor}} | Laptop management, disk encryption escrow, remote wipe | Device inventory, recovery keys, user names; agent runs privileged on all laptops | Confidential | {{EU/US}} | 2/2 | 2 | CTO |
| SUP-12 | {{Penetration testing firm}} | Annual web/API and cloud configuration test | Time-boxed test accounts in staging; findings reports | Confidential | India | 2/1 | 2 | ISMS Manager |
| SUP-13 | {{Certified e-waste vendor}} | Secure disposal of laptops and drives | Wiped devices; certificates of destruction | Internal | Pune | 2/1 | 2 | CTO |
| SUP-14 | {{Accounting firm / software}} | Bookkeeping, GST and audit support | Invoices, customer billing names, bank statements | Confidential | India | 2/2 | 2 | Finance head |
| SUP-15 | {{Video messaging tool}} | Async screen recordings for engineering demos | Internal recordings; customer screens prohibited | Internal | US | 2/1 | 2 | Head of Engineering |
| SUP-16 | {{Office ISP}} | Pune office internet | No data access (traffic encrypted end to end) | – | Pune | 1/1 | 3 | CTO |
| SUP-17 | {{Diagram tool, free tier}} | Architecture diagrams (non-sensitive) | Public/Internal diagrams only, no credentials or IPs | Internal | US | 1/1 | 3 | SRE lead |
| SUP-18 | {{Domain registrar / DNS}} | Domain `example.co` registration and authoritative DNS | DNS records; account takeover would redirect traffic | Internal | Global | 1/3 | 1 | CTO |

> Note on SUP-15 and SUP-18: scores are applied strictly. SUP-15 holds Internal data (D = 2), so it is Tier 2 despite low criticality. SUP-18 holds no confidential data, but takeover of the registrar or DNS account would take ExampleCloud offline or enable convincing phishing (C = 3), so it is **Tier 1** — a supplier that a data-only tiering model would have missed. Office cleaning and building facilities have physical access only and are managed under A.7 (physical security), not in this register.

## 3. Assurance, contract terms and review dates

| ID | Assurance held (period / validity) | Last read | DPA | Breach notice | Data in India | Subproc. list | Audit right | Deletion on exit | Renewal | Last review | Next review |
|---|---|---|---|---|---|---|---|---|---|---|---|
| SUP-01 | SOC 2 Type II {{2025-04-01..2026-03-31}}, unqualified; ISO 27001 cert valid to {{2027}} | 2026-05-20 | Std DPA accepted | "Without undue delay" — GAP, accepted | Yes (region) | Published | Reports | Yes | {{2026-09}} | 2026-05-20 | 2027-05 |
| SUP-02 | SOC 2 Type II {{2025-04-01..2026-03-31}}; ISO 27001 (AWS Artifact) | 2026-05-08 | Std DPA (Service Terms) | "Without undue delay" — GAP, accepted | Yes (SCP) | Published | Reports | Yes | Monthly | 2026-03-11 | 2027-03 |
| SUP-03 | SOC 2 Type II, ISO 27001/27017/27018 (Compliance Reports Manager) | 2026-02-10 | Cloud DPA accepted 2024-11-20 | Per DPA — GAP on hours, accepted | No — gap accepted (no customer data by policy) | Published | Reports | Yes | {{2026-11}} | 2026-02-10 | 2027-02 |
| SUP-04 | SOC 2 Type II {{2025-04-01..2025-09-30}} + bridge letter to {{2026-03-31}} | 2026-04-12 | DPA accepted | Per DPA — GAP on hours, accepted | No — source code only, accepted | Published | Reports | Yes | {{2027-01}} | 2026-04-12 | 2027-04 |
| SUP-05 | SOC 2 Type II; ISO 27001 | 2025-12-03 | DPA {{version}} | Per DPA | {{Per setting}} | Published | Reports | Yes | 2027-02 | 2025-12-03 | 2027-12 |
| SUP-06 | SOC 2 Type II {{2024-10..2025-09}} | 2025-06-02 | DPA accepted | 48 h — deviation SEC-409 approved | No — no customer PII, accepted | Published | Reports | Yes | {{2026-07}} | 2025-06-02 | **2026-06 (due)** |
| SUP-07 | ISO 27001 cert valid to 2027-11-30 | 2026-04-18 | DPA v2 signed 2026-04-18 (RTP-17) | 24 h | Yes | 2 listed | Yes | 30 days + certificate | 2027-04 | 2026-04-18 | 2027-04 |
| SUP-08 | ISO 27001 cert valid to 2027-05; pen test letter 2025-11 | 2025-09-12 | DPA signed 2025-09-22 | 24 h (negotiated from 72 h) | Yes | Telecom operators listed | Yes | 30 days + certificate | 2026-09 | 2025-09-18 | 2026-09 |
| SUP-09 | SOC 2 Type II {{period}} | 2025-11-14 | DPA signed 2025-11-14 | 24 h | {{Yes — India region}} | Published | Reports | Yes | 2026-11 | 2025-11-14 | 2026-11 |
| SUP-10 | ISO 27001 cert; SOC 2 Type II {{period}} | 2025-08-20 | DPA accepted | 72 h — GAP, accepted (no customer data on laptops by policy) | No — accepted | Published | Reports | Yes | 2026-08 | 2025-08-20 | 2027-08 |
| SUP-12 | CERT-In empanelment {{confirm}}; NDA; tester CVs | 2025-10-01 | NDA + SoW | 24 h | Yes | None allowed | n/a | Reports deleted 90 days after delivery + certificate | Per engagement | 2025-10-01 | 2027-10 |
| SUP-13 | Authorisation under e-waste rules {{licence no.}}; certificates of destruction | 2026-02-03 | Service agreement | n/a | Yes | None | Site visit allowed | Destruction certificates per batch | 2027-02 | 2026-02-03 | 2028-02 |
| SUP-14 | Questionnaire (Annex A) 2025-07; professional confidentiality | 2025-07-10 | DPA signed 2025-07-10 | 24 h | Yes | 1 (cloud accounting) | Yes | 30 days | 2026-07 | 2025-07-10 | 2027-07 |
| SUP-15 | SOC 2 Type II {{period}} | 2026-03-28 | DPA accepted | Per DPA | No — Internal data only | Published | Reports | Yes | 2027-03 | 2026-03-28 | 2028-03 |
| SUP-16 | – | – | – | – | – | – | – | – | 2026-12 | At renewal | At renewal |
| SUP-17 | – | – | – | – | – | – | – | – | Free | At renewal | At renewal |
| SUP-18 | {{Registrar security features: registry lock, MFA}} | 2026-06-15 | Std terms | – | – | – | – | – | 2027-03 | 2026-06-15 | 2027-06 |

## 4. Integrations and access granted

| ID | How we connect | Our users | Supplier access to our systems | Secrets / keys | Where stored |
|---|---|---|---|---|---|
| SUP-01 | Console via Workspace SSO; Terraform via OIDC from Actions | 9 engineers | None (provider ops under its controls) | API signing keys for break-glass only | OCI Vault / sealed envelope |
| SUP-02 | IAM Identity Center via Workspace SSO | 3 (SRE) | None | No IAM user keys; OIDC role for backups | n/a |
| SUP-04 | SAML SSO + 2FA enforced on org `example-co` | 22 | GitHub support only on request | Actions OIDC; 2 deploy keys | GitHub encrypted secrets |
| SUP-06 | SAML SSO | 12 on-call | None | Events API integration key | OCI Vault |
| SUP-07 | Supplier portal, MFA, HR manager + Finance head only | 2 | None | – | Password manager |
| SUP-08 | REST API from ExampleCloud, source IP allow-list | – | None | API key (rotated 90 days) | OCI Vault |
| SUP-09 | SMTP/API with DKIM/SPF | – | None | API key (rotated 90 days) | OCI Vault |
| SUP-10 | Admin console via SAML SSO | 2 | Vendor support with approval only | APNs/enrolment certificates | Password manager |
| SUP-12 | Named test accounts in staging, VPN from tester IPs | – | Staging, time-limited (expires end of engagement) | Test credentials | Shared once via password manager |

## 5. Supplier risks and accepted gaps

| Ref | Supplier | Risk / gap | Score (L×I) | Treatment | Owner | Link |
|---|---|---|---|---|---|---|
| SR-1 | SUP-01 OCI | Region-wide outage of ap-mumbai-1 exceeds SLA (single region) | 2×5 = 10 → 2×4 = 8 | DR rebuild in AWS, RTO 24 h, annual test | CTO | R-009, RTP-12 |
| SR-2 | SUP-01/02 | No fixed breach-notice hours in hyperscaler terms | 2×3 = 6 | Accept; own detection via Cloud Guard, CloudTrail/GuardDuty, provider security bulletins | CTO | A.5.20 review |
| SR-3 | SUP-07 Payroll | Breach exposes employee PII and bank details | 2×3 = 6 | DPA with 24 h notice, annual questionnaire; accepted | HR manager | R-012, RTP-17 |
| SR-4 | SUP-03 Google | Concentration — SSO, email and docs on one provider; account lockout stops work | 2×4 = 8 | Break-glass super-admin with hardware keys; offline copy of on-call runbooks; accept | CTO | R-001 |
| SR-5 | SUP-08 SMS-OTP | SMS second factor interceptable (SIM swap) | 3×3 = 9 | Offer WebAuthn to customers; rate limiting; accept residual | Head of Engineering | — |
| SR-6 | SUP-06 PagerDuty | 48 h breach notice; data in US | 2×2 = 4 | No customer PII in alerts (template rule, quarterly check); accepted | SRE lead | SEC-409 |
| SR-7 | SUP-10 MDM | Compromised vendor could push malicious code to all laptops | 1×4 = 4 | Admin console SSO + hardware MFA, vendor advisories monitored, EDR on laptops | CTO | SEC-449 |
| SR-8 | SUP-04 GitHub | Compromised third-party Action in CI | 2×4 = 8 → 1×4 = 4 | SHA pinning, allow list, read-only token default, OIDC | Head of Engineering | A.5.21, R-004 |

## 6. Exited suppliers

| ID | Supplier | Service | Exit date | Reason | Access removed | Data returned / deleted | Evidence |
|---|---|---|---|---|---|---|---|
| SUP-11 | {{Old helpdesk tool}} | Customer support ticketing | 2025-11-21 | Replaced by Jira Service Management | SSO app removed 2025-10-30; API token revoked | 2,140 tickets exported; deletion certificate 2025-11-21 | SEC-399 |

## 7. Requests rejected (last 12 months)

| Request | Tool | Reason | Ticket |
|---|---|---|---|
| 2025-10-02 | AI meeting-notes tool for customer calls | Recordings stored in US, no DPA, training on customer content by default | SEC-388 |
| 2026-02-19 | Browser PDF converter extension | Reads all page content; no company information available | SEC-421 |

## 8. Reconciliation log

| Date | Sources checked | Differences | Resolution | By |
|---|---|---|---|---|
| {{2026-06-15}} | Payments, card, OAuth, GitHub apps, SSO | SUP-17 unregistered; 2 personal OAuth grants (calendar plug-ins) | SUP-17 registered Tier 3; grants revoked | ISMS Manager |
| {{2026-03-28}} | Same | 3 unregistered (PDF merger OAuth, video tool, uptime badge app) | Revoked / SUP-15 registered / removed | ISMS Manager |
| {{2025-12-20}} | Same | None | — | ISMS Manager |

## Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{2026-Q2}} | {{2026-06-18}} | Quarterly reconciliation; SUP-17 and SUP-18 added; PagerDuty review due | CTO |
| {{2026-Q1}} | {{2026-03-30}} | SUP-15 added; payroll DPA v2 recorded | CTO |
| {{2025-Q4}} | {{2025-12-22}} | SUP-11 exited; SUP-09 added | CTO |
| {{1.0}} | {{2025-03-15}} | First register built from finance and SSO data | CTO |
