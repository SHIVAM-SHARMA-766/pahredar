---
slug: legal-register
title: Legal, Regulatory and Contractual Requirements Register
kind: register
mandatory: false
clauses: ["4.2"]
controls: ["A.5.31", "A.5.32", "A.5.33", "A.5.34", "A.5.20", "A.5.24", "A.8.15", "A.8.17", "A.8.24"]
owner: ISMS Manager
approver: CEO
review: Quarterly legal-change review; full review with external counsel annually; immediately when a new law, regulator direction, market or major customer contract is added
purpose: Lists every law, regulation, regulator direction and contract that places information security or privacy obligations on the organisation, says in plain words what each requires, who owns it, how it is met and where the evidence is, and records how the list is kept current.
audience: ISMS Manager, CEO, CTO, Finance head, HR manager, Sales (contract review), internal and external auditors
tips:
  - Write each requirement as what it obliges you to do, in your own words — a statute name alone tells nobody what to do.
  - Contracts usually carry stricter and more specific security obligations than law; extract them into the contract obligations matrix and keep the strictest commitment visible.
  - Record legal advice on grey areas (role under DPDP, CERT-In service provider status, GDPR reach) with the date and the conclusion, so the decision is not re-litigated every audit.
  - This register is a management tool, not legal advice — have counsel review it once a year and after major changes.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business in Pune selling ExampleCloud. Replace everything in `{{double braces}}` and every Example Co detail with your own. Legal descriptions are short summaries for ISMS purposes, not legal advice; dates, thresholds and penalties must be confirmed with qualified counsel and the current official texts.

# Legal, Regulatory and Contractual Requirements Register

| | |
|---|---|
| Document ID | ISMS-DOC-34 |
| Version | {{2.3}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-10-20}} |
| Classification | Internal |
| Next review | {{2027-01-15}} (quarterly) |

## 1. Purpose

Example Co must know which legal, statutory, regulatory and contractual requirements apply to its information and systems, and must show how each is met. This register is the single list of those requirements. It feeds the context register (ISMS-DOC-02), the risk register (ISMS-DOC-07), the Statement of Applicability (ISMS-DOC-06), the retention schedule (ISMS-DOC-13 §10) and the Privacy Policy (ISMS-DOC-35).

## 2. Scope

- All Example Co operations in India (Pune office, remote staff) and the ExampleCloud service hosted in OCI `example-prod` (ap-mumbai-1) with backups in AWS (ap-south-1).
- Customers in India and the European Union (one EU customer since {{2026-03}}).
- Statutes, rules, regulator directions, sector requirements that flow down through customer contracts, standards Example Co is contractually bound to, and contracts with customers and suppliers.

## 3. Roles

| Role | Responsibility |
|---|---|
| ISMS Manager | Owns the register; runs the quarterly legal-change review; links rows to risks, SoA and evidence |
| CEO | Owns privacy and contractual obligations; approves the register; engages external counsel |
| CTO | Owns technical obligations (logging, encryption, data location) and checks feasibility of new contract terms |
| Finance head | Owns company, tax and GST record obligations |
| HR manager | Owns employment-related obligations and staff personal data |
| Sales / Support lead | Route every non-standard security clause to the ISMS Manager before signature |
| External counsel ({{law firm}}) | Annual review; opinions on interpretation questions |

## 4. How the register is kept current

| Source | What we watch for | Who | How often |
|---|---|---|---|
| CERT-In website, directions and advisories | New or amended directions, FAQs, reporting formats | ISMS Manager | Monthly, plus Pahredar advisories feed |
| MeitY and e-Gazette notifications | DPDP Rules commencement, amendments, IT Act rules | CEO (with counsel bulletin) | Monthly |
| Data Protection Board of India | Procedures, breach intimation forms, guidance | CEO | Quarterly |
| Counsel technology-law bulletin | Case law and new obligations | CEO | Quarterly |
| CRM contract report | Newly signed or renewed customer contracts with security terms | ISMS Manager | Monthly |
| Supplier register | Supplier terms changes, sub-processor changes | ISMS Manager | Quarterly |
| Customer notices | Regulated customers' new vendor requirements (RBI, SEBI, IRDAI flow-downs) | Support lead → ISMS Manager | Per event |

Each quarterly review produces minutes listing sources checked, changes found, rows changed and Jira tickets raised (label `legal-change`). A change to any row with a "how met" impact triggers an update of the affected policy, risk or control.

## 5. Register

Status: **M** = met, **P** = partially met (action open), **A** = assessed not applicable (reason given).

| ID | Requirement (own words) | Source | Applicability | Owner | How met | Evidence | Status | Review date |
|---|---|---|---|---|---|---|---|---|
| L-01 | Implement and maintain reasonable security practices and procedures for sensitive personal data; liable to compensate for wrongful loss caused by negligence | IT Act 2000 s.43A; IT (Reasonable Security Practices and SPDI) Rules 2011 | Applies until superseded on full commencement of the DPDP Act (which omits s.43A) | CEO | ISO/IEC 27001 ISMS (named in the Rules as an acceptable standard); Privacy Policy | ISO certificate, SoA, Privacy Policy | M | {{2026-10-15}} |
| L-02 | Do not disclose personal information obtained under a lawful contract without consent, with intent to cause wrongful loss | IT Act 2000 s.72A | Applies — we hold customer data under contract | CEO | Confidentiality in employment and supplier contracts; access control; DLP on Workspace | Signed agreements; access reviews | M | {{2026-10-15}} |
| L-03 | Report specified types of cyber incidents to CERT-In within 6 hours of noticing them, in the prescribed format | CERT-In Directions under s.70B(6), 28 Apr 2022 | Applies to all body corporates in India | ISMS Manager | Incident Response Plan §6 (ISMS-DOC-31); PagerDuty "CERT-In clock"; draft templates | Incident register CERT-In column; submissions | M | {{2026-10-15}} |
| L-04 | Keep logs of all ICT systems securely for a rolling 180 days within India and produce them to CERT-In on request | CERT-In Directions 2022 | Applies | SRE lead | OCI Logging 180 d + `audit-log-archive` (Mumbai) 365 d with retention rule; SaaS audit logs exported weekly | Quarterly retention check output | M | {{2026-10-15}} |
| L-05 | Synchronise system clocks with NIC or NPL NTP servers (or sources traceable to them) | CERT-In Directions 2022 | Applies | SRE lead | chrony on all VMs points to samay1/samay2.nic.in; OCI and AWS time services traceable | `chronyc sources` output quarterly | M | {{2026-10-15}} |
| L-06 | Designate a point of contact to interface with CERT-In and inform CERT-In of it | CERT-In Directions 2022 | Applies | ISMS Manager | ISMS Manager designated, CTO backup | Submission acknowledgement | M | {{2026-10-15}} |
| L-07 | Keep subscriber/customer KYC and transaction records for 5 years | CERT-In Directions 2022 (for data centres, VPS, cloud, VPN providers) | **A** — counsel view {{2026-02-10}}: Example Co is a SaaS application provider, not an infrastructure/VPS/cloud service provider as described; re-assess if we start selling hosting or VPN | CEO | Not applicable (assessed); customer records kept per L-14 anyway | Counsel memo | A | {{2026-10-15}} |
| L-08 | As Data Fiduciary: give itemised notice, rely on valid consent or a legitimate use, limit use to the purpose, keep data accurate, erase when purpose is served, publish a contact, handle grievances | DPDP Act 2023 ss.4–8; DPDP Rules 2025 (phased commencement; most duties apply ~18 months after notification) | Applies to staff, candidates, leads and customer admin contacts | CEO | Privacy Policy (ISMS-DOC-35); record of processing; notices; privacy@ queue | RoPA, notices, consent log, DPR log | P (consent log for events form — ISMS-512, due {{2026-12-31}}) | {{2026-10-15}} |
| L-09 | Take reasonable security safeguards to prevent personal data breach, including those listed in the Rules (encryption/masking, access control, logging and monitoring, backups, retention of logs for at least a year, processor contracts) | DPDP Act s.8(5); DPDP Rules 2025 (security safeguards) | Applies to all personal data we control and, through contracts, to data we process | CTO | ISMS controls A.5.15, A.8.5, A.8.12, A.8.13, A.8.15, A.8.24 | SoA, configuration evidence | M | {{2026-10-15}} |
| L-10 | Intimate each personal data breach to the Data Protection Board and each affected Data Principal; detailed report to the Board within the time set by the Rules (72 h) | DPDP Act s.8(6); DPDP Rules 2025 | Applies as fiduciary; as processor we must enable customers to meet it (contract) | CEO | IRP §7 breach decision and notice templates; customer notice within contract time | Incident register privacy columns; notice copies | M | {{2026-10-15}} |
| L-11 | For children (under 18): obtain verifiable parental consent; no tracking, behavioural monitoring or targeted advertising directed at children | DPDP Act s.9; DPDP Rules 2025 | **Partly** — we do not target children; two edtech customers may load student data (we are processor) | CEO | Customer DPA clause; analytics disabled for tenants flagged "minors"; PIA-2026-05 | DPA; tenant flag config | M | {{2026-10-15}} |
| L-12 | Additional duties if notified as a Significant Data Fiduciary (DPO in India, independent data audit, periodic DPIA) | DPDP Act s.10 | **A** — not notified; re-check each review as volume of customer data grows | CEO | Monitoring only; DPIA-style PIAs already run (ISMS-DOC-35 §8) | Review minutes | A | {{2026-10-15}} |
| L-13 | Keep books of account and relevant papers for 8 years, accessible in India, with daily backup of electronic books on servers in India | Companies Act 2013 s.128; Companies (Accounts) Rules 2014 r.3 | Applies | Finance head | Accounting system (India-hosted) + daily backup; retention ISMS-REC-15 | Backup report; retention schedule | M | {{2026-10-15}} |
| L-14 | Keep GST accounts and records for 72 months from the due date of the annual return | CGST Act 2017 s.36 | Applies | Finance head | Accounting system retention; ISMS-REC-15 (8 years covers it) | Retention schedule | M | {{2026-10-15}} |
| L-15 | Electronic records produced as evidence need a certificate describing the record and the device/system that produced it | Bharatiya Sakshya Adhiniyam 2023 s.63 (replaces Evidence Act s.65B) | Applies when logs or records are used in proceedings | ISMS Manager | Evidence hashing and chain-of-custody steps in IRP; certificate template | Evidence manifest | M | {{2026-10-15}} |
| L-16 | Employer owns copyright in works made by employees in the course of employment; assignments from contractors must be in writing | Copyright Act 1957 ss.17, 18, 19 | Applies — product code is written by employees and contractors | HR manager | IP assignment in employment and contractor templates | Signed agreements report (A.5.32) | M | {{2026-10-15}} |
| L-17 | Comply with licence conditions of open-source and commercial software we use and distribute | Licence terms (Apache-2.0, MIT, GPL/AGPL, vendor EULAs); Copyright Act 1957 | Applies | Head of Engineering | Open-source licence policy; CI licence gate; licence register | SBOM licence report; licence register | M | {{2026-10-15}} |
| L-18 | Export of dual-use items including certain information security / cryptography items requires assessment and, where listed, authorisation | Foreign Trade (Development and Regulation) Act 1992; SCOMET list Category 8; for US-origin software, US EAR (5D002) | Assessed — ExampleCloud uses standard TLS/AES in a SaaS (no product shipped); on-prem agent uses mass-market crypto | CTO | Annual export assessment note; no listed items exported | Assessment note {{2026-02}} | M | {{2026-10-15}} |
| L-19 | Act on government blocking/takedown and information requests only through the lawful process; publish grievance contact if acting as an intermediary | IT Act s.69, s.69A, s.79; IT (Intermediary Guidelines) Rules 2021 | Assessed — ExampleCloud hosts customers' business data, not public user content; counsel view: limited intermediary obligations | CEO | Law-enforcement request procedure (Support runbook RB-21) | Request log (0 in 2026) | M | {{2026-10-15}} |
| L-20 | As processor of EU residents' data: process only on documented instructions, ensure confidentiality, security, sub-processor controls, assist with rights and breach notification, delete or return at end, allow audits; lawful transfer mechanism | GDPR Art. 28, 32, 33, 44–46 (applies via contract with EU Customer C and potentially directly under Art. 3(2)) | Applies to EU Customer C's tenant | CEO | DPA with Art. 28 terms; Standard Contractual Clauses (module 2/3); breach notice ≤ 48 h | Signed DPA and SCCs; sub-processor list | M | {{2026-10-15}} |
| L-21 | Bank A MSA: breach notice within 6 h, India-only data including backups, annual third-party pen test with summary, audit right on 30 days' notice, deletion within 30 days of exit with certificate | Bank A MSA §12 and Security Schedule (2026) — flow-down of RBI outsourcing / IT governance expectations | Applies to Bank A tenant (strictest terms set the baseline for all) | CEO | IRP customer notice step; DR in ap-south-1; annual pen test; tenant deletion runbook RB-15 | Obligations matrix; pen test PT-2026-03; backup bucket locations | M | {{2026-10-20}} |
| L-22 | Standard customer terms: 99.9% monthly availability, 48 h breach notice, data in India, sub-processor notice 30 days, deletion within 30 days | Example Co MSA v4 + DPA v3 | All customers on standard paper | CTO | Monitoring and SLO reporting; IRP; sub-processor page | SLO reports; DPA; notices | M | {{2026-10-15}} |
| L-23 | Supplier obligations: payroll provider and other processors must protect our employee and customer data, notify breaches within 24 h and delete data at exit | Supplier DPAs (e.g. {{Payroll provider}} DPA signed 2026-04-30, RTP-17) | Applies to all processors in the supplier register | ISMS Manager | Supplier Security Policy (ISMS-DOC-28); annual supplier review | Supplier register DPA column | P (1 supplier DPA pending — CA-2026-012) | {{2026-10-15}} |
| L-24 | Maintain ISO/IEC 27001 certification as promised in customer contracts and keep certificate scope matching what we sell | Customer contracts (9 customers) | Applies | ISMS Manager | ISMS; certification audits | Certificate; audit reports | M | {{2026-10-15}} |

## 6. Contract obligations matrix (summary of strictest commitments)

The full matrix is maintained in the contract drive; this summary shows the commitment each control must meet.

| Obligation | Strictest commitment | Customer | Control that delivers it |
|---|---|---|---|
| Breach notification to customer | 6 h | Bank A | IRP §7 customer notice step, PagerDuty escalation |
| Data location | India only, including backups and logs | Bank A, standard terms | OCI ap-mumbai-1, AWS ap-south-1, log archive in Mumbai |
| Penetration test | Annual, third party, summary shared | Bank A + 8 others | Independent review plan (A.5.35) |
| Audit right | On-site/remote audit, 30 days' notice | Bank A, EU Customer C | Audit hosting procedure |
| Deletion at exit | 30 days with certificate | Bank A, standard terms | Tenant deletion runbook RB-15 |
| Sub-processor change notice | 30 days with objection right | EU Customer C | Sub-processor page + email list |
| Availability | 99.9% monthly | All | SLO monitoring, DR plan (ISMS-DOC-33) |

## 7. Grey areas and legal advice

| Question | Conclusion | Advice from / date | Re-check trigger |
|---|---|---|---|
| Our role under DPDP for ExampleCloud end-user data | Data Processor acting for customers; Data Fiduciary for own staff, leads, customer admin contacts | {{Law firm}}, memo {{2026-02-10}} | Product changes where we decide purposes (e.g. analytics on end-user data) |
| CERT-In 5-year KYC obligation (L-07) | Not applicable to a SaaS application provider | {{Law firm}}, memo {{2026-02-10}} | Selling hosting, VPS or VPN |
| GDPR reach | Applies to EU Customer C's tenant through Art. 28 contract; direct applicability possible — act as if it applies | {{Law firm}}, email {{2026-03-04}} | New EU customers or EU marketing |
| Significant Data Fiduciary | Not notified; low likelihood at current scale | Internal assessment, reviewed by counsel {{2026-10}} | Government notification; large growth in end-user volumes |

## 8. Changes since last version

| Date | Change | Ticket |
|---|---|---|
| {{2026-10-20}} | L-21 added (Bank A MSA, 6 h breach notice and India-only backups) | ISMS-518 |
| {{2026-10-15}} | L-08/L-09/L-10 updated for DPDP Rules 2025 commencement plan; gap plan raised | ISMS-512 |
| {{2026-07-12}} | L-15 updated — Evidence Act s.65B replaced by BSA 2023 s.63 | ISMS-471 |
| {{2026-03-04}} | L-20 added (GDPR via EU Customer C) | ISMS-430 |

## 9. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{2.3}} | {{2026-10-20}} | Q3 legal-change review; Bank A obligations; DPDP Rules plan | CEO |
| {{2.2}} | {{2026-07-12}} | BSA 2023 reference; annual counsel review | CEO |
| {{2.0}} | {{2026-03-04}} | Restructured with how-met/evidence columns; GDPR added | CEO |
| {{1.0}} | {{2024-11-20}} | First issue | CEO |
