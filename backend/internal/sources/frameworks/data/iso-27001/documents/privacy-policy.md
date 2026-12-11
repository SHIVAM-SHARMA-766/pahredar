---
slug: privacy-policy
title: Personal Data Protection Policy (internal)
kind: policy
mandatory: false
clauses: []
controls: ["A.5.34", "A.5.33", "A.5.12", "A.5.14", "A.5.24", "A.5.26", "A.8.10", "A.8.11", "A.8.33"]
owner: ISMS Manager (privacy lead)
approver: CEO
review: Annually, and when privacy law or rules change (e.g. DPDP Rules commencement stages), when a new category of personal data or processing is introduced, or after a personal data breach
purpose: Sets the internal rules for protecting personal data at Example Co in line with the Digital Personal Data Protection Act 2023 and DPDP Rules 2025, IT Act obligations and customer contracts — roles, the personal data inventory, notices and consent, purpose and retention limits, safeguards, Data Principal rights with response times, processors, privacy impact assessments, children's data and personal data breach steps.
audience: All staff and contractors; especially Engineering, SRE, Support, Sales/Marketing and HR, who handle personal data daily
tips:
  - This is the internal policy, not the public privacy notice — keep the two consistent, and make the public notices short, itemised and plain.
  - Decide the fiduciary-or-processor role for every processing activity first; most other rules (who notifies, who answers requests) follow from it.
  - Set internal response times shorter than the legal maximum so there is slack for verification and escalation.
  - Link every rule to something checkable — the record of processing, a consent log, a ticket queue, a masking job — so compliance can be shown.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business in Pune selling ExampleCloud. Replace everything in `{{double braces}}` and every Example Co detail with your own. Legal points are short summaries for policy purposes; confirm current DPDP Rules commencement dates, time limits and forms with counsel.

# Personal Data Protection Policy (internal)

| | |
|---|---|
| Document ID | ISMS-DOC-35 |
| Version | {{2.0}} |
| Owner | {{ISMS Manager}} (privacy lead) |
| Approved by | {{CEO}} on {{2026-08-25}} |
| Classification | Internal |
| Next review | {{2027-08-25}} |

## 1. Purpose

Example Co handles personal data about its own staff and prospects, and on behalf of customers about their end users in ExampleCloud. This policy sets out how we protect that data and respect the rights of the people it describes, so that we meet the Digital Personal Data Protection Act 2023 (DPDP Act) and DPDP Rules 2025, section 43A of the IT Act while it remains in force, the GDPR where it applies to EU customers' data, and the privacy terms of our contracts.

## 2. Scope

All personal data processed by Example Co in any form — in ExampleCloud, internal systems (Google Workspace, Jira/Confluence, GitHub, CRM, HRIS, payroll provider, support desk), laptops, paper and backups — by employees, contractors and processors acting for us.

## 3. Key terms (as used in this policy)

| Term | Meaning here |
|---|---|
| Personal data | Any data about an individual who can be identified by or from it |
| Data Principal | The individual the data is about (for a child, includes the parent or lawful guardian) |
| Data Fiduciary | The party that decides why and how personal data is processed |
| Data Processor | The party that processes personal data on behalf of a Data Fiduciary |
| Personal data breach | Any unauthorised processing, accidental disclosure, acquisition, sharing, use, alteration, destruction or loss of access to personal data that compromises its confidentiality, integrity or availability |
| Board | The Data Protection Board of India |

## 4. Our roles

| Processing | Example Co role | Consequence |
|---|---|---|
| Employees, contractors, candidates | Data Fiduciary | We give notice, rely on legitimate use for employment or on consent, answer rights requests, notify breaches to the Board and individuals |
| Website leads, event sign-ups, newsletter | Data Fiduciary | Consent-based; withdrawal must be as easy as giving consent |
| Customer admin and billing contacts | Data Fiduciary | Contract performance; notice in customer onboarding |
| End-user data inside ExampleCloud tenants | **Data Processor** for the customer | We act only on the customer's documented instructions (MSA + DPA); we notify the **customer** of breaches within the contract time; we forward rights requests to the customer |
| Support tickets containing end-user data | Data Processor | As above; minimise screenshots and attachments |

Role decisions were confirmed by counsel on {{2026-02-10}} (Legal Register ISMS-DOC-34, §7). Any new processing where Example Co would decide the purpose of end-user data (for example product analytics on end-user behaviour) requires a fresh role assessment and a privacy impact assessment before it starts.

## 5. Responsibilities

| Role | Responsibilities |
|---|---|
| CEO | Accountable for compliance; approves this policy; decides on Board intimation and individual notices for fiduciary breaches; engages counsel |
| ISMS Manager (privacy lead) | Maintains the record of processing, notices and PIA process; published privacy contact; trains staff; reports privacy metrics to management review |
| CTO | Technical safeguards, data location, masking, erasure automation; approves PIAs for product changes |
| Head of Engineering | Privacy by design in features; consent capture; no production data in non-production |
| SRE lead | Access control, logging, backups and their expiry, breach investigation support |
| Support lead | Data Principal request queue; customer redirection for processor requests; support data hygiene |
| HR manager | Staff and candidate data, HR notices, retention of HR records |
| Sales / Marketing | Lawful lead collection; consent records; no purchased lists without verified consent |
| All staff | Follow this policy; report suspected breaches immediately via #security or PagerDuty "Security" |

A Data Protection Officer based in India will be appointed if Example Co is notified as a Significant Data Fiduciary (Legal Register L-12).

## 6. Personal data inventory (record of processing)

The ISMS Manager keeps a record of processing activities (RoPA) in Confluence `ISMS / Privacy / RoPA`, built from the asset inventory (ISMS-DOC-22). Every activity has: ID, description, role, Data Principals, data categories, purpose, lawful ground, systems, processors, storage location, retention, safeguards and owner. It is reviewed every year and whenever a PIA approves a change.

| ID | Activity | Role | Principals | Data | Purpose | Ground | Systems / processors | Location | Retention |
|---|---|---|---|---|---|---|---|---|---|
| P-01 | Payroll and HR administration | Fiduciary | Employees | Identity, PAN, Aadhaar (masked), bank, salary, attendance | Employment | Legitimate use (employment) | HRIS, {{Payroll provider}} | India | Employment + 7 y |
| P-02 | Recruitment | Fiduciary | Candidates | CV, contact, interview notes | Hiring | Consent (application) | ATS | India | 6 months if not hired |
| P-03 | Laptop and account security monitoring | Fiduciary | Staff | Device telemetry, sign-in logs | Security of systems | Legitimate use (employment); notice in AUP | MDM, Google Workspace, OCI logs | India / vendor | 365 days |
| P-04 | Website leads and newsletter | Fiduciary | Prospects | Name, work email, company, consent record | Sales follow-up, newsletter | Consent (itemised) | CRM, email platform | India / US (vendor) | 2 y from last contact |
| P-05 | Customer admin and billing contacts | Fiduciary | Customer staff | Name, email, phone | Contract performance | Contract / legitimate use | CRM, accounting | India | Contract + 8 y (invoices) |
| P-09 | ExampleCloud end-user records | Processor | Customers' end users | Name, email, phone, activity data | Provide ExampleCloud per contract | Customer's ground | OCI prod Mumbai; AWS backups Mumbai | India only | Contract + 30 d; backups 35 d rolling |
| P-11 | Customer support | Processor (end users) / Fiduciary (admins) | Customer admins, end users | Ticket content, screenshots | Support | Contract | Support desk | India | 2 y |
| P-12 | Office access and CCTV (Pune) | Fiduciary | Staff, visitors | Images, visitor log | Physical security | Legitimate use; signage notice | NVR, reception system | Pune office | CCTV 30 d; log 1 y |

## 7. Rules for processing

### 7.1 Notice and consent (fiduciary processing)

1. Before or when collecting personal data on the basis of consent, give a notice in clear and plain language that itemises the data, each purpose, how to withdraw consent, how to exercise rights and complain to the Board, and the privacy contact. Notices are available in English and, on request, in other languages listed in the Eighth Schedule of the Constitution.
2. Consent must be a clear affirmative action for each specified purpose — no pre-ticked boxes, no bundling unrelated purposes, no consent as a condition for things that do not need the data.
3. Consent records keep: principal identifier (hashed where possible), notice version, purposes, action (granted/withdrawn), timestamp and channel. Retained for the life of the consent plus 3 years.
4. Withdrawal must be as easy as giving consent (unsubscribe link, account setting or privacy@). Processing for that purpose stops within 7 days of withdrawal.
5. Staff data processed for employment relies on legitimate use; staff are informed through the employee handbook privacy section and the Acceptable Use Policy (ISMS-DOC-23).

### 7.2 Purpose, minimisation and accuracy

1. Collect only what the stated purpose needs. New fields that collect personal data require Head of Engineering approval and a RoPA update.
2. Do not reuse personal data for a new purpose without a new ground (fresh notice and consent, or a confirmed legitimate use).
3. Correct inaccurate data promptly when we learn of it, especially where it is used for decisions about the person or shared with others.

### 7.3 Security safeguards

Personal data is protected by the ISMS controls in the Statement of Applicability, in particular:

| Safeguard | Implementation |
|---|---|
| Access control | Least privilege via Google SSO + MFA; production data access only through break-glass with ticket (ISMS-DOC-26, ISMS-DOC-27) |
| Encryption | TLS 1.2+ in transit; OCI block/object storage encryption with customer-managed keys for prod; encrypted backups in AWS |
| Masking | Production personal data must not be used in development, test or staging; restores into non-production must pass the `mask-pii` job (pipeline guard enforces this) |
| Logging and monitoring | Access to personal data stores logged; logs kept 365 days in India (satisfies CERT-In 180 days and the DPDP Rules one-year log requirement) |
| Backups | 35-day rolling backups with Object Lock; erasure is honoured when backups expire |
| Endpoint | MDM-managed laptops with disk encryption; no customer data exports to local disk except via approved support workflow, deleted within 7 days |
| Transfers | Personal data shared externally only via approved channels (Information Transfer Policy ISMS-DOC-25) |

### 7.4 Retention and erasure

1. Personal data is kept only for the periods in the retention schedule (ISMS-DOC-13 §10) and the RoPA, then erased or anonymised.
2. Erasure covers all copies — application database, search index, analytics, support tool, exports — and backups expire on their normal cycle (maximum 35 days daily, monthly snapshots containing personal data 12 months) without being restored for other purposes.
3. Customer tenant data is deleted within 30 days of contract end (runbook RB-15) and a deletion certificate is provided on request.

## 8. Privacy impact assessment (PIA)

A PIA is required before: a new product feature that collects new personal data categories or uses existing data for a new purpose; any processing of children's data; new tracking, profiling or session-recording technology; a new processor handling personal data; moving personal data to a new country; large-scale processing of sensitive categories (financial, health, biometric, government IDs).

The PIA template (Confluence `ISMS / Privacy / PIA`) records: description and purpose; data and principals; necessity and proportionality; role; risks to individuals (likelihood × impact using the risk methodology scales, ISMS-DOC-05); safeguards; residual risk; decision and approver (CTO for product changes, CEO for High residual risk). PIAs are reviewed when the processing changes.

| PIA | Change | Residual risk | Decision | Approver | Date |
|---|---|---|---|---|---|
| PIA-2026-03 | Session replay in ExampleCloud web app | Medium → Low | Approved with input masking, 30-day retention, tenant opt-in | CTO | {{2026-07-11}} |
| PIA-2026-05 | Edtech customers loading student data | High → Medium | Approved: analytics disabled for "minors" tenants, DPA clause on parental consent | CEO | {{2026-08-02}} |

## 9. Children's data

Example Co does not knowingly collect children's data as a fiduciary. Where customers load data about children into ExampleCloud, the customer is responsible for verifiable parental consent; Example Co (as processor) disables analytics, tracking and any behavioural features for tenants flagged "minors", and the DPA records these obligations. Any proposal to process children's data as a fiduciary requires a PIA and CEO approval.

## 10. Data Principal rights

| Right | What we do |
|---|---|
| Access (summary of data and processing, identities of those it was shared with) | Provide a summary from the RoPA systems |
| Correction, completion, updating | Correct in all systems; inform recipients where relevant |
| Erasure | Erase unless retention is required by law (e.g. invoices); explain any retained data and the reason |
| Grievance redressal | Investigate and respond; tell the person they may complain to the Board if dissatisfied |
| Nomination | Record a nominee to exercise rights on death or incapacity |
| Withdrawal of consent | Stop processing for that purpose (§7.1) |

### 10.1 Handling procedure and response times

| Step | Action | Internal time limit |
|---|---|---|
| 1 | Request arrives at privacy@example.co, in-app form or any staff member — forward to the Jira Service Management queue `DPR` | Same business day |
| 2 | Acknowledge receipt (template DPR-ACK) | 2 business days |
| 3 | Decide role: if processor data, forward to the customer (template DPR-REDIRECT) and close as redirected | 2 business days |
| 4 | Verify identity proportionately (reply from registered email, signed-in session; never request more ID than needed) | 3 business days |
| 5 | Locate data using the RoPA; action the request; record systems searched | — |
| 6 | Respond in writing with outcome and escalation route to the Board | **30 days** from receipt (well within the maximum allowed by the Rules) |
| 7 | Close ticket with evidence; monthly SLA report to ISMS Manager | — |

Requests are never refused because they are inconvenient; refusals (e.g. a legal retention duty) are approved by the ISMS Manager and explained.

## 11. Processors and sub-processors

1. Example Co engages a processor only under a written contract (DPA) requiring: processing only on our instructions; confidentiality; security safeguards at least equal to ours; breach notice to us within 24 hours; sub-processors only with our approval; assistance with rights and breaches; deletion or return at end; audit or assurance reports.
2. Processors are recorded in the supplier register (ISMS-DOC-29) with DPA status and data location; reviewed yearly under the Supplier Security Policy (ISMS-DOC-28).
3. As a processor ourselves, we publish a sub-processor list for customers and give 30 days' notice of changes (EU Customer C has an objection right).
4. Transfers of personal data outside India are permitted only to countries not restricted by the Government under the DPDP Act and, for EU data, under Standard Contractual Clauses; ExampleCloud customer data stays in India by contract.

## 12. Personal data breach procedure

Breaches are handled under the Incident Response Plan (ISMS-DOC-31); this section adds the privacy steps.

| Time from awareness | Step | Owner |
|---|---|---|
| T+0 | Incident declared; "personal data" flag set if personal data may be involved | Incident commander |
| T+2 h | Assess: what data, whose, how many, our role (fiduciary/processor), likely consequences | ISMS Manager + CTO |
| T+6 h | CERT-In report if it is also a reportable cyber incident (separate duty, Legal Register L-03) | ISMS Manager |
| Contract time (strictest 6 h, standard 48 h) | **Processor data**: notify affected customer(s) with facts known, contact, next update time; support their Board and individual notices | CEO / Support lead |
| Without delay | **Fiduciary data**: intimate the Board with a description of the breach, nature, extent, timing, location and likely impact | CEO |
| Without delay | **Fiduciary data**: inform each affected Data Principal in plain language — what happened, likely consequences, what we have done, what they can do, contact person | CEO / ISMS Manager |
| Within 72 h (or as the Board allows) | Detailed report to the Board: facts and circumstances, reasons, mitigation, actions against those responsible if any, remediation, and notifications sent | CEO |
| Closure | Record in the incident register privacy columns; lessons learned; PIA/RoPA updates | ISMS Manager |

Notice templates (Board intimation, individual notice, customer notice) are stored in `ISMS / Incident / Templates` and reviewed yearly. Worked example: INC-2026-044 ({{2026-11-21}}) — an export of 14 lead records was emailed to the wrong recipient; assessed at T+1 h 50 m (fiduciary data, low harm), Board intimated at T+5 h, individuals emailed at T+20 h, detailed report filed at T+60 h, recipient confirmed deletion in writing.

## 13. Training and awareness

All staff complete privacy training at induction and in the annual refresher (ISMS-DOC-11). Support, Engineering and Marketing get role-specific modules (request handling, privacy by design, lawful lead collection).

## 14. Monitoring and metrics

Reported quarterly to the leadership meeting and annually to management review (ISMS-DOC-17):

| Metric | Target | Q3 {{2026}} |
|---|---|---|
| Data Principal requests answered within 30 days | 100% | 100% (6 of 6) |
| Processors with signed DPA | 100% | 94% (16 of 17 — CA-2026-012) |
| RoPA reviewed in last 12 months | Yes | Yes ({{2026-08-20}}) |
| Non-production environments with real personal data (masking spot check) | 0 | 0 |
| PIAs completed before go-live for qualifying changes | 100% | 100% (2 of 2) |
| Personal data breaches notified within required times | 100% | 100% (1 of 1) |

## 15. Non-compliance

Breaches of this policy are handled under the disciplinary process. Staff who report mistakes or suspected breaches promptly will not be penalised for reporting.

## 16. Related documents

Legal Register (ISMS-DOC-34), Information Security Policy (ISMS-DOC-03), Asset Inventory (ISMS-DOC-22), Information Classification Policy (ISMS-DOC-24), Access Control Policy (ISMS-DOC-26), Supplier Security Policy (ISMS-DOC-28), Incident Response Plan (ISMS-DOC-31), Document and Record Control Procedure (ISMS-DOC-13).

## 17. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{2.0}} | {{2026-08-25}} | Rewritten for DPDP Rules 2025: breach timeline with 72 h detailed report, children's data, nomination, one-year log retention | CEO |
| {{1.2}} | {{2026-03-04}} | GDPR processor terms for EU customer; SCCs | CEO |
| {{1.1}} | {{2025-07-01}} | Added PIA process | CEO |
| {{1.0}} | {{2024-11-20}} | First issue (IT Act s.43A / SPDI Rules basis) | CEO |
