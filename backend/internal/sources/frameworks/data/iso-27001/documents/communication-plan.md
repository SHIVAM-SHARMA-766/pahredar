---
slug: communication-plan
title: ISMS Communication Plan
kind: plan
mandatory: false
clauses: ["7.4", "5.2", "9.3"]
controls: ["A.5.5", "A.5.6", "A.5.24", "A.5.26", "A.6.8"]
owner: ISMS Manager
approver: CEO
review: Annually, after every significant incident, and when regulators, key customers or suppliers change their notification requirements
purpose: Defines what the organisation communicates about information security, when, to whom, through which channel and by whom — routine ISMS communication, operational security communication and incident communication including CERT-In, DPDP and customer notifications.
audience: ISMS Manager, management, incident team, Support, all staff (summary of who may speak externally)
tips:
  - Write deadlines, not just frequencies, for regulator and customer rows — the CERT-In clock is 6 hours from noticing the incident.
  - Name the people allowed to speak externally and make sure everyone else knows to refer questions to them.
  - Verify contact details twice a year; a bounced email during an incident costs hours.
  - Test the incident rows in a tabletop every year and record the timings.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Regulatory requirements are summarised for convenience — confirm current obligations with the official CERT-In and DPDP sources and your legal adviser.

# ISMS Communication Plan

| | |
|---|---|
| Document ID | ISMS-DOC-12 |
| Version | {{1.2}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-03-15}} |
| Classification | Internal (section 6 contacts: Confidential) |
| Next review | {{2027-03-15}} |

## 1. Purpose

This plan sets out the internal and external communication relevant to Example Co's ISMS, as required by ISO/IEC 27001:2022 clause 7.4: what is communicated, when, with whom, how and by whom. It also supports Annex A controls on contact with authorities (A.5.5) and special interest groups (A.5.6), incident management (A.5.24–A.5.26) and event reporting (A.6.8).

## 2. Principles

- **Authorised voices only.** Only the people named in section 3 speak externally about security matters. Everyone else refers questions to them.
- **Speed over completeness in incidents.** Report what is known within the deadline and update later.
- **Need to know.** Incident details stay in the incident channel and are shared outside it only by the incident commander or ISMS Manager.
- **Records.** Every external security communication and every planned internal one leaves a record (email, ticket, minutes).

## 3. Authorised spokespeople and points of contact

| Matter | Primary | Deputy |
|---|---|---|
| Media and public statements | CEO | CTO |
| CERT-In point of contact (registered) | ISMS Manager | CTO |
| Data Protection Board and affected individuals (DPDP) | CEO (grievance/privacy contact) | ISMS Manager |
| Customer security communications (incidents, questionnaires) | Support lead (operational), CEO (material incidents) | CTO |
| Status page updates | SRE lead / incident commander | Support lead |
| Law enforcement (cyber police) | CEO | ISMS Manager |
| Certification body | ISMS Manager | CTO |
| Suppliers (security matters) | ISMS Manager | SRE lead |

## 4. Communication matrix

### 4.1 ISMS governance (internal)

| # | What | Why | When | Audience | Channel | By | Record |
|---|---|---|---|---|---|---|---|
| G1 | Information security policy and material policy changes | Staff must know the rules | On approval; acknowledgement within 14 days | All staff, contractors | Email + Confluence + acknowledgement form | ISMS Manager | Acknowledgement export |
| G2 | Security objectives and progress | Shared direction | Start of FY; quarterly progress | All staff | All-hands slide, Confluence | CEO | All-hands deck |
| G3 | ISMS metrics and risks | Management oversight between reviews | Monthly | CEO, CTO, Heads | Leadership meeting item | ISMS Manager | Minutes |
| G4 | Risk acceptance requests | Decision by risk owner | Per event | Risk owner, CEO | Jira ISMS ticket | ISMS Manager | Ticket |
| G5 | Internal audit plan and results | Auditee preparation and action | Plan 2 weeks ahead; report within 10 days | Auditees, CTO, CEO | Email + report | Internal auditor | Report |
| G6 | Management review outputs | Decisions to be acted on | Within 10 days of the review | Leadership, action owners | Minutes + Jira tickets | ISMS Manager | Minutes |
| G7 | Awareness content and phishing results (aggregate) | Behaviour change | Per Awareness Programme | All staff | Slack, sessions | ISMS Manager | ISMS-DOC-11 |
| G8 | New joiner security induction | Awareness from day one | Within 5 days of start | New joiners, contractors | Live session | ISMS Manager | ISMS-DOC-10 |

### 4.2 Operational security (internal and external)

| # | What | When | Audience | Channel | By | Record |
|---|---|---|---|---|---|---|
| O1 | Critical vulnerability affecting our stack (e.g. CVSS ≥ 9, known exploited) | Within 4 h of identification | Engineering, SRE, CTO | #security-eng + Jira | SRE lead | Jira ticket |
| O2 | Emergency patch window | As soon as scheduled | Engineering; customers if downtime | Slack; status page | SRE lead | Status page post |
| O3 | Planned maintenance with customer impact | 72 h before | Customers | Status page + email | SRE lead | Status page post |
| O4 | Security-relevant changes (IAM, network, logging) | At change approval | CTO, ISMS Manager | Change ticket | Change owner | Change record |
| O5 | Access review results | Quarterly | System owners, ISMS Manager | Jira + signed export | SRE lead | Review record |
| O6 | Supplier security requirements and changes | At onboarding and on change | Supplier security contact | Email + contract schedule | ISMS Manager | Supplier file |
| O7 | Customer security questionnaires | Within agreed SLA (usually 10 working days) | Customer | Email / portal | Support lead + ISMS Manager | CRM entry |
| O8 | Threat intelligence relevant to us | Weekly digest | Engineering, SRE | Slack #security-eng | ISMS Manager (from Pahredar advisories) | Slack thread |

### 4.3 Incident communication

| # | What | Trigger | Deadline | Audience | Channel | By | Approver | Record |
|---|---|---|---|---|---|---|---|---|
| I1 | Incident kickoff | P1/P2 security incident declared | Immediately | Incident team | PagerDuty page + Slack #inc-YYYY-NNN | Incident commander | — | Incident channel |
| I2 | Management escalation | P1, or any suspected personal data breach | Within 30 min of declaring | CEO, CTO, ISMS Manager | Phone + Slack | Incident commander | — | Incident timeline |
| I3 | **CERT-In report** | Incident of a type listed in the CERT-In directions (e.g. unauthorised access, data breach or leak, ransomware, compromise of cloud or application servers, attacks on critical systems) | **Within 6 hours of noticing** | CERT-In | Email {{incident@cert-in.org.in}} using the CERT-In format; phone/fax as per CERT-In site | ISMS Manager | CTO or CEO | Sent email + CERT-In acknowledgement in ticket |
| I4 | CERT-In follow-up | After initial report | As requested / on root cause | CERT-In | Email | ISMS Manager | CTO | Ticket |
| I5 | **Personal data breach notice — Data Protection Board** | Personal data breach involving data Example Co controls (as Data Fiduciary) | Without delay on becoming aware, with detailed report within the period set in the DPDP Rules ({{72 hours}}) | Data Protection Board of India | Board's online mechanism | CEO | CEO | Copy of submission |
| I6 | **Personal data breach notice — affected individuals** | Same as I5 | Without delay | Affected people (Data Principals) | Email / in-app | CEO | CEO, legal adviser | Copy + send log |
| I7 | Customer notification (customer data affected; Example Co as processor) | Incident affecting a customer's data or service | Per contract — default {{24 hours}}, some customers {{48/72 h}} (see section 5) | Customer security contact | Email from CEO + call | CEO | CEO | Email + call note |
| I8 | Status page updates | Customer-visible availability impact | First post within 30 min; updates every 60 min | All customers | Status page | Incident commander | Support lead | Status history |
| I9 | Internal staff advisory | Incident that staff may hear about or must act on | Same day | All staff | Email / Slack #announcements | ISMS Manager | CEO | Message |
| I10 | Supplier notification | Incident involving or affecting a supplier | Within 24 h | Supplier security contact | Email / support case (OCI SR, AWS case) | SRE lead | ISMS Manager | Case reference |
| I11 | Law enforcement complaint | Fraud, extortion or criminal compromise | As decided by CEO | Cyber police / cybercrime.gov.in | Portal / FIR | CEO | CEO | Complaint ref |
| I12 | Insurer notification | Incident potentially covered by cyber insurance | Per policy ({{72 h}}) | Insurer | Email | Finance head | CEO | Email |
| I13 | Media response | Press enquiry or public disclosure | As needed | Press | Holding statement | CEO only | CEO | Statement |
| I14 | Post-incident report | Incident closed | Within 10 working days | Leadership; customers on request | Report | ISMS Manager | CTO | Report |

### 4.4 External (non-incident)

| # | What | When | Audience | Channel | By |
|---|---|---|---|---|---|
| E1 | Certificate and scope | On issue/renewal | Customers, website | Trust page | ISMS Manager |
| E2 | Audit scheduling and documentation | Per audit cycle | Certification body | Email/portal | ISMS Manager |
| E3 | Vulnerability disclosure contact | Continuous | Security researchers | {{security.txt}} + security@ | ISMS Manager |
| E4 | Information sharing / special interest groups | Ongoing | CERT-In advisories, OWASP chapter, industry groups | Mailing lists | ISMS Manager |
| E5 | Privacy notice and grievance contact | Continuous; update on change | Data Principals | Website, app | CEO |

## 5. Customer contractual notification deadlines

| Customer | Contract clause | Notify within | Contact | Last verified |
|---|---|---|---|---|
| {{Customer A (bank)}} | MSA §14.2 | 6 hours (mirrors CERT-In) | {{secops@customer-a}} | 2026-09-03 |
| {{Customer B}} | DPA §8 | 24 hours | {{privacy@customer-b}} | 2026-09-03 |
| {{Customer C}} | MSA §11 | 72 hours | {{it-security@customer-c}} | 2026-09-04 |
| Default (standard terms) | ToS §9 | 48 hours | Account owner email | — |

## 6. Contact list (Confidential)

| Party | Contact | Verified |
|---|---|---|
| CERT-In incident reporting | {{incident@cert-in.org.in}} · toll-free {{1800-11-4949}} | {{2026-09-02}} |
| Data Protection Board | {{Board online portal URL}} | {{2026-09-02}} |
| National cybercrime portal | cybercrime.gov.in · helpline 1930 | {{2026-09-02}} |
| Oracle Cloud support | Console service request (Severity 1) | {{2026-09-02}} |
| AWS support | Console case, account 1111-2222-3333 | {{2026-09-02}} |
| Google Workspace support | Admin console | {{2026-09-02}} |
| Cyber insurer | {{claims@insurer}} · policy {{CY-2026-0001}} | {{2026-09-05}} |
| Certification body | {{auditor@cb.example}} | {{2026-09-05}} |
| External legal adviser | {{counsel@law.example}} | {{2026-09-05}} |

Contacts are verified every six months (email test or call) by the ISMS Manager; the result is recorded in the "Verified" column.

## 7. Templates

Kept in Confluence `ISMS / Templates / Communication`:

- **T1 Incident kickoff** — "[P1 SECURITY] {{INC-ID}} — {{what}} detected at {{time IST}}. Incident commander: {{role}}. Keep all discussion in #{{channel}}. Customer questions → Support lead; media → CEO. Next update {{time}}."
- **T2 CERT-In initial report** — organisation details, PoC, time of occurrence, time noticed, incident type, affected systems (hostnames/IPs, cloud region), symptoms, indicators observed, actions taken, whether personal data is affected. Fields not yet known are marked "under investigation".
- **T3 Customer notice** — what happened, when, what data or service was affected, what we have done, what the customer should do, next update time, contact.
- **T4 DPDP notice to individuals** — nature of the breach, likely consequences, measures taken, steps the person can take, contact for queries.
- **T5 Holding media statement** — "We are aware of {{issue}} and are investigating. Protecting our customers' data is our priority. We will share an update by {{time}}."

## 8. Worked example — incident timeline

| Time (IST) | Event | Row |
|---|---|---|
| 09:12 | PagerDuty alert: API token used from unfamiliar IP against staging | — |
| 09:20 | SRE lead declares P1 security incident, opens #inc-2026-014 | I1 |
| 09:35 | Unauthorised access confirmed → CERT-In reportable; **deadline 15:20** (6 h from 09:20) | I3 |
| 09:40 | CEO, CTO, ISMS Manager briefed by phone | I2 |
| 11:15 | CERT-In report sent using T2, approved by CTO; acknowledgement received 11:42 | I3 |
| 13:00 | Assessment: staging held synthetic data only — no personal data, no customer data → I5–I7 not triggered (decision recorded by CEO) | — |
| 13:10 | Staff advisory: rotate personal access tokens; do not discuss externally | I9 |
| 2026-05-20 | Follow-up to CERT-In with root cause (token leaked in CI log) and fixes | I4 |
| 2026-05-26 | Post-incident report to leadership | I14 |

## 9. Testing and review

- Incident communication rows (I1–I14) are exercised in a yearly tabletop; the 2026 tabletop ({{2026-08-22}}) measured CERT-In draft readiness at T+3h10m against a 4-hour internal target.
- After any real incident, the post-incident review checks each communication row that applied — on time, right audience, right sender — and updates this plan.
- The plan is reviewed annually against the interested parties register (ISMS-DOC-02) to make sure every relevant party has a communication route.

## 10. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.2}} | {{2026-03-15}} | Added DPDP Board and individual notices (I5, I6), insurer row, customer deadline table | CEO |
| {{1.1}} | {{2025-09-01}} | Added status page cadence and tabletop lessons | CEO |
| {{1.0}} | {{2025-03-12}} | First issue | CEO |
