---
slug: external-contacts-register
title: External Contacts Register (Authorities, Special Interest Groups and Emergency Contacts)
kind: register
mandatory: false
clauses: ["7.4"]
controls: ["A.5.5", "A.5.6", "A.5.7", "A.5.24", "A.5.26", "A.5.29"]
owner: ISMS Manager
approver: CTO
review: Contacts verified quarterly; full register reviewed annually and whenever a law, regulator direction, supplier or role holder changes
purpose: Lists every external authority, regulator, law enforcement body, abuse desk, special interest group, advisory channel and emergency supplier contact the organisation may need, with when to contact them, deadlines, channels and who is authorised to make contact, so nobody has to search during an incident.
audience: ISMS Manager, incident commanders and deputies, CTO, CEO, SRE on-call, legal counsel
tips:
  - Link every entry to its official source (regulator website, provider support page) so the quarterly check takes minutes, and never copy contact details from search results or forwarded emails.
  - Keep an offline copy (password manager secure note, printed copy in the office safe) — incidents often take down the tools you would look this up in.
  - The "who may contact" column matters as much as the number — it prevents a junior engineer making a regulatory statement at 3 a.m.
  - Record "not reportable" decisions with reasons in the incident record; the register only tells you who and when, the incident record shows judgement.
  - Re-check CERT-In and Data Protection Board details after any new direction or rule notification — formats and portals change.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Phone numbers, portals and email addresses for real authorities are shown as placeholders on purpose: always take them from the authority's official website and verify them at each quarterly check.

# External Contacts Register

| | |
|---|---|
| Document ID | ISMS-DOC-19 |
| Version | {{1.6}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-07-02}} |
| Classification | Internal — confidential sections marked (C) |
| Last contact verification | {{2026-06-30}} (Jira ISMS-240) |
| Next review | {{2027-07-02}} (contacts re-verified quarterly) |

## 1. Purpose and use

This register supports Annex A controls A.5.5 (contact with authorities), A.5.6 (contact with special interest groups) and A.5.7 (threat intelligence), and the incident and continuity plans (A.5.24–A.5.29). It answers, for each external party: **why** we would contact them, **when** (trigger and deadline), **how** (channel), and **who** is allowed to make contact.

- The incident response plan (ISMS-DOC-31) refers to sections 2 and 4 for all external notifications.
- The threat intelligence procedure (ISMS-DOC-20) refers to section 3 for sources.
- An offline copy is kept in the 1Password vault "ISMS-Offline" and as a printed copy in the Pune office safe; both are replaced after each version change.

### 1.1 Rules for contacting external parties

1. Only the roles named in the "Authorised" column, or their named deputies, may contact authorities, regulators or law enforcement on behalf of Example Co.
2. Every contact with an authority is recorded in the incident record or a Jira ISMS ticket: date/time, who, channel, what was said or submitted, reference number.
3. Statements to regulators, police and the press are approved by the CEO (or CTO as deputy) and reviewed by legal counsel where time allows; the CERT-In initial report must not wait for legal review if that would miss the 6-hour deadline.
4. Inbound requests claiming to be from an authority are verified using the official contact in this register, never using details supplied in the request (see section 6).

## 2. Authorities and regulators

| ID | Authority | When to contact (trigger) | Deadline | Channel (verify at source) | Authorised | Deputy | Official source |
|---|---|---|---|---|---|---|---|
| AUTH-01 | CERT-In (Indian Computer Emergency Response Team) | Any incident type listed in the CERT-In directions of April 2022 — e.g. targeted scanning of critical systems, compromise of systems or data, unauthorised access to IT systems, website defacement, malicious code/ransomware, attacks on servers, databases, cloud or applications, data breach or leak, identity theft/phishing affecting us | Within **6 hours** of noticing | Incident reporting form and email `{{incident@cert-in.org.in}}`; phone `{{toll-free number}}` | ISMS Manager (designated point of contact) | CTO | `{{https://www.cert-in.org.in}}` |
| AUTH-02 | CERT-In — information requests / directions | CERT-In asks for information, logs or assistance | As stated in the request | Reply to verified CERT-In channel only | ISMS Manager | CTO | as above |
| AUTH-03 | Data Protection Board of India | Personal data breach involving personal data we process as data fiduciary (staff, customer admins) or that a customer (as fiduciary) asks us to support | Intimation without delay; detailed report within the period set by the DPDP Rules ({{72 hours}}) — check commencement dates | Board's digital portal `{{URL}}` | ISMS Manager with legal counsel | CEO | `{{https://www.dpb.gov.in}}` / MeitY notifications |
| AUTH-04 | Affected Data Principals | Same breach where we are the data fiduciary | Without delay, in the form the Rules require | Email and in-app notice from `{{security@example.co}}` | Support lead (text approved by CEO) | CTO | DPDP Rules |
| AUTH-05 | Customers (as data fiduciaries) | Breach of customer data we process as processor | Per contract — usually **24–48 h** (see customer contract register) | Named security contact per customer in CRM | Support lead + ISMS Manager | CTO | Customer MSAs |
| AUTH-06 | National Cyber Crime Reporting Portal | Cyber crime: extortion/ransom demand, financial fraud, insider theft, impersonation of the company | As soon as decision made; financial fraud immediately (helpline 1930) | `{{https://cybercrime.gov.in}}`; helpline `{{1930}}` | CEO | CTO | MHA / I4C |
| AUTH-07 | Pune City Police — Cyber Police Station | Same as AUTH-06 where an FIR or local investigation is needed; theft of equipment | As decided by CEO with counsel | `{{address, phone}}` | CEO | CTO | Pune City Police website |
| AUTH-08 | Sector regulators (via customers) — RBI, SEBI, IRDAI | Only if a regulated customer's data or service is affected; normally we notify the customer, who notifies its regulator | Per customer contract (often within 6 h or less for regulated entities) | Through the customer's security contact | ISMS Manager | CTO | Customer contracts — currently {{2}} regulated customers (NBFC, insurance broker) |
| AUTH-09 | NCIIPC | Only if Example Co is ever designated as, or supplies, a protected system | n/a today | `{{https://nciipc.gov.in}}` | CEO | CTO | Reviewed annually — not applicable in 2026 |
| AUTH-10 | Income Tax / GST portals (account takeover) | Compromise of company tax/GST portal credentials | Immediately | Official helpdesk | Finance head | CEO | Official portals |

### 2.1 Audit and assurance providers

| ID | Party | Use | Contact | Owner |
|---|---|---|---|---|
| AUD-01 | {{CERT-In empanelled auditor — Example Assurance LLP}} | Annual VAPT of ExampleCloud; customers in regulated sectors require a CERT-In empanelled firm | `{{engagement manager, email}}` — contract {{2026-01}} to {{2026-12}} | ISMS Manager |
| AUD-02 | {{Certification body}} | ISO/IEC 27001 certification audits; notification of significant changes | `{{client manager}}` | ISMS Manager |
| AUD-03 | {{External internal auditor}} | Internal audit programme (ISMS-DOC-15) | `{{name/firm}}` | ISMS Manager |
| AUD-04 | {{Legal counsel — data protection}} | DPDP and CERT-In advice during incidents; inbound authority requests | `{{phone, after-hours number}}` (C) | CEO |
| AUD-05 | {{Incident response / forensics firm}} (CERT-In empanelled) | Forensic support for major incidents; retainer of {{20}} hours | `{{24x7 hotline}}` (C) — retainer ref {{IR-2026-03}} | CTO |

Empanelled status of AUD-01 and AUD-05 is checked against CERT-In's published list of empanelled organisations at each annual review.

## 3. Special interest groups and advisory channels (A.5.6, A.5.7)

| ID | Group / channel | Why we follow it | Owner | How followed | Cadence | Level (TI) | Last useful outcome |
|---|---|---|---|---|---|---|---|
| SIG-01 | CERT-In advisories and vulnerability notes (CIAD/CIVN) | National advisories, India-specific campaigns | ISMS Manager | Mailing list → Slack `#sec-intel` | Daily | Operational / strategic | nginx advisory → VULN-412 (2026-05) |
| SIG-02 | CISA Known Exploited Vulnerabilities catalogue | Exploitation status for prioritising patches | SRE lead | JSON feed, daily match against SBOM | Daily | Operational | 5 KEV hits patched in Q2 2026 |
| SIG-03 | Oracle Critical Patch Updates and OCI security alerts | Production cloud and Oracle components | SRE lead | RSS → `#sec-intel`; quarterly CPU calendar | Daily + quarterly | Operational | OCI CLI and MySQL updates |
| SIG-04 | AWS Security Bulletins | DR account | SRE lead | RSS → `#sec-intel` | Daily | Operational | IMDSv2 enforcement |
| SIG-05 | Google Workspace security updates and admin alerts | Identity provider | ISMS Manager | Admin console alert centre, release notes | Weekly | Tactical | Third-party OAuth app restriction (ISMS-236) |
| SIG-06 | GitHub Security Advisories / Dependabot | Dependencies of ExampleCloud | Head of Engineering | Dependabot alerts, advisory feed | Continuous | Operational | 31 dependency PRs in 2026 H1 |
| SIG-07 | abuse.ch (URLhaus, ThreatFox, Feodo Tracker) | Indicators of compromise for blocking | SRE lead | API/feeds → DNS blocklist, 30-day expiry | Daily | Operational | 52 blocked lookups in May 2026 |
| SIG-08 | OSV.dev | Open-source vulnerability data for SBOM matching | Head of Engineering | Via SBOM scanner | Continuous | Operational | — |
| SIG-09 | OWASP Pune chapter | Application security practice and peers | Head of Engineering | Meetups, mailing list | Quarterly | Tactical | ASVS L2 adopted for export API |
| SIG-10 | null Pune (null community) | Local security community, incident peers | SRE lead | Monthly meetups | Monthly | Tactical | Cloud IR peer contacts |
| SIG-11 | {{Sector ISAC / SaaS security peer group}} | Peer intelligence, phishing campaigns against SaaS | CTO | Member portal, MISP feed | Weekly | Tactical / strategic | Phishing kit IOCs (Mar 2026) |
| SIG-12 | MITRE ATT&CK updates | Technique coverage for detection planning | SRE lead | Release notes | Twice yearly | Tactical | Detection review 2026-04 |

Membership and value are reviewed every January by the CTO (see section 7). Sharing with these groups follows the threat intelligence procedure (ISMS-DOC-20, section 8): TLP 2.0, no customer data, CTO approval for anything about Example Co incidents.

## 4. Operational and emergency contacts (cloud, ISP, suppliers, facilities)

| ID | Party | When | Channel | Account / reference (C) | Authorised | Deputy |
|---|---|---|---|---|---|---|
| OPS-01 | Oracle Cloud — support and security | Tenancy compromise, region incident, abuse from/against OCI resources | Support portal Severity 1 SR; security reporting page `{{URL}}` | Tenancy `{{example-prod}}`, CSI `{{number}}` | SRE lead | CTO |
| OPS-02 | AWS — Support and Trust & Safety | Account compromise, abuse from AWS IPs, DR invocation issues | Support case (Security); abuse report form `{{URL}}` | Account `{{1111-2222-3333}}` | SRE lead | CTO |
| OPS-03 | Google Workspace support | IdP outage or admin account compromise | Admin console support; phone `{{number}}` | Customer ID `{{C0xxxxx}}` | ISMS Manager | CTO |
| OPS-04 | GitHub support | Org compromise, leaked token revocation | Enterprise support portal | Org `{{example-co}}` | Head of Engineering | CTO |
| OPS-05 | PagerDuty support | Paging failure during an incident | Support portal | Account `{{example-co}}` | SRE lead | Head of Engineering |
| OPS-06 | Domain registrar | Domain hijack, DNS tampering, transfer lock issue | Registrar abuse/support `{{contact}}` | Domain `{{example.co}}`, registrar lock ON | SRE lead | CTO |
| OPS-07 | Office ISP — primary | Pune office connectivity, DDoS against office IP | NOC `{{phone}}` | Circuit ID `{{number}}` (C) | ISMS Manager | Finance head |
| OPS-08 | Office ISP — backup (4G/5G) | Failover | `{{phone}}` | `{{account}}` | ISMS Manager | Finance head |
| OPS-09 | Building management (Example Tower) | Physical access, power, fire alarm | Front desk `{{phone}}`, facilities manager `{{phone}}` | Floor 3 | HR manager | ISMS Manager |
| OPS-10 | Emergency services | Fire, medical, physical threat | 112 (national emergency number) | — | Anyone | — |
| OPS-11 | MDM vendor support | Mass device compromise, remote wipe failure | Support portal | Tenant `{{id}}` | CTO | SRE lead |
| OPS-12 | Cyber insurance broker / insurer | Any incident that may lead to a claim; notify **before** engaging paid third parties where the policy requires | Claims hotline `{{number}}` (C) | Policy `{{number}}` | Finance head | CEO |

## 5. Regulatory clock (quick reference for incident commanders)

| From the moment an incident is **noticed** (T0) | Action | Who |
|---|---|---|
| T0 + 30 min | Decide if potentially reportable (CERT-In list, personal data involved, regulated customer affected) | Incident commander + ISMS Manager |
| T0 + 1 h | Notify insurer if likely claim (OPS-12); start evidence preservation | Finance head / SRE lead |
| T0 + **6 h** | CERT-In initial report submitted (AUTH-01) — facts known so far, marked initial | ISMS Manager (CTO deputy) |
| Per contract (24–48 h) | Customer notification (AUTH-05); regulated customers first | Support lead + ISMS Manager |
| Without delay / {{72 h}} | Data Protection Board intimation and detailed report (AUTH-03); affected individuals (AUTH-04) | ISMS Manager + counsel |
| As decided | Police / cybercrime portal (AUTH-06/07) | CEO |

### 5.1 Worked example

> INC-2026-014 — unusual API token use alerted 09:12 IST on {{2026-05-17}}; incident declared and therefore **noticed** at 09:20. Unauthorised access to the staging database confirmed at 09:35 — a CERT-In reportable type. Deadline 15:20. The ISMS Manager drafted the report from the template at 10:30; the CEO approved and it was sent at 11:15 (1 h 55 min), acknowledgement reference saved to the ticket. Staging held no customer data, so no Data Protection Board intimation and no customer notice were required — the CEO's decision and the evidence (DB audit log extract) were recorded at 13:05. Follow-up with root cause sent to CERT-In on {{2026-05-20}}.
>
> Compare INC-2026-007 (leaked GitHub token, {{2026-02-11}}): noticed 07:10, reported 12:50 — 5 h 40 min, because the deputy had no access to the reporting template. That near miss is why section 5 and the deputy access check in section 7 exist.

## 6. Inbound requests from authorities

1. Do not act on contact details given in the request; verify the requester using the official source in this register.
2. Log the request in Jira ISMS with label `authority-request` and inform the CEO and legal counsel (AUD-04).
3. Counsel confirms the legal basis and scope; the CEO approves what is disclosed.
4. Disclose the minimum data required through an encrypted channel; record exactly what was sent.
5. Inform the affected customer where the contract and law allow.

| Request (sample) | Received | Verified via | Outcome |
|---|---|---|---|
| ISMS-233 — police notice for a user's account details | {{2026-04-11}} | Pune Police official number | Minimum data disclosed {{2026-04-15}} after counsel review |
| ISMS-209 — email "from CERT-In" asking for VPN credentials | {{2026-01-08}} | CERT-In official contact — not genuine | Reported as phishing; added to awareness bulletin |

## 7. Maintenance

| Activity | Frequency | Who | Record |
|---|---|---|---|
| Verify every contact in sections 2 and 4 against its official source (open the page, check numbers/portals; test non-urgent support channels) | Quarterly | ISMS Manager | Recurring Jira ticket "Quarterly contact check" |
| Re-check after CERT-In directions, DPDP Rules or MeitY notifications change | Per event | ISMS Manager (legal register owner) | Register version + legal register entry |
| Update authorised persons and deputies after role changes | Per event (within 5 working days) | ISMS Manager | Version history |
| Review special interest groups for value and coverage (section 3) | Annual (January) | CTO | Review note with added/removed groups |
| Confirm empanelled status of VAPT and IR firms | Annual | ISMS Manager | Section 2.1 note |
| Replace offline copies | After each version | ISMS Manager | Offline copy log |

### 7.1 Verification log (last four quarters)

| Quarter | Ticket | Checked by | Changes |
|---|---|---|---|
| 2025-Q3 | ISMS-180 | ISMS Manager | None |
| 2025-Q4 | ISMS-201 | ISMS Manager | Added AUTH-08 sector regulator rows |
| 2026-Q1 | ISMS-219 | CTO (deputy) | Added AUD-05 IR retainer |
| 2026-Q2 | ISMS-240 | ISMS Manager | AWS abuse form URL updated; registrar support tested (3 h response) |

## 8. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.6}} | {{2026-07-02}} | Q2 verification changes; added regulatory clock worked example | CTO |
| {{1.5}} | {{2026-03-20}} | Added regulatory clock table and IR retainer (AUD-05) after INC-2026-007 near miss (CERT-In report at 5 h 40 min); deputy for CERT-In POC changed to CTO | CTO |
| {{1.4}} | {{2026-01-15}} | Annual SIG review — dropped generic newsletter, added SIG-11 ISAC and SIG-12 ATT&CK | CTO |
| {{1.3}} | {{2025-12-20}} | Added sector regulator rows (AUTH-08) for two regulated customers | CTO |
| {{1.0}} | {{2025-06-10}} | First issue | CTO |
