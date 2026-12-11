---
slug: incident-response-plan
title: Information Security Incident Response Plan
kind: plan
mandatory: false
clauses: ["7.4"]
controls: ["A.5.24", "A.5.25", "A.5.26", "A.5.27", "A.5.28", "A.5.29", "A.5.5", "A.6.8"]
owner: ISMS Manager
approver: CEO
review: Annually, after every SEV-1 or SEV-2 incident, after each exercise, and when CERT-In, DPDP or customer notification requirements change
purpose: Sets out how Example Co prepares for, detects, assesses, responds to, recovers from and learns from information security incidents — severity levels, roles and authority, response phases, playbooks, evidence handling and the regulatory and customer notification deadlines that run during an incident.
audience: Incident commanders and on-call engineers, ISMS Manager, CTO, CEO, Support lead, Head of Engineering; summary card for all staff
tips:
  - Keep the first page a one-page quick card — how to report, how to declare, who to page, what clocks start — responders will not read 20 pages at 3 a.m.
  - Use exactly the same severity names in this plan, PagerDuty, Jira and the Communication Plan, or write the mapping down.
  - Keep an offline copy (PDF on responders' laptops and phones) — the incident may take down Confluence or SSO.
  - Update the plan after every exercise and SEV-1/2 incident and record what changed in the version history; auditors look for this.
  - Regulatory summaries here are a convenience — confirm current CERT-In directions and DPDP Rules with official sources and counsel.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. CERT-In and DPDP requirements are summarised in our own words for convenience; confirm current obligations with the official sources and your legal adviser.

# Information Security Incident Response Plan

| | |
|---|---|
| Document ID | ISMS-DOC-31 |
| Version | {{2.1}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-08-30}} |
| Classification | Internal (Appendix A contacts: Confidential) |
| Next review | {{2027-08-30}} or after the next SEV-1/2 incident |
| Related | Communication Plan ISMS-DOC-12, Incident Register ISMS-DOC-32, Business Continuity Plan ISMS-DOC-33, Roles and Responsibilities ISMS-DOC-04 |

## 0. Quick card (print this page)

| Step | What to do |
|---|---|
| **Report** | Anyone who suspects an incident: post in Slack **#security-report** or email **{{security@example.co}}**. Urgent or out of hours: trigger PagerDuty service **"Security Incident"** (Slack `/pd trigger` or {{+91-20-XXXX-XXXX}}). Do not investigate on your own, do not delete anything, do not tell customers. |
| **Triage** | On-call engineer acknowledges within the target for the severity, fills the triage checklist (section 5.2), sets severity (section 4). |
| **Declare** | SEV-1/2: on-call becomes or names the **incident commander (IC)**, opens Slack **#inc-YYYY-NNN** and Jira issue type **Security Incident**, pages roles via PagerDuty response play. |
| **Clocks** | Write deadlines in the channel topic: **CERT-In 6 h from noticing** (if reportable), customer contract deadline, DPDP notices. |
| **Preserve** | Snapshot and export logs **before** reimaging, deleting or restoring (Appendix C). |
| **Out-of-band** | If Slack or Google is unavailable or suspected compromised: bridge on {{Signal group "EC-IR"}} and phone tree (Appendix A). |

## 1. Purpose and scope

This plan describes how Example Co handles information security events and incidents affecting anything in the ISMS scope (ISMS-DOC-01): the ExampleCloud platform in OCI tenancy `{{example-prod}}` (ap-mumbai-1), backups and DR in AWS account `{{1111-2222-3333}}` (ap-south-1), Google Workspace, GitHub organisation `{{example-co}}`, Jira/Confluence, PagerDuty, company laptops, the Pune office and remote staff, and information handled by suppliers on our behalf.

It covers security incidents (confidentiality, integrity or availability harmed or likely to be harmed). Pure availability problems with no security cause are handled by the SRE on-call process, but use the same severity levels, and move into this plan as soon as a security cause is suspected. Prolonged disruption hands over to the Business Continuity Plan (ISMS-DOC-33).

## 2. Definitions

| Term | Meaning at Example Co |
|---|---|
| Event | Something observed that may be relevant to security — an alert, a report, a failed control. Most events are not incidents. |
| Incident | One or more events that have harmed, or are reasonably suspected to be harming, the confidentiality, integrity or availability of our information or services, or that fall into a CERT-In reportable category. |
| Near miss | An event that could have become an incident but did not (e.g. phishing link clicked, credential not entered). Recorded and reviewed like a SEV-4. |
| Personal data breach | Unauthorised processing, accidental disclosure, acquisition, sharing, use, alteration, destruction or loss of access to personal data (our wording of the DPDP Act concept). |
| Time noticed | The time the incident was first noticed by, or brought to the notice of, anyone at Example Co. This starts the CERT-In clock — not the time the root cause is confirmed. |

### 2.1 When an event becomes an incident

Treat an event as an incident if **any** of the following is true or reasonably suspected:

1. Someone gained access to systems or data they should not have.
2. Information was disclosed, altered or destroyed without authorisation.
3. A customer-facing service is degraded beyond SLA because of a security cause.
4. A security control failed in a way that left assets exposed (backups not running, logging stopped, MFA disabled).
5. The event falls into a CERT-In reportable category (section 7.1).

If still unsure after 30 minutes, declare SEV-3 and keep investigating. Downgrading is cheap; discovering late is not.

## 3. Roles and authority

| Role | Primary | Deputy | Responsibilities | Authority |
|---|---|---|---|---|
| Incident commander (IC) | On-call SRE (SEV-3/4); SRE lead (SEV-1/2) | CTO | Owns the incident end to end; sets and changes severity; assigns roles; decides containment; runs updates; signs off closure | Isolate hosts, revoke any credential (including executives'), block traffic, take a service offline, invoke the BCP — informing the CTO immediately |
| Technical lead | Named by IC | Head of Engineering | Investigation, containment, eradication, recovery execution | Make production changes under the emergency change route |
| Communications lead | Support lead (SEV-1/2) | CTO | Status page, customer notices, internal advisories; consistent messaging | Publish status page updates from approved templates |
| Regulatory reporter | ISMS Manager (registered CERT-In point of contact) | CTO | CERT-In assessment and report; DPDP assessment; evidence log and custody | Send CERT-In reports after IC/CTO approval |
| Scribe | Any engineer named by IC | — | Timestamped timeline in the Jira ticket (IST, with UTC for cloud log references) | — |
| Executive sponsor | CEO | CTO | Customer and regulator sign-off for material incidents, Data Protection Board notices, media, law enforcement, spend (forensics, counsel) | Approve external statements and spend up to {{₹10 lakh}} |
| Legal adviser | {{External counsel}} | — | Privilege, DPDP role (fiduciary/processor), evidence admissibility, law enforcement | Advisory |

Rules: in SEV-1 nobody holds two roles; the IC does not do hands-on technical work. Roles are recorded in the channel topic and ticket. Hand-over between ICs (e.g. at shift change) is written in the channel.

## 4. Severity matrix

| Sev | PagerDuty | Criteria (any one) | Examples | Who is engaged | Ack target | Update cadence |
|---|---|---|---|---|---|---|
| **SEV-1** | P1 | Confirmed breach of customer or personal data at scale; production down or untrustworthy for many customers due to a security cause; attacker active with admin rights | Ransomware or wiper on production; database exfiltration; Workspace super-admin compromised; full API outage from attack | IC (SRE lead), all roles, CTO, CEO within 30 min | 15 min | Status page every 30 min (first post ≤ 15 min); management hourly |
| **SEV-2** | P2 | Likely access to sensitive data; one customer affected; key security control down; CERT-In reportable with limited impact | Production secret leaked publicly; staff account takeover; DDoS degrading API; customer export shared externally | IC, technical lead, communications lead, regulatory reporter; CTO informed | 30 min | Status page (if customer-visible) every 60 min; management every 4 h |
| **SEV-3** | P3 | Contained incident with no evidence of data access; internal impact only | Encrypted laptop lost; SSH briefly open to the internet; malware blocked on one laptop; orphaned account with no misuse | On-call as IC; ISMS Manager informed | 4 h (working hours) | Daily in ticket |
| **SEV-4** | P4 | Policy violation, weakness or near miss with negligible impact | Password shared in Slack DM (rotated); 1-day log gap; phishing click without credential entry | Ticket owner | Next working day | At closure |

Automatic floors: any confirmed access to production customer data is at least SEV-2; any CERT-In reportable incident is at least SEV-2 for tracking the clock; any incident involving a Workspace or OCI administrator account is at least SEV-2.

## 5. Response phases

### 5.1 Detect and report
Sources: PagerDuty alerts (OCI Monitoring and Cloud Guard, AWS GuardDuty in the DR account, Workspace alert centre, GitHub secret scanning, Pahredar `/incidents`), staff reports, customer reports via Support, supplier notifications, security researchers via `{{security.txt}}`.

### 5.2 Triage checklist (Jira template, mandatory fields)
- What was observed, by whom, when (time noticed, IST)?
- Systems and assets involved (from the asset inventory, with criticality)?
- Is personal data involved? Whose (customers' end users, employees)? Are we Data Fiduciary or Data Processor?
- Does it match a CERT-In category (section 7.1)? If yes, deadline = time noticed + 6 h.
- Which customers are affected, and what does their contract require (Communication Plan §5)?
- Severity and reason. Incident or not; if not, the reason.

### 5.3 Contain
Short-term containment stops the damage; choose the least destructive effective option and record the decision and reason. Standard options (scripts in repo `{{example-co/ir-runbooks}}`): Workspace sign-out + password reset + OAuth token revocation; GitHub membership suspension and token revocation; OCI API key deletion and policy detachment; quarantine NSG on affected VNICs; WAF block rules; rotate exposed secrets in OCI Vault; protect backups (confirm Object Lock, suspend any deletion jobs).

### 5.4 Preserve evidence
Before reimaging, deleting, restoring over or terminating anything: follow Appendix C. If the attacker is active and evidence capture would take more than {{10 minutes}}, the IC may contain first and record the trade-off.

### 5.5 Eradicate
Remove the cause: patch the vulnerability, remove persistence (new users, keys, OAuth apps, scheduled tasks, CI secrets), rotate all credentials that could have been exposed, close the misconfiguration in Terraform (not by console hotfix alone).

### 5.6 Recover
Restore from known-good sources (Terraform, signed images, backups taken before the compromise — check the timeline), verify integrity (checksums, application tests, data reconciliation), return in stages, add temporary high-sensitivity monitoring for 72 hours. Recovery targets follow the BCP (RTO/RPO per service).

### 5.7 Notify
Run the notification table in section 7 in parallel with technical work from the first hour.

### 5.8 Close
Closure checklist: root cause eradicated · secrets rotated · restored systems verified · 72 h monitoring quiet · CERT-In initial and follow-up sent with acknowledgements · DPDP/customer notices sent or "not required" decision recorded by CEO · evidence stored with hashes and custody · Incident Register updated · PIR scheduled within 10 working days · IC and ISMS Manager sign-off.

### 5.9 Learn
Post-incident review (PIR) within 10 working days for every SEV-1/2; lessons field for SEV-3/4; template and rules in section 9.

## 6. Playbook index

| ID | Playbook | Trigger examples | Risk | Owner | Last reviewed |
|---|---|---|---|---|---|
| PB-01 | Compromised staff account (Workspace / SSO) | Impossible travel, MFA fatigue, AiTM phishing report | R-001 | CTO | {{2026-05-12}} |
| PB-02 | Leaked secret or token (GitHub, CI logs, gists) | Secret scanning alert, external report | R-004 | Head of Engineering | {{2026-03-02}} |
| PB-03 | Ransomware / destructive attack on production | Mass encryption, deletion, ransom note | R-002 | SRE lead | {{2026-08-25}} |
| PB-04 | Exploited vulnerability in ExampleCloud | WAF/IDS alert, anomalous API behaviour, KEV CVE in our stack | R-003 | Head of Engineering | {{2026-04-03}} |
| PB-05 | Insecure cloud configuration exposed | Cloud Guard, Pahredar `/scan`, public bucket | R-014 | SRE lead | {{2026-02-20}} |
| PB-06 | Personal data breach (DPDP) | Data sent to wrong party, export leaked | R-006, R-011 | ISMS Manager | {{2026-04-10}} |
| PB-07 | Lost or stolen device | Staff report, MDM offline | R-008 | CTO | {{2026-01-15}} |
| PB-08 | DDoS / abusive traffic | Latency and request spike, WAF alerts | R-003 | SRE lead | {{2026-01-08}} |
| PB-09 | Backup failure / restore needed | Failed backup job, restore request | R-002, R-009 | SRE lead | {{2026-07-20}} |
| PB-10 | Supplier security incident | Notice from OCI, AWS, Google, GitHub, payroll provider | R-012 | ISMS Manager | {{2026-06-02}} |
| PB-11 | Insider misuse | DLP alert, HR referral | R-011 | HR manager + CTO | {{2026-06-02}} |

Each playbook follows the same layout: trigger · first 15 minutes · containment options · evidence to capture · notification check · eradication and recovery · closure criteria.

## 7. Notification requirements

### 7.1 CERT-In reportable categories (our triage prompt)
Paraphrased from the CERT-In directions of April 2022 — targeted scanning of critical systems; compromise of critical systems or information; unauthorised access to systems or data; website defacement or intrusion; malicious code including ransomware and cryptominers; attacks on servers (database, mail, DNS) and network devices; identity theft, spoofing and phishing; DoS/DDoS; attacks on critical infrastructure, OT or wireless networks; attacks on applications; data breach; data leak; attacks on IoT devices, payment systems or via malicious/fake mobile apps; unauthorised access to social media accounts; attacks or suspicious activity affecting cloud systems; attacks affecting emerging technologies (big data, blockchain and virtual assets, robotics, drones, 3D printing, AI/ML).

### 7.2 Notification table

| # | Trigger | Notify | Deadline | Channel | Prepared by | Approved by |
|---|---|---|---|---|---|---|
| N1 | Incident in a CERT-In category | CERT-In | **6 h from time noticed** | {{incident@cert-in.org.in}} with the CERT-In form; phone if email unavailable | ISMS Manager | CTO (CEO for SEV-1) |
| N2 | CERT-In follow-up | CERT-In | On root cause or on request | Email | ISMS Manager | CTO |
| N3 | Personal data breach, Example Co is Data Fiduciary (employee data, our own marketing/customer-admin data) | Data Protection Board | Without delay; detailed report within {{72 h}} per the DPDP Rules | Board's online mechanism | ISMS Manager | CEO |
| N4 | Same as N3 | Each affected Data Principal | Without delay | Email / in-app, plain language | Communications lead | CEO + counsel |
| N5 | Personal data breach, Example Co is Data Processor (customers' end-user data) | Customer (the Data Fiduciary) | Per DPA — default {{24 h}} | Email from CEO + call | Communications lead | CEO |
| N6 | Customer data or service affected | Customer security contacts | Per contract (6/24/48/72 h — Communication Plan §5) | Email + call | Communications lead | CEO |
| N7 | Customer-visible outage | All customers | SEV-1 first post ≤ 15 min, then every 30 min; SEV-2 every 60 min | Status page | Communications lead | IC |
| N8 | Supplier involved or needed | Supplier security / support | 24 h | OCI SR Sev-1, AWS case, Google admin support | SRE lead | IC |
| N9 | Possible insurance claim | Cyber insurer | Per policy ({{72 h}}) | Email | Finance head | CEO |
| N10 | Extortion, fraud, criminal compromise | Cyber police / cybercrime.gov.in | CEO decision | Portal / complaint | CEO | CEO |
| N11 | Staff need to act or may hear about it | All staff | Same day | Slack #announcements | ISMS Manager | CEO |

DPDP note: the breach-notification duties in the DPDP Rules 2025 take effect on the commencement date set in the Rules; until then customer contracts and CERT-In still apply. The ISMS Manager tracks commencement in the Legal Register (ISMS-DOC-34).

## 8. Worked timeline (from INC-2026-014)

| Time (IST) | Event | Plan section |
|---|---|---|
| 09:12 | PagerDuty: API token used from unfamiliar IP against staging DB | 5.1 |
| 09:20 | On-call (SRE lead) acknowledges; time noticed recorded; declares SEV-1 (P1) as scope is unknown, opens #inc-2026-014 | 3, 4 |
| 09:35 | Unauthorised access confirmed → CERT-In category; deadline 15:20 in channel topic | 5.2, N1 |
| 09:40 | CTO, CEO, ISMS Manager briefed by phone | 3 |
| 09:45–10:05 | Boot volume backup and OCI audit export hashed (E01–E05); then token revoked, staging DB credentials rotated, quarantine NSG applied | 5.4, 5.3 |
| 11:15 | CERT-In report sent (1 h 55 m), acknowledgement 11:42 | N1 |
| 13:00 | DPDP and customer assessment: staging held synthetic data only → N3–N6 not required; CEO decision recorded; IC downgrades to SEV-2 | 7.2, 4 |
| 2026-05-18 | Eradication: CI log masking, GitHub OIDC for deploys, all CI secrets rotated | 5.5 |
| 2026-05-20 | CERT-In follow-up with root cause | N2 |
| 2026-05-22 | Closure checklist complete; PIR 2026-05-26 | 5.8, 5.9 |

## 9. Post-incident review

- Required within 10 working days for SEV-1/2; facilitated by someone who was not the IC; blameless language.
- Template: summary · impact · timeline · root cause and contributing factors (5 whys) · detection · response (went well / slowed us) · actions (owner, due, Jira) · ISMS updates (risks, playbooks, SoA, training) · sharing.
- Actions are labelled `pir-action` in Jira and reviewed monthly; actions that correct a nonconformity go to the Corrective Action Register (ISMS-DOC-18).
- Incident trends (by cause, severity, detection source, MTTD/MTTR) are reported quarterly and at management review.

## 10. Preparation and exercises

| Activity | Frequency | Owner | Last done |
|---|---|---|---|
| Tabletop exercise (executive + technical) | Twice a year | ISMS Manager | {{2026-08-22}} TT-2026-08 "Ransomware on build runner" |
| Evidence collection drill | Yearly | SRE lead | {{2026-09-12}} |
| PagerDuty coverage check (30-day lookahead) | Monthly | SRE lead | {{2026-10-01}} |
| Contact list verification | Every 6 months | ISMS Manager | {{2026-09-02}} |
| Break-glass account test (see BCP §7) | Quarterly | CTO | {{2026-10-06}} |
| Playbook review | Yearly per playbook | Playbook owner | See section 6 |
| Incident-role training for new IC rota members | Before first shift | ISMS Manager | Ongoing |

## Appendix A — Contacts (Confidential)

| Party | Contact | Verified |
|---|---|---|
| IC rota | PagerDuty schedule "SRE on-call" | Live |
| SRE lead / CTO / CEO / ISMS Manager | {{mobile numbers}} — phone tree order: IC → CTO → CEO | {{2026-09-02}} |
| CERT-In | {{incident@cert-in.org.in}} · {{toll-free number}} | {{2026-09-02}} |
| Data Protection Board | {{Board portal URL}} | {{2026-09-02}} |
| Cybercrime | cybercrime.gov.in · 1930 | {{2026-09-02}} |
| Oracle Cloud support | Console SR, Severity 1, CSI {{number}} | {{2026-09-02}} |
| AWS support | Console case, account 1111-2222-3333 | {{2026-09-02}} |
| Forensic provider (CERT-In empanelled) | {{firm, 24x7 number}} — call-off terms agreed | {{2026-09-05}} |
| External counsel | {{counsel@law.example}} | {{2026-09-05}} |
| Cyber insurer | {{claims@insurer}}, policy {{CY-2026-0001}} | {{2026-09-05}} |

## Appendix B — Templates
CERT-In initial report (T2), customer notice (T3), DPDP notice (T4) and holding statement (T5) are maintained in the Communication Plan section 7. Incident kickoff message: "[SEV-n SECURITY] {{INC-ID}} — {{what}} noticed at {{time IST}}. IC: {{role}}. All discussion in #{{channel}}. CERT-In due {{time}}. Next update {{time}}."

## Appendix C — Evidence handling (summary)

1. Order of volatility: running state → memory (if the playbook requires) → disk snapshots / boot volume backups → cloud control-plane logs → application and SaaS logs.
2. Hash every item at collection with `sha256sum`; keep `{{INC-ID}}-SHA256SUMS`; verify on every transfer.
3. Store in `s3://example-forensics/{{INC-ID}}/` (Object Lock compliance mode, 365 days; legal hold when counsel advises).
4. Complete chain of custody form EV-01 per item; certificate template EV-02 (Bharatiya Sakshya Adhiniyam 2023, s.63) prepared with counsel when evidence goes to police or court.
5. Logs: OCI and SaaS audit logs retained ≥ 180 days in India (archive bucket in ap-mumbai-1, 365 days); hosts synchronised via chrony.
6. People implicated in an incident do not collect or hold its evidence.

## Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{2.1}} | {{2026-08-30}} | Communications lead role for SEV-1 (CA-2026-010); status page first post ≤ 15 min; PB-09 added after INC-2026-031; tabletop lessons (snapshot before reimage) | CEO |
| {{2.0}} | {{2026-03-01}} | Rewritten — SEV-1..4 with PagerDuty mapping, CERT-In category prompt, DPDP notification rows, evidence appendix (RTP-09) | CEO |
| {{1.1}} | {{2025-09-01}} | Added PB-07, PB-08; contact list moved to appendix | CEO |
| {{1.0}} | {{2025-03-12}} | First issue | CEO |
