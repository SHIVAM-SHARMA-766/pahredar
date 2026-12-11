---
slug: incident-register
title: Information Security Incident Register
kind: register
mandatory: false
clauses: ["9.1", "10.2"]
controls: ["A.5.24", "A.5.25", "A.5.26", "A.5.27", "A.5.28", "A.6.8"]
owner: ISMS Manager
approver: CTO
review: Updated per incident; reviewed monthly in the ISMS meeting; trend analysis quarterly and at every management review
purpose: Records every information security incident and near miss with its severity, timings, regulatory and customer notifications, root cause, linked risks, evidence and post-incident actions, so that response can be verified, deadlines proven and trends analysed.
audience: ISMS Manager, incident commanders, CTO, CEO, internal and external auditors
tips:
  - Keep the register as a view over the incident tickets (Jira filter or export) so it never drifts from the source records; this document is the dated snapshot.
  - Record times, not just dates — time noticed, time CERT-In report sent, time customer notified. The deadlines are measured in hours.
  - Record "not reportable" and "notice not required" decisions with who decided; an empty cell looks like a missed duty.
  - Use a fixed list of root-cause categories so the trend table is meaningful.
  - Log near misses too — a register with zero near misses suggests people are not reporting.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Severity levels and notification rules follow the Incident Response Plan (ISMS-DOC-31). The full register lives in Jira project `SEC`; this snapshot is the extract presented at management review.

# Information Security Incident Register

| | |
|---|---|
| Document ID | ISMS-DOC-32 |
| Snapshot | {{2026-10-31}} (period {{2025-10-01}} to {{2026-10-31}}) |
| Owner | {{ISMS Manager}} |
| Reviewed by | {{CTO}} on {{2026-11-04}} |
| Classification | Confidential — internal only |
| Source of truth | Jira `SEC` project, issue type "Security Incident" (filter {{SEC-INC-ALL}}) |
| Next snapshot | {{2027-01-31}} (quarterly) |

## 1. How to use this register

- **One row per incident** declared under the Incident Response Plan, created by the incident commander at declaration and completed at closure.
- **Events** that were triaged and closed as not-an-incident stay in Jira (`SEC`, outcome "Event") and are counted in section 6, not listed here.
- **Times are IST.** "Noticed" is the time the incident was first noticed or reported — it starts the CERT-In 6-hour clock.
- **Evidence** column refers to `s3://example-forensics/<INC-ID>/` with hash manifest and custody forms (IRP Appendix C).
- **Root-cause categories:** Identity & credentials · Secrets handling · Configuration drift · Change management · Backup & monitoring · Data handling by staff · Lost/stolen device · External attack · Supplier.

## 2. Summary of the period

| Measure | Value |
|---|---|
| Incidents in this extract | 10 (SEV-1: 1, SEV-2: 5, SEV-3: 3, SEV-4: 1) — INC-2026-014 counted as SEV-2 after downgrade from SEV-1 |
| CERT-In reportable | 5 — all reported within 6 h (fastest 1 h 55 m, slowest 5 h 40 m) |
| Personal data breaches | 1 (INC-2026-002; Example Co as Data Processor; customer notified within contract) |
| Customer notifications | 2 incidents (INC-2026-002, INC-2026-031) — both within contractual deadlines |
| Median time to acknowledge (SEV-1/2) | 7 min |
| Median time to contain (SEV-1/2) | 52 min |
| PIRs held for SEV-1/2 | 6 of 6, median 6 working days after closure |
| PIR actions | 34 raised · 29 closed · 5 open (1 overdue) |

## 3. Register

| ID | Opened | Title | Source | Sev | Root cause category | CERT-In (noticed → sent) | DPDP / customer notice | IC | Risk | PIR | Closed |
|---|---|---|---|---|---|---|---|---|---|---|---|
| INC-2025-014 | 2025-10-08 | Engineer's Workspace session stolen via AiTM phishing page | Workspace alert centre | SEV-2 | Identity & credentials | Yes — phishing + unauthorised access · 10:05 → 13:45 (3 h 40 m) | Not required — no personal or customer data accessed (mailbox audit reviewed); CEO 2025-10-08 | SRE lead | R-001 | PIR-2025-014 | 2025-10-10 |
| INC-2025-015 | 2025-10-21 | Company laptop stolen from car | Staff report | SEV-3 | Lost/stolen device | No — device encrypted, no evidence of access; ISMS Manager | Not required — FileVault on, MDM wipe confirmed 2025-10-21 18:12 | On-call | R-008 | Lessons field | 2025-10-22 |
| INC-2025-016 | 2025-11-04 | Three leavers still members of GitHub org `example-co` | Q4 access review | SEV-3 | Identity & credentials | No — no use after exit found in audit log; ISMS Manager | Not required | On-call | R-005 | PIR-2025-016 | 2025-11-07 |
| INC-2025-017 | 2025-11-19 | SSH (22) opened to 0.0.0.0/0 on staging bastion via console | Pahredar `/scan` | SEV-3 | Configuration drift | No — scanning/brute force seen, no successful login, not a critical system; CTO decision | Not required | On-call | R-014 | Lessons field | 2025-11-20 |
| INC-2025-018 | 2025-12-02 | Layer-7 flood on public API, p95 latency 8 s for 40 min | PagerDuty (latency SLO) | SEV-2 | External attack | Yes — DDoS · 14:20 → 17:10 (2 h 50 m) | Status page posts; no customer data affected | SRE lead | R-003 | PIR-2025-018 | 2025-12-04 |
| INC-2025-019 | 2025-12-16 | Jira and Workspace audit logs held only by native retention, under 180 days | Internal audit prep | SEV-4 | Backup & monitoring | No — compliance gap, not an attack; ISMS Manager | Not required | ISMS Manager | R-007 | Lessons field | 2026-01-30 |
| INC-2026-002 | 2026-01-14 | Customer B export shared by public Drive link, downloaded by 21 external IPs | Customer report | SEV-2 | Data handling by staff | Yes — data leak · 08:40 → 11:55 (3 h 15 m) | Customer B notified 13:30 (4 h 50 m; DPA 24 h); Example Co = Data Processor, Customer B notified Board/individuals with our fact pack | SRE lead | R-011, R-006 | PIR-2026-002 | 2026-01-20 |
| INC-2026-007 | 2026-02-11 | Classic GitHub PAT leaked in a public gist; 3 private repos cloned | GitHub secret scanning partner alert | SEV-2 | Secrets handling | Yes — unauthorised access · 07:10 → 12:50 (5 h 40 m) | Not required — repos held code and staging config, no personal data; CEO | CTO | R-004 | PIR-2026-007 (PM-07) | 2026-02-16 |
| INC-2026-014 | 2026-05-17 | Unauthorised access to staging database with token leaked in CI log | PagerDuty (anomalous token use) | SEV-1 → SEV-2 | Secrets handling | Yes — unauthorised access · 09:20 → 11:15 (1 h 55 m) | Not required — synthetic data only; CEO 13:05 | SRE lead | R-004 | PIR-2026-014 | 2026-05-22 |
| INC-2026-031 | 2026-07-02 | ExampleCloud API outage 6 h after failed schema migration; restore delayed | PagerDuty (5xx rate) | SEV-1 | Change management | No — no malicious activity; decision CTO 10:40 recorded | Customers notified per contract (A: 09:50, B and C: 11:30); status page from 09:52 | SRE lead | R-002, R-009 | PIR-2026-031 | 2026-07-06 |

## 4. Incident details

### INC-2025-014 — Workspace session stolen via AiTM phishing (SEV-2)
- **What happened:** an engineer followed a link in a fake "GitHub security notice" to an adversary-in-the-middle page, entered password and TOTP; the attacker replayed the session cookie and read the mailbox for 22 minutes.
- **Detection → containment:** Workspace "suspicious login" alert 10:05 → sign-out, password reset, OAuth token revocation 10:21 (16 min).
- **Evidence:** Workspace login and Gmail audit exports, phishing email with headers (E01–E04, hashed).
- **Root cause:** TOTP is phishable; no device-bound access. **Actions:** FIDO2 keys for admins and engineering (OBJ-01, RTP-01); context-aware access for managed devices (RTP-02); phishing simulation themed on AiTM.

### INC-2025-015 — Laptop stolen (SEV-3)
- MDM showed FileVault enabled and last check-in 2 h before theft; remote wipe confirmed 18:12. Police complaint filed by the employee. **Lesson:** none beyond reinforcing "never leave devices in vehicles" in the awareness tip of the month.

### INC-2025-016 — Leavers still in GitHub org (SEV-3)
- Found in the quarterly access review; leaver exits 9, 23 and 41 days earlier. GitHub audit log showed no activity after exit dates. **Root cause:** manual leaver checklist with no GitHub step owner. **Actions:** SCIM from Workspace (RTP-05); R-005 re-scored 9 → 12.

### INC-2025-017 — SSH open to the internet on staging bastion (SEV-3)
- Opened in the OCI console for a debugging session and not closed; exposed for 26 h; Pahredar endpoint scan flagged port 22; `auth.log` showed 3,400 failed attempts, no success (key-only auth). **Actions:** console write access removed for engineers (Terraform only), daily inventory diff (RTP-16).

### INC-2025-018 — Layer-7 flood on public API (SEV-2)
- 40 minutes of HTTP request flood from ~2,000 IPs. WAF rate-limit rule raised from monitor to block at 14:48; latency normal 15:00. CERT-In report sent 17:10 with source IP list. **Actions:** permanent per-token rate limits; PB-08 updated with WAF commands.

### INC-2025-019 — Audit log retention below 180 days (SEV-4)
- During audit preparation, Jira and Workspace audit logs were found to rely on native retention without export, so CERT-In's 180-day expectation could not be shown. **Actions:** daily exports to `log-archive-prod` in ap-mumbai-1 with 365-day retention (RTP-10); R-007 re-scored 9 → 12 until done.

### INC-2026-002 — Customer export shared publicly (SEV-2, personal data)
- A support agent shared a CSV export of Customer B's end users via "anyone with the link" to help a colleague; the link was posted on a public forum. 1,284 records (names, emails, phone numbers). Timeline in A.5.26 guidance and PIR-2026-002.
- **Evidence:** Drive audit export, forum screenshot with URL and time, link-sharing settings (E01–E06); legal hold HOLD-2026-01; certificate EV-02 issued to cyber police 2026-02-03.
- **Root cause:** external link sharing allowed for the Support OU; exports not needed for the task. **Actions:** Workspace DLP and external sharing allow-list (RTP-14); support tooling changed so exports are not required for troubleshooting; AUP refresher.

### INC-2026-007 — Leaked GitHub token (SEV-2)
- Classic PAT pasted in a public gist; used from an unknown IP to clone 3 private repos. **CERT-In report took 5 h 40 m** because the approving CTO was travelling and the deputy approval path was unclear. **Root cause:** no token governance (PM-07). **Actions:** fine-grained PATs with 30-day maximum (ISMS-455), GitHub App auth for the tool (ISMS-456), CEO named as alternate CERT-In approver in IRP v2.0, TNA-02 CERT-In reporting training.

### INC-2026-014 — Staging database accessed with token from CI log (SEV-1 → SEV-2)
- Declared SEV-1 at 09:20 with unknown scope; downgraded at 13:00 when staging was confirmed to hold synthetic data only. Evidence captured before containment (boot volume backup, OCI audit export). **Actions:** CI log masking, OIDC federation for deploys (no long-lived cloud keys in CI), secret scanning on Actions logs.

### INC-2026-031 — 6-hour API outage after failed migration (SEV-1)
- 09:05 schema migration on `core-db` (OCI Autonomous Database) locked and partly rewrote a core table; 09:12 declared SEV-1. Rollback impossible without a restore; point-in-time clone to 08:55 started 10:20 but the runbook referenced an old wallet and connection strings, costing ~2 h. Service restored 15:10, monitoring until 16:10. Data loss: none beyond 10 minutes of requests, replayed from the queue.
- During the review it emerged that backup-failure notifications for the DR copy went to a personal mailbox (later CA-2026-014).
- **Communication:** first status page post at 09:52, 40 min after declaration → customer complaint → CA-2026-010.
- **Actions:** migrations require a tested rollback and run behind a feature flag; restore runbook PB-09 rewritten and tested quarterly; communications lead role; extra management review MR-2026-X1 (second-region DR test approved).

## 5. Open post-incident actions

| Action | From | Description | Owner | Due | Status |
|---|---|---|---|---|---|
| ISMS-594 | PIR-2026-031 | Full second-region DR test (rebuild in AWS ap-south-1) | SRE lead | {{2026-11-30}} | Overdue — escalated to CTO, rescheduled {{2026-12-12}} |
| ISMS-597 | PIR-2026-031 | Migration linter blocks destructive DDL without rollback script | Head of Engineering | {{2026-12-15}} | In progress |
| ISMS-612 | TT-2026-08 | "Snapshot first" step in PB-03 | SRE lead | {{2026-09-05}} | Done |
| ISMS-640 | Evidence drill | AVML memory capture in golden image | SRE lead | {{2026-12-31}} | In progress |
| RTP-01 | PIR-2025-014 | FIDO2 for all staff (phase 2) | CTO | {{2026-12-31}} | In progress (83% → 96%) |
| RTP-14 | PIR-2026-002 | DLP rules for customer exports in Support OU | Support lead | {{2026-04-30}} | Done |

## 6. Trend analysis (quarterly, presented at management review)

| Quarter | Events triaged | Incidents | SEV-1/2 | CERT-In reports | Median MTTD | Median MTTC (SEV-1/2) | Near misses |
|---|---|---|---|---|---|---|---|
| Q4 2025 (Oct–Dec) | 512 | 6 | 2 | 2 | 1 h 20 m | 34 min | 9 |
| Q1 2026 (Jan–Mar) | 488 | 3 | 2 | 2 | 2 h 10 m | 1 h 05 m | 12 |
| Q2 2026 (Apr–Jun) | 455 | 3 | 1 | 1 | 2 h 10 m | 45 min | 14 |
| Q3 2026 (Jul–Sep) | 470 | 4 | 2 | 0 | 35 min | 48 min | 17 |

(Quarter totals include SEV-3/4 incidents in Jira not reproduced in section 3.)

**Root cause categories, this extract:** Identity & credentials 2, Secrets handling 2, Backup & monitoring 1, Change management 1, Configuration drift 1, Data handling by staff 1, Lost/stolen device 1, External attack 1. Taken together, credential-related causes (identity plus secrets) account for 4 of 10.

**Conclusions for management review MR-{{2026-02}}:**
1. Credential and token handling is the dominant cause — keep FIDO2 (OBJ-01) and long-lived-token removal as top priorities.
2. CERT-In timeliness improved after INC-2026-007 (5 h 40 m → 1 h 55 m) once a deputy approver was named and reporters were trained.
3. Detection time improved in Q3 (alert routing to PagerDuty, Pahredar scans); near-miss reporting is rising, which we read as healthier reporting culture rather than more risk.
4. Recovery capability, not prevention, drove the only SEV-1 — restore testing and DR evidence (BCP ISMS-DOC-33) need the same attention as preventive controls.

## 7. Near-miss log (extract)

| Date | Description | Reported by | Follow-up |
|---|---|---|---|
| 2026-03-04 | Phishing link clicked, page closed before credential entry (FIDO2 key refused) | Engineer | Positive example used in awareness |
| 2026-06-19 | Terraform plan would have made a bucket public; caught in PR review | Head of Engineering | Added policy check in CI (tfsec rule) |
| 2026-08-27 | Wrong customer selected in support tool before export; noticed before sending | Support agent | Confirmation step added for exports |

## 8. Version history

| Snapshot | Date | Change | Reviewed by |
|---|---|---|---|
| {{2026-10-31}} | {{2026-11-04}} | Quarterly snapshot; INC-2026-031 closed with PIR; trend table Q3 | CTO |
| {{2026-07-31}} | {{2026-08-05}} | Quarterly snapshot | CTO |
| {{2026-04-30}} | {{2026-05-06}} | Quarterly snapshot; root-cause categories introduced | CTO |
| {{2026-01-31}} | {{2026-02-04}} | First snapshot in this format (migrated from spreadsheet) | CTO |
