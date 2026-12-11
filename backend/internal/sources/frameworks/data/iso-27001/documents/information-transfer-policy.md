---
slug: information-transfer-policy
title: Information Transfer Policy
kind: policy
mandatory: false
clauses: []
controls: ["A.5.14", "A.5.12", "A.5.20", "A.5.34", "A.6.6", "A.7.10", "A.8.12", "A.8.24"]
owner: ISMS Manager
approver: CEO
review: Annually, and when a new transfer channel, integration type or significant supplier is introduced, or after an incident involving a transfer
purpose: Sets the rules for moving Example Co information between people, systems and organisations — by email, chat, file sharing, APIs and integrations, replication, removable media, couriers and verbal communication — including protection per classification level, recipient verification, agreements with third parties, DLP checks and records.
audience: All employees and contractors; Support, Engineering and SRE for technical transfers; CEO and Finance head for agreements and payment instructions
tips:
  - Start by listing every channel actually used, including APIs, webhooks and replication — they move far more data than email.
  - Give people an approved, easy way to send Restricted data (customer bucket + expiring link); otherwise they will use attachments.
  - Tie every external recipient of Confidential or Restricted data to an agreement in the supplier register or customer contract.
  - Test DLP rules with harmless sample data each quarter so you know they fire.
  - Include verbal and payment-instruction rules; social engineering exploits them.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Classification levels refer to ISMS-DOC-24.

# Information Transfer Policy

| | |
|---|---|
| Document ID | ISMS-DOC-25 |
| Version | {{1.2}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-07-01}} |
| Classification | Internal |
| Next review | {{2027-07-01}} |

## 1. Purpose

Most data leaks happen while information is being sent or shared. This policy makes sure that every way information leaves or moves around Example Co is known, protected in proportion to its classification, agreed with the other party where it crosses our boundary, and traceable afterwards.

## 2. Scope

All transfers of Example Co information, and of customer information we process, whether:
- internal (between staff, teams or systems) or external (to/from customers, suppliers, regulators, partners);
- electronic, physical or verbal.

## 3. Transfer channels in use

| # | Channel | Typical use | Owner |
|---|---|---|---|
| C1 | Google Workspace email | Day-to-day communication | CTO |
| C2 | Google Chat | Internal messaging | CTO |
| C3 | Google Drive sharing | Documents, exports to customers | ISMS Manager |
| C4 | Jira Service Management portal | Customer support exchanges | Support lead |
| C5 | ExampleCloud in-app messaging and export feature | Tenant exports, admin notices | Head of Engineering |
| C6 | Object Storage pre-authenticated requests (PAR) | Bulk customer exports and imports | SRE lead |
| C7 | SFTP (customer imports) | Scheduled customer data loads | SRE lead |
| C8 | Public API and customer webhooks | Tenant data to/from customer systems | Head of Engineering |
| C9 | Supplier integrations (PagerDuty, email delivery provider) | Alerts, transactional email | SRE lead |
| C10 | Backup replication OCI → AWS | Encrypted DB backups | SRE lead |
| C11 | GitHub | Code, CI artefacts | Head of Engineering |
| C12 | Courier | Laptops, signed contracts | HR manager |
| C13 | Phone / video calls | Support, sales, incident bridges | Support lead |
| C14 | Removable media | **Prohibited** except encrypted IronKey by exception | ISMS Manager |

New channels must be approved through change management and added here.

## 4. Rules by classification and channel

| Channel | Public | Internal | Confidential | Restricted |
|---|---|---|---|---|
| Email internal (C1) | ✔ | ✔ | ✔ | Link only — no attachment |
| Email external (C1) | ✔ | Business need | NDA/contract; Drive link to named account preferred; attachment only as encrypted PDF with password sent by other channel | ✘ — use C5/C6/C7 or Drive link to allow-listed domain |
| Chat (C2) | ✔ | ✔ | Internal spaces only; no external guests | ✘ — reference the ticket ID instead |
| Drive sharing external (C3) | ✔ | Named accounts | Named accounts; expiry ≤ 90 days | Allow-listed customer domains only; named accounts; expiry ≤ 30 days; download disabled where practical; owner + ISMS Manager approval |
| Support portal (C4) | ✔ | ✔ | ✔ | Attachments allowed from customer to us; outbound Restricted via C5/C6 |
| Exports (C5/C6) | — | — | ✔ | ✔ — PAR ≤ 72 h, deleted after download |
| SFTP (C7) | — | — | ✔ | ✔ — key auth, per-customer chroot, IP allow-list |
| API / webhooks (C8, C9) | ✔ | ✔ | TLS 1.2+, authenticated | TLS 1.2+, signed payloads (HMAC), data minimised, contract/DPA, logged |
| Replication (C10) | — | — | — | Client-side encryption + KMS; OIDC short-lived role; TLS-only bucket policy |
| Courier (C12) | ✔ | Tracked | Tracked, sealed | Encrypted device, tamper-evident bag, key/PIN sent separately, logged |
| Calls (C13) | ✔ | ✔ | Verify participants | Verify identity; private room; no voicemail detail; no recording without consent |
| Removable media (C14) | ✘ | ✘ | ✘ | Encrypted IronKey only, ISMS Manager approval, logged, returned and wiped |

## 5. General rules for everyone

1. **Right recipient.** Double-check addresses; Gmail's external-recipient warning is on — read it. Prefer selecting from the directory over typing.
2. **Minimum data.** Send only what the recipient needs; redact or aggregate where possible.
3. **Links, not copies.** Share Drive links to named accounts rather than attachments, so access can be revoked.
4. **No personal channels.** Never send company information to or from personal email, WhatsApp, Telegram or personal cloud storage.
5. **No password-in-the-same-email.** If a file must be encrypted, send the password by another channel (phone, SMS).
6. **Verify unusual requests.** Any request to change bank details, make an urgent payment, or send sensitive data — especially "from the CEO" — is verified by calling a known number (section 9).
7. **Report mistakes immediately** to security@example.co. A mis-sent file revoked in minutes is a near miss; one discovered next week may be a notifiable breach.

## 6. Technical controls

| Control | Setting | Owner | Evidence |
|---|---|---|---|
| Workspace external sharing | Allow-listed domains for OU /Support; warn on external share for other OUs; default link sharing = Restricted | ISMS Manager | Admin console screenshot (quarterly) |
| Workspace DLP | "Restricted external share" → block + alert; "India PII (Aadhaar, PAN)" → warn + alert; "Card numbers" → block; applies to Drive and Gmail | ISMS Manager | DLP rule export; quarterly test log |
| Gmail | Auto-forwarding to external disabled; external-sender banner; attachment PII scan | CTO | Admin settings |
| Email authentication | SPF `-all`, DKIM 2048-bit, DMARC `p=reject` with reports, MTA-STS `enforce`, TLS-RPT | SRE lead | `dig` output; DMARC summaries |
| TLS | TLS 1.2+ on all public endpoints; HSTS; weak ciphers disabled | SRE lead | Pahredar endpoint scanner report |
| Webhooks | HMAC-SHA256 signature header; retries; customer endpoint must be HTTPS | Head of Engineering | Code + API docs |
| Backup replication | `age` encryption + S3 SSE-KMS; OIDC role `backup-writer`; bucket denies non-TLS; Object Lock | SRE lead | Workflow file; bucket policy |
| USB storage | Blocked by MDM (macOS/Windows profiles) | SRE lead | MDM profile export |
| Logging | Drive audit, Gmail log search, OCI Object Storage access logs, API gateway logs kept 365 days in India | SRE lead | Retention config |

### 6.1 DLP test (quarterly)

| Date | Test | Expected | Result |
|---|---|---|---|
| {{2026-10-06}} | Share Drive file labelled Restricted to test gmail.com account | Blocked + alert | ✔ blocked, alert in 2 min |
| {{2026-10-06}} | Email with 5 dummy PAN numbers to external test address | Warning + alert | ✔ |
| {{2026-10-06}} | Upload dummy card numbers to Drive | Blocked | ✔ |
| {{2026-10-06}} | Auto-forward rule to personal address | Not allowed | ✔ option unavailable |

## 7. Procedures

### 7.1 Sending a tenant export to a customer (Restricted)
1. Customer admin requests via in-app or support portal; Support raises a ticket.
2. Verify the requester is a current tenant admin in ExampleCloud (not by email address alone).
3. Generate the export into `tenant-exports/<customer>/`.
4. Create a PAR valid for 72 hours; send it via in-app message to the admin.
5. Record in the ticket: file name, SHA-256, PAR expiry, recipient.
6. After download (Object Storage access log) or expiry, delete the PAR and, after 7 days, the object.

### 7.2 Receiving data from a customer
Customers upload via SFTP (C7) or the support portal. Files are malware-scanned on arrival; Restricted imports are deleted from the landing area within 7 days of successful load.

### 7.3 Sharing data with a supplier
1. Check the supplier is in the Supplier Register with a current contract and DPA covering this data.
2. Confirm the channel is approved (section 4) and send the minimum necessary.
3. Record the transfer in the ticket; for recurring feeds, add the integration to the Asset Inventory (ISMS-DOC-22).

### 7.4 Courier shipment of a laptop or encrypted media
Wipe or encrypt the device; seal in a tamper-evident bag; record bag number and tracking ID; send PIN/password separately by SMS to the verified recipient; confirm receipt and bag intact.

## 8. Agreements with external parties

No Confidential or Restricted information is transferred to a third party without an agreement. Minimum content:

| Clause | Requirement |
|---|---|
| Purpose and data | Purpose of transfer, data categories, classification, whether personal data (DPDP) |
| Protection | Encryption in transit (TLS 1.2+) and at rest; access limited to need-to-know; MFA on portals |
| Location | Storage/processing locations; India-only where customer contracts require it |
| Onward transfer | Sub-processors only with notice/approval; same obligations flow down |
| Incident notification | Notify Example Co within **24 hours** of becoming aware, so we can meet CERT-In's 6-hour reporting and DPDP obligations |
| Return / deletion | Return or delete at end of contract within {{30}} days, with written confirmation |
| Assurance | Right to request ISO 27001 certificate, SOC 2 report or questionnaire |
| Confidentiality | Survives termination |

| Party | Data transferred | Channel | Agreement | DPA | Notice | Deletion |
|---|---|---|---|---|---|---|
| Customers (all) | Tenant data, exports, webhooks | C5, C6, C7, C8 | MSA §9 + DPA | Yes | 24 h (us to them) | 30 days post-term |
| AWS | Encrypted backups | C10 | AWS Customer Agreement + DPA | Yes | Per DPA | On closure |
| PagerDuty | Staff contact details, alert titles (no customer PII) | C9 | Subscription + DPA | Yes | Per DPA | On termination |
| Email delivery provider | End-user email addresses for notifications | C9 | Contract + DPA | Yes | 24 h | 30 days |
| Payroll provider | Employee PII, bank details | Provider portal (TLS, MFA) | Services agreement + DPA | Yes | 24 h | 90 days |
| Pentest vendor | Staging credentials, findings | Drive (Restricted), call | NDA + SoW | n/a | 24 h | 30 days after report |

## 9. Payment instructions and verbal requests

- Any change to supplier bank details, or a payment request outside normal process, is verified by calling the supplier on the number held in the accounting system — never a number from the request email. The Finance head records the call (date, person, number) on the invoice.
- Support verifies callers asking about an account by the in-app verification code; staff never disclose account data to an unverified caller.
- Incident bridges with Restricted detail are held on company Google Meet with invited participants only.

## 10. Records and monitoring

| Record | Where | Retention |
|---|---|---|
| Drive sharing audit log | Workspace audit → export bucket | 365 days |
| Export tickets with hash and PAR expiry | Jira Service Management | 3 years |
| Object Storage access logs (tenant-exports) | OCI Logging → audit-log-archive | 365 days |
| DLP alerts and decisions | Workspace security centre + ISMS tracker | 3 years |
| Courier and media log | ISMS Shared Drive | 3 years |
| Quarterly external sharing review | ISMS Shared Drive | 3 years |

**Quarterly external sharing review ({{Q4 2026}}):** public links 3 (marketing assets, Public — OK); external shares 128 to 19 domains; 11 revoked as stale; 1 escalated — support CSV with 214 end-user emails shared to a customer contact's personal Gmail (INC-2026-044): revoked in 40 minutes, deletion confirmed, customer (data fiduciary) informed the same day; follow-up: allow-list enforced for OU /Support.

## 11. Breaches and exceptions

Breaches are handled under the AUP and disciplinary process; transfers that expose Restricted data are handled as incidents. Exceptions are requested via an ISMS ticket, time-limited and approved by the ISMS Manager and the information owner.

## 12. Version history

| Version | Date | Change | Approved |
|---|---|---|---|
| 1.0 | {{2025-06-10}} | First issue | CEO |
| 1.1 | {{2026-01-15}} | Removable media prohibited except encrypted IronKey; DLP tests added | CTO |
| 1.2 | {{2026-07-01}} | Aligned with four-level classification; API/webhook and replication rules; agreements table; payment verification | CEO |
