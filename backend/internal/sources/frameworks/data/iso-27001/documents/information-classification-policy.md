---
slug: information-classification-policy
title: Information Classification and Labelling Policy
kind: policy
mandatory: false
clauses: []
controls: ["A.5.12", "A.5.13", "A.5.9", "A.5.10", "A.5.14", "A.7.10", "A.7.14", "A.8.10", "A.8.12"]
owner: ISMS Manager
approver: CEO
review: Annually, and when a new type of sensitive data, a new law or regulation (e.g. DPDP Rules), or a major new system is introduced
purpose: Defines Example Co's four classification levels, the criteria and legal drivers for each, who classifies, how each level is labelled in documents, email, repositories, cloud and on paper, and the handling rules for storing, sharing, transferring, printing, retaining and disposing of information at each level.
audience: All employees and contractors; information owners; SRE and engineering for technical enforcement
tips:
  - Use your own systems in the examples — people classify by recognising similar things, not by reading definitions.
  - Make customer personal data and secrets Restricted by default; auditors check this first in a SaaS company.
  - Location-based labelling (a Restricted Shared Drive, tag defaults on the prod compartment) is legitimate and far easier than per-file discipline.
  - The handling matrix is the heart of the policy; if a level has no different rules, merge it with another.
  - Check the matrix is consistent with the AUP, transfer policy and cryptography standard.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. This is not legal advice; confirm legal drivers with counsel.

# Information Classification and Labelling Policy

| | |
|---|---|
| Document ID | ISMS-DOC-24 |
| Version | {{2.0}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-07-01}} |
| Classification | Internal |
| Next review | {{2027-07-01}} |

## 1. Purpose

Not all information needs the same protection. This policy gives everyone at Example Co a shared, simple way to decide how sensitive information is and what that means for how it is stored, shared and destroyed. It supports controls A.5.12 (classification), A.5.13 (labelling) and the handling rules referenced by the Acceptable Use Policy (ISMS-DOC-23) and the Information Transfer Policy (ISMS-DOC-25).

## 2. Scope

All information created, received or processed by Example Co, in any form (electronic, paper, verbal), including information held by suppliers on our behalf, and the systems and media that hold it.

## 3. Classification levels

| Level | Harm test — if disclosed, altered or lost… | Typical examples at Example Co | Default access |
|---|---|---|---|
| **Public** | No harm; approved for publication by an authorised person | Website, published product docs, job adverts, press releases, public status page, open-source code | Anyone |
| **Internal** | Minor inconvenience or embarrassment; not intended for outsiders | Confluence how-tos, team calendars, most Jira tickets, internal announcements, office procedures, org chart | All staff and contractors |
| **Confidential** | Significant harm to Example Co, a customer or partner — financial, competitive, contractual or reputational | Source code and IaC, architecture diagrams, customer contracts and pricing, financial reports, risk register, supplier assessments, employee HR files (except IDs/health/bank), security logs, unpublished roadmap | Teams with a need to know |
| **Restricted** | Severe harm — legal or regulatory consequences, large-scale customer impact, or compromise of systems | Customer tenant data and production DB, backups, tenant exports, support tickets with end-user details, secrets/keys/tokens, pentest and vulnerability findings, incident evidence, employee ID numbers (Aadhaar, PAN), bank details, health information, salary data | Named individuals with owner approval |

**Default:** information that has not been classified is **Internal**. If it obviously contains personal data of customers' users or credentials, treat it as **Restricted** until the owner decides.

**Aggregation:** a collection can be more sensitive than its parts (e.g. a list of all customer admin emails is Restricted even if each address is low risk alone).

**Integrity and availability:** classification above is driven by confidentiality. Owners also record integrity and availability needs as *criticality 1–5* in the Asset Inventory (ISMS-DOC-22), which drives backup, change control and monitoring. Example: the public status page is Public but criticality 4 (availability during incidents matters); audit logs are Confidential but need integrity protection.

## 4. Legal, regulatory and contractual drivers

These set the minimum level regardless of business opinion.

| Driver | Information affected | Minimum level | Handling consequence |
|---|---|---|---|
| Digital Personal Data Protection Act 2023 — Example Co as **processor** for customers (data fiduciaries) | Personal data in ExampleCloud tenants | Restricted | Process only on customer instruction; security safeguards; breach reported to customer without delay; deletion at end of contract |
| DPDP Act 2023 — Example Co as **data fiduciary** for staff, candidates, website leads | HR, payroll, recruitment, CRM data | Confidential; IDs, bank, health = Restricted | Purpose limitation; retention per schedule; data principal rights handled by HR/ISMS |
| CERT-In Directions (April 2022) | ICT system logs | Confidential | Retain 180 days within India; integrity-protected; available to CERT-In on request |
| Customer MSA confidentiality and data residency clauses | Customer data, configurations, tickets | Restricted (data) / Confidential (configs) | India-only storage (OCI ap-mumbai-1, AWS ap-south-1); no sharing without DPA |
| Companies Act 2013 / Income-tax Act | Books of account, invoices | Confidential | 8-year retention; integrity |
| NDAs with partners and pentest vendors | Partner information, pentest reports | As stated in NDA; pentest = Restricted | Named readers only |
| Card network rules (if card data ever handled) | Card numbers | Restricted — **prohibited** in Example Co systems | Payments via payment gateway only |

## 5. Roles and responsibilities

| Role | Responsibility |
|---|---|
| Information owner (role named in the Asset Inventory) | Assigns and reviews the classification of their information; approves access to Confidential/Restricted; approves declassification. |
| All staff and contractors | Apply labels to what they create; handle information according to its label; ask when unsure; report mis-handling. |
| ISMS Manager | Maintains this policy, runs training and quarterly label checks, maintains DLP rules. |
| SRE lead | Implements technical labelling and enforcement in OCI, AWS and GitHub (tags, tag defaults, policies). |
| HR manager | Ensures HR data is classified and stored in the restricted HR Shared Drive. |

## 6. Labelling

### 6.1 Rules
- **Restricted** information is always labelled. **Confidential** is labelled where the format allows. **Internal** is the unlabelled default. **Public** is labelled when published.
- Prefer location- and system-based labels that apply automatically over manual per-file labels.
- Labels state only the level — never describe the content in the label (no "M&A target X").

### 6.2 Labelling by format

| Format | Public | Internal | Confidential | Restricted |
|---|---|---|---|---|
| Google Docs / Sheets / Slides | Footer "Public" | — (default) | Drive label *Classification = Confidential* + header "CONFIDENTIAL — Example Co" (template) | Drive label *Restricted* (mandatory in Restricted Shared Drives) + header "RESTRICTED — named recipients only" |
| PDF sent externally | Footer | — | Footer + watermark | Footer + watermark with recipient name |
| Email | — | — | Subject prefix `[Confidential]` | Do not put content in email; send a Drive link; subject `[Restricted]` |
| Jira / Confluence | Space "Public docs" | Default | Issue security level / page restriction "Confidential" | Issue security level "Restricted" (named group) |
| GitHub repositories | Topic `classification-public` | — | Topic `classification-confidential` (default for private repos) | Topic `classification-restricted` + README banner |
| OCI resources | Tag `Ops.Class=Public` | `Ops.Class=Internal` | `Ops.Class=Confidential` | `Ops.Class=Restricted` (tag default, required, on `prod` and `security` compartments) |
| AWS resources | Tag `class=public` | `class=internal` | `class=confidential` | `class=restricted` (tag policy required on DR account) |
| Shared Drives | "Public assets" | Team drives | "Legal (Confidential)", "Finance (Confidential)", "HR (Confidential)" | "Customer-Data (Restricted)", "Security-Findings (Restricted)", "HR-IDs (Restricted)" |
| Laptops, keys, media | — | Asset tag with inventory ID | — | Removable media: sticker "RESTRICTED — return to IT" |
| Paper | — | — | Header on each page | Header + cover sheet; numbered copies |

## 7. Handling matrix

| Action | Public | Internal | Confidential | Restricted |
|---|---|---|---|---|
| **Store** | Anywhere | Company systems only (Workspace, Confluence, GitHub, Jira) | Company systems; access limited to team/group; not on personal devices | Only approved systems: prod DB, Restricted Shared Drives, OCI Vault, password manager, encrypted buckets. Never on laptops except transient, encrypted, deleted after task |
| **Access** | Anyone | Staff and contractors | Need-to-know groups; reviewed quarterly | Named individuals, owner approval, MFA with security key; reviewed quarterly; access logged |
| **Share internally** | Freely | Freely | Group or named sharing | Named individuals only; Drive link, no copies |
| **Share externally** | Freely | Business need | NDA/contract in place; owner approval; named accounts; expiry ≤ 90 days | Contract + DPA in place; owner **and** ISMS Manager approval; allow-listed domain; expiry ≤ 30 days; via approved channel (ISMS-DOC-25) |
| **Transfer (electronic)** | Any | Company email/chat | Company email (TLS), Drive link; encrypted if attachment | No email attachments or chat; SFTP, customer bucket with pre-authenticated request (≤ 72 h), or Drive link; encrypted end to end |
| **Transfer (physical)** | Any | Normal post | Sealed, tracked courier | Encrypted device + tamper-evident packaging; key sent separately; logged |
| **Verbal** | Any | Internal meetings | Verify participants; not in public | Verified participants only; private room; no voicemail |
| **AI tools** | Any | Approved tools | Approved tools with data controls (AUP §6) | **Never** |
| **Print** | Any | Allowed | Avoid; collect immediately; locked away | Only with owner approval; never left unattended; shred after use |
| **Retain** | As needed | Per retention schedule | Per retention schedule | Per retention schedule and contract; minimised (DPDP purpose limitation) |
| **Dispose (electronic)** | Delete | Delete | Delete + empty trash | Crypto-erase/secure delete; bucket lifecycle; certified wipe for devices; logged |
| **Dispose (paper/media)** | Recycle | Recycle | Cross-cut shredder | Cross-cut shredder or certified destruction with certificate; logged |

## 8. Worked examples

| Item | Classification | Why | Handling note |
|---|---|---|---|
| Customer asks Support for a CSV of their users' login history | Restricted | End-user personal data (DPDP) | Generate into tenant-exports bucket; PAR 72 h via in-app message; delete after download |
| Engineer's design doc for new billing service | Confidential | Architecture of a production system | Confluence page restricted to Engineering |
| Q3 board deck with revenue figures | Confidential | Financial, non-public | Shared Drive "Finance"; board members via named share |
| Pentest report from {{vendor}} | Restricted | Unfixed vulnerabilities | Security-Findings drive, viewer-only, download disabled |
| Laptop asset list | Internal → Confidential | Contains serials and assignments | Kept in ISMS register (Confidential) |
| Slide deck shown at a customer webinar | Public (after event) | Approved for publication | Declassified by CEO after event |
| Screenshot of a production error with a customer email visible | Restricted | Personal data | Redact before attaching to Jira; never paste into chat or AI tools |

## 9. Reclassification and review

- Owners review classification of their assets during the 90-day inventory verification and when content or context changes.
- Declassification (e.g. roadmap after launch) requires owner approval and is recorded in the Asset Inventory.
- Information received from customers or partners keeps at least the protection they require; their labels are mapped: *Customer "Confidential"/"Secret" → Example Co Restricted; "Internal" → Confidential.*

## 10. Training and compliance

- Classification is covered in induction and the annual refresher, with a quiz using the examples above.
- The ISMS Manager runs a quarterly label check (sample of Restricted Drive files, all repos, all cloud resources) and reports results in Security Metrics (ISMS-DOC-14).
- Mishandling is handled under the AUP and, where data is exposed, the incident process.

| Quarterly label check | Q3 2026 | Q4 2026 |
|---|---|---|
| Drive files in Restricted drives sampled / correct | 20 / 18 | 20 / 19 |
| GitHub repos with classification topic | 58 / 63 | 63 / 63 |
| Cloud resources with Class tag | 47 / 49 | 49 / 49 |

## 11. Exceptions

Requested through an ISMS ticket with justification and compensating controls; approved by the ISMS Manager (and the information owner for Restricted); time-limited; recorded in the exceptions register.

## 12. Version history

| Version | Date | Change | Approved |
|---|---|---|---|
| 1.0 | {{2024-11-01}} | Three levels: Public, Internal, Confidential | CEO |
| 1.1 | {{2025-06-10}} | Added legal drivers table (DPDP Act 2023, CERT-In) | CEO |
| 2.0 | {{2026-07-01}} | Four levels — Restricted added; labelling by format (section 6); handling matrix extended to AI tools and verbal | CEO |
