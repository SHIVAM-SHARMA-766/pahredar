---
slug: document-control-procedure
title: Document and Record Control Procedure
kind: procedure
mandatory: false
clauses: ["7.5"]
controls: ["A.5.1", "A.5.33", "A.5.37", "A.5.31", "A.8.10", "A.8.15"]
owner: ISMS Manager
approver: CTO
review: Annually, and when document tools, legal retention requirements or the organisation's structure change
purpose: Sets out how ISMS documents are created, identified, reviewed, approved, versioned, distributed, protected and withdrawn, and how records are stored, retained and disposed of — including external documents and a retention schedule that meets CERT-In, DPDP and company-law requirements.
audience: Document owners, ISMS Manager, all staff who create or use ISMS documents and records, auditors
tips:
  - Enforce the rules in the tool (page restrictions, approval workflow, branch protection, retention labels) rather than relying on people remembering them.
  - Keep documents and records separate — documents are maintained and versioned, records are kept unchanged and then disposed of.
  - Check that every retention period in the schedule is actually configured in the system that holds the data, and keep the output as evidence.
  - Personal data in records should be kept only as long as its purpose needs (DPDP Act); "forever" is not a retention period.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Legal retention periods are examples — confirm them with your legal and tax advisers.

# Document and Record Control Procedure

| | |
|---|---|
| Document ID | ISMS-DOC-13 |
| Version | {{1.4}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-02-20}} |
| Classification | Internal |
| Next review | {{2027-02-20}} |

## 1. Purpose

This procedure makes sure Example Co's ISMS documented information is identified, approved, current, available to the people who need it, protected, retained for the right time and securely disposed of, as required by ISO/IEC 27001:2022 clause 7.5.

## 2. Scope

- **Documents** — policies, standards, procedures, plans, templates and other information that is maintained and changes over time (e.g. Information Security Policy, Risk Methodology, Statement of Applicability).
- **Records** — evidence that something happened, kept unchanged once created (e.g. access review sign-offs, audit reports, management review minutes, incident timelines, logs, training records).
- **External documents** — laws, regulator directions, standards, contracts and supplier assurance reports that the ISMS depends on.

Out of scope: product documentation and customer-facing help content (controlled by the Product team's own process), except where it contains security commitments.

## 3. Roles

| Role | Responsibility |
|---|---|
| ISMS Manager | Owns this procedure and the document register; checks headers and review dates; runs quarterly checks |
| Document owner | Writes and maintains the document, starts reviews, ensures it is communicated |
| Approver | Confirms the document is suitable and adequate before release (see section 6) |
| Record owner | Ensures records are created, stored in the right location and retained per section 10 |
| SRE lead | Configures and verifies technical retention (logs, buckets, SaaS audit logs) |
| HR manager / Finance head | Own retention of HR and financial records |
| All staff | Use only the published version; do not keep uncontrolled copies |

## 4. Where documented information lives

| Type | Primary location | Tool controls |
|---|---|---|
| Policies, standards, procedures | Confluence space **ISMS** (published pages) | Edit restricted to `isms-editors`; page history; approval via page status "Approved" + approver comment |
| Technical standards and runbooks | GitHub repo `{{example-co/isms-docs}}` | CODEOWNERS, branch protection, PR approval, tags per approved version |
| Registers (risk, SoA, assets, suppliers) | Google Shared Drive **/ISMS/Registers** | Version history, restricted sharing, no external links |
| Records | Google Shared Drive **/ISMS/Records/<type>/<year>** | Restricted groups, retention via Google Vault, delete limited to ISMS core |
| HR records | HRIS + Shared Drive **/HR-Restricted** | HR only |
| Logs | OCI Logging → Object Storage `audit-log-archive` (ap-mumbai-1); AWS CloudWatch (ap-south-1) for DR | Retention rules, lifecycle policies, IAM restricted |
| Tickets as records (incidents, risk treatment, CAPA) | Jira project **ISMS** | Audit log, restricted permission scheme |

Printed copies are **uncontrolled** and must carry the footer "Uncontrolled when printed — check Confluence for the current version".

## 5. Identification and format

### 5.1 Numbering

| Prefix | Type | Example |
|---|---|---|
| ISMS-DOC-nn | Core ISMS documents required by clauses 4–10 | ISMS-DOC-06 Statement of Applicability |
| ISMS-POL-nn | Policies | ISMS-POL-04 Access Control Policy |
| ISMS-STD-nn | Technical standards | ISMS-STD-02 Cloud Hardening Standard |
| ISMS-PRO-nn | Procedures and runbooks | ISMS-PRO-05 Incident Response Procedure |
| ISMS-FRM-nn | Forms and templates | ISMS-FRM-03 Access Request Form |
| ISMS-REC-nn | Record types (in the retention schedule) | ISMS-REC-07 Access Review Record |

Numbers are issued by the ISMS Manager from the register and never reused, even after a document is withdrawn.

### 5.2 Header block (every document)

| Field | Content |
|---|---|
| Document ID | From the register |
| Title | Short and descriptive |
| Version | See 5.3 |
| Owner | Role, not person |
| Approved by | Role and date |
| Classification | Public / Internal / Confidential / Restricted |
| Next review | Date |

Every document ends with a **version history** table (version, date, change summary, approved by).

### 5.3 Versioning

| Version | Meaning | Approval |
|---|---|---|
| 0.1, 0.2 … | Draft — not for use | None |
| 1.0 | First approved release | Required |
| 1.1, 1.2 … | Minor change — wording, formatting, contact details, no change in meaning | Owner may approve; ISMS Manager informed |
| 2.0, 3.0 … | Major change — new or changed requirements, scope, roles or controls | Approver in section 6 |

### 5.4 Format and medium

- Documents are written in English, in Confluence or Markdown, using the templates in `ISMS / Templates`.
- Records are kept in their native system (Jira, Drive, logging) or exported as PDF/CSV with the export date in the file name: `{{YYYY-MM-DD}}_{{record-type}}_{{system}}.pdf`.
- Screenshots used as evidence must show the date/time and the system name.

## 6. Review and approval

| Document type | Reviewer | Approver |
|---|---|---|
| Information Security Policy, ISMS Scope | ISMS Manager, CTO | CEO |
| Topic-specific policies (ISMS-POL) | ISMS Manager + affected heads | CEO |
| Risk methodology, SoA, risk treatment plan | CTO | CEO (risk owners accept residual risk) |
| Technical standards (ISMS-STD) | SRE lead / Head of Engineering | CTO |
| Procedures, runbooks, forms | Process users | Document owner (minor) / CTO (major) |
| This procedure | ISMS Manager | CTO |

**Workflow**

1. Owner raises a Jira ticket `ISMS-DOC change` with the reason (review due, incident lesson, audit finding, new requirement).
2. Owner edits a draft (Confluence draft page or Git branch); version shows 0.x or the next version with status "Draft".
3. Reviewers comment within 5 working days.
4. Approver records approval — Confluence: sets status to "Approved" and comments "Approved v{{x.y}}"; Git: approves the PR (required by CODEOWNERS), then the owner tags `{{ID}}-v{{x.y}}`.
5. Owner publishes, updates the register (version, approval date, next review) and closes the ticket.
6. For major changes, the change is communicated per the Communication Plan row G1 (ISMS-DOC-12) and acknowledgement is collected where required.

**Review frequency:** policies and core ISMS documents at least yearly; procedures and standards at least every two years; all documents after a relevant incident, audit finding, organisational change or legal change. Jira creates a reminder 30 days before each next-review date.

## 7. Distribution, access and use

- Approved documents are published in one place only; links are shared, not attachments.
- Access follows classification:

| Classification | Who can view | Who can edit | Examples |
|---|---|---|---|
| Public | Anyone | Owner | Information Security Policy summary, security.txt |
| Internal | All staff and contractors | Owner + isms-editors | Most policies and procedures |
| Confidential | Named groups | Owner | Risk register, SoA, network diagrams, internal audit reports |
| Restricted | Named individuals | Owner | Pentest reports, competence records, incident evidence with personal data |

- View and edit rights are granted separately; most people get view only.
- External sharing of ISMS records is prohibited unless approved by the ISMS Manager (e.g. sharing the SoA with a customer under NDA), and is done through view-only, expiring links.
- The ISMS Manager runs a quarterly permissions check (Confluence space permissions export; `gam` query for externally shared files) and records the result.

## 8. Storage, preservation and protection

- All locations in section 4 are backed up or versioned by the platform; Google Shared Drive and Confluence version history are retained.
- Records must not be edited after creation. Corrections are made by adding a dated note, not by changing the original.
- Logs and evidence exports are stored in buckets with object versioning and retention rules to prevent early deletion.
- Formats are chosen to remain readable for the retention period (PDF/A, CSV, plain text); proprietary exports are converted.
- Restricted records are encrypted at rest by the platform and not downloaded to laptops except temporarily for audit.

## 9. Change control and obsolete documents

- Superseded versions remain in page/Git history; the published page shows only the current version.
- Withdrawn documents are moved to the read-only Confluence space **ISMS-Archive**, marked "WITHDRAWN {{date}} — do not use", and the register entry is set to Withdrawn.
- Superseded versions are kept for 3 years after withdrawal so the organisation can show what applied at a given time.

## 10. Retention schedule

Retention is the longest applicable legal, contractual or business requirement, but personal data is not kept beyond what its purpose needs.

| Rec. ID | Record type | Retention | Basis | Location | Owner | Disposal |
|---|---|---|---|---|---|---|
| ISMS-REC-01 | Production system, application and security logs | 365 days (never less than 180 days, stored in India) | CERT-In directions (Apr 2022): ICT logs for a rolling 180 days within India; investigation needs | OCI Logging (180 d) + `audit-log-archive` bucket, ap-mumbai-1 | SRE lead | Lifecycle rule auto-delete after 365 d |
| ISMS-REC-02 | Identity provider and SaaS audit logs (Google Workspace, GitHub) | 365 days | CERT-In; incident analysis — platform defaults are shorter, so exported weekly | Export bucket, ap-mumbai-1 | SRE lead | Lifecycle rule |
| ISMS-REC-03 | DR account logs (AWS CloudWatch, CloudTrail) | 365 days | Same as above | AWS ap-south-1 | SRE lead | Retention setting |
| ISMS-REC-04 | Incident records, CERT-In and DPDP notifications | 5 years after closure | Legal defence, regulator queries, lessons learned | Jira ISMS + /ISMS/Records/Incidents | ISMS Manager | Delete + disposal log |
| ISMS-REC-05 | Risk assessments and risk treatment records | 3 years after superseded | Certification cycle evidence | /ISMS/Registers (version history) | ISMS Manager | Delete |
| ISMS-REC-06 | Statement of Applicability versions | 3 years after superseded | Certificate references a version | /ISMS/Registers | ISMS Manager | Delete |
| ISMS-REC-07 | Access review records | 3 years | Certification / customer assurance | /ISMS/Records/Access | SRE lead | Delete |
| ISMS-REC-08 | Internal audit programme and reports | 4 years | Certification cycle + 1 | /ISMS/Records/Audit | ISMS Manager | Delete |
| ISMS-REC-09 | Management review minutes | 6 years | Governance history | /ISMS/Records/MR | ISMS Manager | Delete |
| ISMS-REC-10 | Nonconformities and corrective actions | 4 years after closure | Certification evidence | Jira ISMS | ISMS Manager | Archive project export, then delete |
| ISMS-REC-11 | Training, awareness and competence records | Employment end + 3 years | Evidence of competence; DPDP purpose limitation | HRIS + /HR-Restricted | HR manager | Delete |
| ISMS-REC-12 | Individual phishing simulation results | 90 days, then anonymised | Coaching purpose only; employee privacy | GoPhish | ISMS Manager | Anonymise |
| ISMS-REC-13 | Candidate CVs and interview notes (not hired) | 6 months | DPDP — purpose served | ATS | HR manager | Auto-purge |
| ISMS-REC-14 | Employee files (incl. background checks) | Employment end + 7 years | Labour law limitation periods (confirm with counsel) | HRIS | HR manager | Delete |
| ISMS-REC-15 | Books of account, invoices, contracts | 8 years from end of financial year | Companies Act 2013 s.128; tax law | Accounting system, contract drive | Finance head | Delete |
| ISMS-REC-16 | Supplier assurance reports (SOC 2, ISO certificates) | Current + 1 previous | Supplier review evidence | /ISMS/Records/Suppliers | ISMS Manager | Delete |
| ISMS-REC-17 | Visitor logs and office CCTV | Visitor log 1 year; CCTV 30 days | Physical security; DPDP minimisation | Reception system, NVR | Office admin | Overwrite |
| ISMS-REC-18 | Media disposal certificates | 3 years | Proof of secure disposal | /ISMS/Records/Disposal | SRE lead | Delete |
| ISMS-REC-19 | Backups of production data | 35 days rolling (daily), 12 monthly | Recovery objectives; DPDP erasure honoured by expiry | AWS S3 ap-south-1 (encrypted, Object Lock) | SRE lead | Lifecycle expiry |
| ISMS-REC-20 | Customer personal data in ExampleCloud | Contract term + 30 days, then deleted | Processor obligations, DPDP | OCI ap-mumbai-1 | CTO | Tenant deletion job + certificate on request |

**Legal hold:** when litigation, a regulator enquiry or an investigation is expected, the CEO may place a hold; the ISMS Manager suspends disposal for the affected records and records the hold in the disposal log until it is lifted.

**Verification:** the SRE lead verifies technical retention each quarter and saves the output, for example:

```
oci logging log list --log-group-id $LOG_GROUP \
  --query 'data[].{name:"display-name",days:"retention-duration"}' --output table
oci os object-lifecycle-policy get --bucket-name audit-log-archive
aws logs describe-log-groups --region ap-south-1 \
  --query 'logGroups[].[logGroupName,retentionInDays]' --output table
```

## 11. Disposal

| Medium | Method | Evidence |
|---|---|---|
| Cloud logs and objects | Lifecycle/retention rule deletion | Rule configuration export (quarterly) |
| Google Drive files | Delete and purge from trash; Vault retention rule | Disposal log entry |
| Jira records | Project export archived, then issues deleted per schedule | Disposal log entry |
| Laptops and drives | Crypto-erase via MDM + physical shredding by approved vendor | Vendor certificate with serial numbers |
| Paper | Cross-cut shredder in Pune office or locked shredding bin | Vendor certificate (monthly) |

Before any manual disposal the record owner checks for an active legal hold. Every manual disposal is entered in the **disposal log**:

| Date | Record / item | Qty | Method | By | Legal hold check | Certificate |
|---|---|---|---|---|---|---|
| {{2026-07-01}} | Candidate CVs > 6 months | 23 | ATS auto-purge | HR manager | None | — |
| {{2026-08-15}} | Laptop SSDs LT-019, LT-027 | 2 | Shredding | SRE lead | n/a | {{SH-8812}} |
| {{2026-10-01}} | Internal audit reports 2022 | 3 | Drive delete + purge | ISMS Manager | None | — |

## 12. External documents

External documents are recorded in the **external documents register** with owner and update monitoring:

| External document | Version / date | Owner | Location | How updates are tracked |
|---|---|---|---|---|
| CERT-In Directions under s.70B(6) IT Act + FAQs | 28 Apr 2022 | ISMS Manager | /ISMS/External/Legal | Quarterly check of CERT-In website; Pahredar advisories |
| Digital Personal Data Protection Act 2023 and Rules | Act 2023; Rules {{2025}} | CEO | /ISMS/External/Legal | MeitY notifications; legal adviser bulletin |
| Information Technology Act 2000 (as amended) | Current | CEO | /ISMS/External/Legal | Legal adviser |
| ISO/IEC 27001:2022 and 27002:2022 (licensed copies) | 2022 + amendments | ISMS Manager | /ISMS/External/Standards (licensed users only) | Certification body newsletters |
| Customer contracts with security schedules | Per contract | CEO | Contract drive | Contract register; renewal dates |
| Supplier assurance reports (OCI, AWS, Google, GitHub, Atlassian, PagerDuty) | Latest period | ISMS Manager | /ISMS/Records/Suppliers | Yearly request |

When an external document changes, the owner raises a Jira ticket to assess the impact on the ISMS (risks, policies, communication plan, retention schedule).

## 13. Mandatory documented information checklist

| Required for | Satisfied by |
|---|---|
| 4.3 Scope | ISMS-DOC-01 |
| 5.2 Information security policy | ISMS-DOC-03 |
| 6.1.2 Risk assessment process | ISMS-DOC-05 |
| 6.1.3 Risk treatment process, SoA | ISMS-DOC-05, ISMS-DOC-06 |
| 6.2 Information security objectives | ISMS-DOC-09 |
| 7.2 Evidence of competence | ISMS-DOC-10 |
| 8.1 Operational planning evidence | Change, release and runbook records (ISMS-REC-04, -07) |
| 8.2 / 8.3 Risk assessment and treatment results | ISMS-DOC-07, ISMS-DOC-08 |
| 9.1 Monitoring and measurement results | ISMS-DOC-14 |
| 9.2 Audit programme and results | ISMS-DOC-15, ISMS-DOC-16 |
| 9.3 Management review results | ISMS-DOC-17 |
| 10.2 Nonconformities and corrective actions | ISMS-DOC-18 |

## 14. Document register (excerpt)

| ID | Title | Owner | Ver | Approved | Next review | Class | Status |
|---|---|---|---|---|---|---|---|
| ISMS-DOC-01 | ISMS Scope Statement | ISMS Manager | 1.3 | 2026-02-14 CEO | 2027-02-14 | Internal | Current |
| ISMS-DOC-03 | Information Security Policy | ISMS Manager | 2.0 | 2026-03-01 CEO | 2027-03-01 | Public | Current |
| ISMS-DOC-06 | Statement of Applicability | ISMS Manager | 1.3 | 2026-02-14 CEO | 2027-02-14 | Confidential | Current |
| ISMS-DOC-13 | Document and Record Control Procedure | ISMS Manager | 1.4 | 2026-02-20 CTO | 2027-02-20 | Internal | Current |
| ISMS-POL-04 | Access Control Policy | CTO | 2.1 | 2026-05-12 CEO | 2027-05-12 | Internal | Current |
| ISMS-PRO-05 | Incident Response Procedure | SRE lead | 3.0 | 2026-06-02 CTO | 2027-06-02 | Internal | Current |
| ISMS-STD-01 | Password Standard | CTO | 1.2 | 2024-08-10 CTO | 2025-08-10 | Internal | **Withdrawn 2025-11-04 (merged into ISMS-POL-04)** |

## 15. Monitoring

The ISMS Manager reports quarterly to the leadership meeting: documents past review date, permission-check results, retention verification result and disposal log entries. Target: 0 documents more than 30 days past review without an open ticket.

## 16. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.4}} | {{2026-02-20}} | Retention schedule: CERT-In 180-day minimum made explicit; DPDP-driven limits for CVs, phishing results, CCTV | CTO |
| {{1.3}} | {{2025-08-18}} | Added policy-as-code workflow in GitHub | CTO |
| {{1.2}} | {{2025-04-01}} | Added external documents register and legal hold | CTO |
| {{1.0}} | {{2024-11-20}} | First issue | CTO |
