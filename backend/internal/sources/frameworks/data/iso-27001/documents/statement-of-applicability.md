---
slug: statement-of-applicability
title: Statement of Applicability
kind: statement
mandatory: true
clauses: ["6.1", "8.1", "8.3"]
controls: []
owner: ISMS Manager
approver: CEO
review: Annually, after each periodic risk review, and whenever a treatment action changes a control's status or the scope changes
purpose: Lists every Annex A control with whether it is applicable, why it is included or excluded, whether it is implemented, and where the implementation is documented, together with any additional controls the organisation chose; it is the document the certificate refers to.
audience: Certification body, customers requesting assurance (on NDA), ISMS Manager, control owners
tips:
  - All 93 Annex A controls must appear — the full SoA is a table of 93 rows plus any extra controls of your own.
  - Justify inclusion with risk IDs, legal or contract references, not just "best practice"; justify exclusion with a fact a customer could check.
  - Use control IDs and your own short descriptions — do not paste the standard's control text into the SoA.
  - Keep implementation status honest and in step with the treatment plan; auditors sample "Implemented" rows first.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. This sample shows a representative selection of rows; your SoA must list all 93 Annex A controls. Control titles are short labels only; read the licensed standard for the control requirements.

# Statement of Applicability

| | |
|---|---|
| Document ID | ISMS-DOC-06 |
| Version | {{1.4}} |
| Standard | ISO/IEC 27001:2022, Annex A |
| Scope | As in ISMS Scope Statement ISMS-DOC-01 v{{1.3}} — the ExampleCloud SaaS platform, its development, operation and support, Pune office and remote staff |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-06-30}} |
| Classification | Confidential — may be shared with customers under NDA |
| Next review | {{2026-09-30}} |

## 1. Purpose and how to read this document

This SoA records the outcome of the risk treatment process (ISO/IEC 27001:2022 clause 6.1.3). For each Annex A control it states:

- **Applicable** — Yes / No.
- **Reason for inclusion** — codes: **R** risk treatment (risk IDs from ISMS-DOC-07), **L** legal or regulatory, **C** contractual (customer contracts), **B** business requirement or good practice adopted by management.
- **Justification for exclusion** — for controls marked No.
- **Status** — Implemented · Partially implemented · Planned (with treatment action) · n/a.
- **Reference** — the policy, procedure or record where implementation can be seen.

Controls were first determined from risk treatment (ISMS-DOC-08), then compared with all 93 Annex A controls to check none was missed. That comparison added A.5.7 Threat intelligence (action RTP-11).

## 2. Summary

| Theme | Controls | Applicable | Not applicable | Implemented | Partially | Planned |
|---|---|---|---|---|---|---|
| A.5 Organisational | 37 | 37 | 0 | 30 | 6 | 1 |
| A.6 People | 8 | 8 | 0 | 8 | 0 | 0 |
| A.7 Physical | 14 | 13 | 1 | 13 | 0 | 0 |
| A.8 Technological | 34 | 33 | 1 | 23 | 7 | 3 |
| **Total** | **93** | **91** | **2** | **74** | **13** | **4** |

Legal and contractual drivers referenced: Digital Personal Data Protection Act 2023 (**DPDP**); CERT-In directions of April 2022 (**CERT-In**: 6-hour incident reporting, 180-day log retention in India, clock sync); customer master services agreement data residency clause (**MSA §9**); Information Technology Act 2000 (**IT Act**).

## 3. Annex A controls (representative rows)

### A.5 Organisational controls

| Control | Short title | Appl. | Reason | Justification | Status | Reference |
|---|---|---|---|---|---|---|
| A.5.1 | Policies for information security | Yes | B, C | Policy set required by customers and to direct the ISMS | Implemented | ISMS-DOC-03 Information Security Policy v2.1 |
| A.5.2 | Security roles and responsibilities | Yes | B | Roles for risk owners, ISMS Manager, control owners | Implemented | ISMS-DOC-04 |
| A.5.3 | Segregation of duties | Yes | R-004, R-014 | Production changes need a second reviewer | Implemented | GitHub branch protection; Change Procedure §4 |
| A.5.5 | Contact with authorities | Yes | R-006, L (CERT-In, DPDP) | Regulatory reporting contacts and timelines | Partially implemented | Incident playbook draft (RTP-09) |
| A.5.7 | Threat intelligence | Yes | Annex A comparison; R-003 | Stack-specific advisories needed to rate likelihood | Partially implemented | RTP-11; Pahredar threat feeds |
| A.5.9 | Inventory of information and other associated assets | Yes | R-014, all risks | Basis for risk coverage and ownership | Implemented | Asset inventory in Pahredar, owners assigned |
| A.5.12 | Classification of information | Yes | R-010, R-011 | Customer data must be identifiable to apply DLP | Implemented | Classification Standard v1.1 |
| A.5.14 | Information transfer | Yes | R-011, C (MSA §9) | Rules for sharing customer data externally | Implemented | Workspace sharing restrictions (RTP-14) |
| A.5.15 | Access control | Yes | R-005 | Role-based access to production and SaaS | Implemented | Access Control Policy v1.3 |
| A.5.17 | Authentication information | Yes | R-001, R-004 | Phishing-resistant MFA and secret handling | Partially implemented | RTP-01 (15/18 keys), RTP-08 done |
| A.5.18 | Access rights | Yes | R-005 | Provisioning, quarterly review, removal | Partially implemented | Access reviews (RTP-06); SCIM overdue (RTP-05) |
| A.5.19 | Security in supplier relationships | Yes | R-012, R-009 | Cloud and SaaS suppliers process customer data | Implemented | Supplier Register (ISMS-DOC-29); Supplier Security Policy (ISMS-DOC-28) |
| A.5.20 | Security within supplier agreements | Yes | R-012, L (DPDP) | DPAs with breach notice and data location terms | Implemented | Contract register; payroll DPA (RTP-17) |
| A.5.23 | Security for use of cloud services | Yes | R-002, R-009, R-014, C (MSA §9) | Production entirely in OCI; DR in AWS | Implemented | Cloud Services Policy (ISMS-DOC-30); shared-responsibility matrix |
| A.5.24 | Incident management planning and preparation | Yes | R-006, L (CERT-In) | Defined roles, playbooks and tools | Partially implemented | Incident Response Procedure v1.0; RTP-09 |
| A.5.26 | Response to information security incidents | Yes | R-006 | PagerDuty escalation, incident commander role | Implemented | INC records; PagerDuty schedules |
| A.5.29 | Security during disruption | Yes | R-009, R-013 | Security controls must hold during DR | Partially implemented | DR runbook (RTP-12, RTP-15) |
| A.5.30 | ICT readiness for business continuity | Yes | R-002, R-009, C (SLA 99.9%) | Restore and rebuild capability with tested RTO | Partially implemented | Restore tests (RTP-04 done); DR test planned (RTP-12) |
| A.5.31 | Legal, statutory, regulatory and contractual requirements | Yes | L (DPDP, CERT-In, IT Act), C | Obligations identified and tracked | Implemented | Legal Register (ISMS-DOC-34) |
| A.5.34 | Privacy and protection of PII | Yes | L (DPDP), C | ExampleCloud processes end-user personal data | Implemented | Privacy Policy; DPDP notice and consent records |
| A.5.35 | Independent review of information security | Yes | B, C | Annual internal audit and external pentest | Implemented | ISMS-DOC-15; pentest report Q4 2025 |
| A.5.37 | Documented operating procedures | Yes | R-013 | Runbooks reduce key-person dependency | Partially implemented | Confluence runbooks (RTP-15) |

### A.6 People controls

| Control | Short title | Appl. | Reason | Justification | Status | Reference |
|---|---|---|---|---|---|---|
| A.6.1 | Screening | Yes | B, C | Staff with production access handle customer data; background checks per Indian law and consent | Implemented | HR onboarding checklist; screening vendor reports |
| A.6.2 | Terms and conditions of employment | Yes | B | Security duties in employment contracts | Implemented | Offer letter template §11 |
| A.6.3 | Awareness, education and training | Yes | R-001, R-011 | Phishing is the top initial-access vector | Implemented | ISMS-DOC-11 Awareness Programme; LMS records |
| A.6.5 | Responsibilities after termination or change | Yes | R-005 | Leaver access removal and confidentiality reminder | Implemented | Leaver checklist; access review results |
| A.6.6 | Confidentiality or non-disclosure agreements | Yes | B, C | Staff and contractors sign NDAs | Implemented | Signed NDAs in HR system |
| A.6.7 | Remote working | Yes | R-008 | Most staff work remotely part of the week | Implemented | Remote Working Policy; MDM compliance report |
| A.6.8 | Information security event reporting | Yes | R-006 | Staff report events via #security and PagerDuty form | Implemented | Event reporting guide; event log |

### A.7 Physical controls

| Control | Short title | Appl. | Reason | Justification | Status | Reference |
|---|---|---|---|---|---|---|
| A.7.1 | Physical security perimeters | Yes | B | Pune office holds laptops and network equipment | Implemented | Building access control; lease terms |
| A.7.2 | Physical entry | Yes | B | Badge access, visitor log at reception | Implemented | Visitor register |
| A.7.6 | Working in secure areas | **No** | — | No secure areas are defined: no servers or customer data are held on premises; production runs in OCI and AWS whose physical controls are covered by supplier assurance (A.5.23). The locked network cabinet is protected under A.7.3 and A.7.8. Re-checked {{2026-06-30}}. | n/a | Scope ISMS-DOC-01 §3.2 |
| A.7.7 | Clear desk and clear screen | Yes | R-008 | Shared office and remote working | Implemented | MDM screen-lock policy (5 min) |
| A.7.9 | Security of assets off-premises | Yes | R-008 | Laptops used at home and while travelling | Implemented | MDM, disk encryption reports |
| A.7.14 | Secure disposal or re-use of equipment | Yes | R-008 | Laptop refresh every 3–4 years | Implemented | Disposal certificates from {{e-waste vendor}} |

### A.8 Technological controls

| Control | Short title | Appl. | Reason | Justification | Status | Reference |
|---|---|---|---|---|---|---|
| A.8.1 | User endpoint devices | Yes | R-008, R-001 | All staff use company laptops | Implemented | MDM baseline; compliance dashboard |
| A.8.2 | Privileged access rights | Yes | R-001, R-014 | Admin access to OCI, AWS, Workspace | Implemented | Privileged access list; break-glass procedure |
| A.8.4 | Access to source code | Yes | R-004 | Source code is core IP and contains infrastructure code | Implemented | GitHub org settings; CODEOWNERS |
| A.8.5 | Secure authentication | Yes | R-001 | Phishing-resistant MFA for admins and engineers | Partially implemented | RTP-01, RTP-02 |
| A.8.8 | Management of technical vulnerabilities | Yes | R-003 | Internet-facing SaaS with many dependencies | Partially implemented | Vulnerability Management Procedure v1.4; RTP-07 |
| A.8.9 | Configuration management | Yes | R-014 | Cloud configuration drives exposure | Partially implemented | Terraform repos; RTP-16 |
| A.8.11 | Data masking | Yes | R-010 | Support and staging need realistic but masked data | Planned | RTP-13 |
| A.8.12 | Data leakage prevention | Yes | R-011 | Customer exports must not leave managed channels | Implemented | Workspace DLP rules (RTP-14) |
| A.8.13 | Information backup | Yes | R-002, C (SLA) | Production data must be recoverable | Implemented | Backup Standard; Object Lock (RTP-03); restore tests (RTP-04) |
| A.8.14 | Redundancy of information processing facilities | Yes | R-009 | Single-region production; rebuild capability needed | Planned | RTP-12 |
| A.8.15 | Logging | Yes | R-007, L (CERT-In 180 days) | Investigations and regulatory retention | Implemented | Log archive in ap-mumbai-1 (RTP-10) |
| A.8.16 | Monitoring activities | Yes | R-007, R-014 | Detect anomalies and unintended change | Partially implemented | PagerDuty alerts; Cloud Guard (RTP-16) |
| A.8.17 | Clock synchronization | Yes | L (CERT-In) | Log correlation; CERT-In requires synchronised time | Implemented | OCI/AWS NTP defaults; chrony config in base image |
| A.8.20 | Networks security | Yes | R-014 | VCN security lists and NSGs | Implemented | Network Standard; Terraform modules |
| A.8.24 | Use of cryptography | Yes | R-004, C, L (DPDP) | Encryption in transit and at rest; key management | Implemented | Cryptography Standard; OCI Vault keys |
| A.8.25 | Secure development life cycle | Yes | R-003 | In-house SaaS development | Implemented | SDLC Policy v1.2 |
| A.8.28 | Secure coding | Yes | R-003 | Web application and API code | Implemented | Coding guidelines; SAST in CI |
| A.8.29 | Security testing in development and acceptance | Yes | R-003 | Changes tested before release | Partially implemented | CI scanning (RTP-07); annual pentest |
| A.8.30 | Outsourced development | **No** | — | All development is done by Example Co employees; no contractors or agencies write or review code (checked against contracts and GitHub org members on {{2026-06-30}}). Will be re-assessed before any development is outsourced (risk trigger in ISMS-DOC-05 §10). | n/a | Supplier Register; GitHub member list |
| A.8.31 | Separation of development, test and production | Yes | R-010 | Separate OCI compartments for staging and production | Implemented | Compartment design; IAM policies |
| A.8.32 | Change management | Yes | R-014 | All production changes via pull request and pipeline | Implemented | Change Procedure; GitHub branch protection |
| A.8.33 | Test information | Yes | R-010 | Production data must not be used in test | Planned | RTP-13 |

## 4. How the full list is kept

The complete SoA is a 93-row table (one row per Annex A control, A.5.1 to A.8.34) maintained in {{the ISMS Confluence space / SoA workbook}}, using the same columns as above. Rules:

1. No row may be deleted; excluded controls stay in the table marked **No** with their justification.
2. Every "Implemented" row must name a reference an auditor can inspect.
3. Every "Partially implemented" or "Planned" row must name a treatment action (RTP-nn) with a due date.
4. Additional controls not in Annex A (for example, from ISO/IEC 27017 for cloud services or customer-specific requirements) are listed in section 5 with the prefix **X-**.
5. The ISMS Manager compares the status column with the treatment plan every quarter and records the check.

## 5. Additional controls (not from Annex A)

| ID | Control | Reason | Status | Reference |
|---|---|---|---|---|
| X-01 | Customer-facing security status page and incident notices within 24 h | C (enterprise MSA) | Implemented | Status page; Incident Communication Procedure |
| X-02 | Data residency — customer data stored only in India regions | C (MSA §9), L (DPDP) | Implemented | Cloud Services Policy (ISMS-DOC-30); region restriction policies |

## 6. Approval

| Role | Decision | Date |
|---|---|---|
| ISMS Manager | Prepared; status checked against ISMS-DOC-08 v1.4 | {{2026-06-30}} |
| CEO | Approved | {{2026-06-30}} |

## 7. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.4}} | {{2026-06-30}} | Status updates: A.8.12, A.8.15 → Implemented; A.5.7 Planned → Partially | CEO |
| {{1.3}} | {{2026-03-20}} | Re-issued after risk review v2026.1; A.5.7 added by Annex A comparison | CEO |
| {{1.2}} | {{2025-09-20}} | Periodic update | CEO |
| {{1.0}} | {{2024-12-05}} | First issue | CEO |
