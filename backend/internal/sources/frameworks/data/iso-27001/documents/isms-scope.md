---
slug: isms-scope
title: ISMS Scope Statement
kind: statement
mandatory: true
clauses: ["4.3"]
controls: []
owner: ISMS Manager
approver: CEO
review: Annually and whenever products, legal entities, sites or cloud accounts change
purpose: States exactly which parts of the organisation, which locations, services, technology and information the ISMS covers, and what is excluded and why.
audience: Staff, customers who ask what the certificate covers, the certification body
tips:
  - Keep this wording identical in the Statement of Applicability, on the certificate and on your website.
  - List cloud accounts and SaaS tools by name — "the cloud" is not a location.
  - Every exclusion needs a reason a customer would accept and a note on how the interface is controlled.
  - Agree the final wording with the certification body before Stage 1.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own.

# ISMS Scope Statement

| | |
|---|---|
| Document ID | ISMS-DOC-01 |
| Version | {{1.3}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-02-14}} |
| Classification | Internal (may be shared with customers on request) |
| Next review | {{2027-02-14}} |

## 1. Purpose

This document defines the boundaries and applicability of Example Co's information security management system (ISMS), as required by ISO/IEC 27001:2022 clause 4.3. Everything inside these boundaries must meet the ISMS policies and controls listed in the Statement of Applicability (ISMS-DOC-06).

## 2. Scope statement

> The ISMS covers the design, development, operation and support of the **ExampleCloud** software-as-a-service platform, including its production and staging environments, the corporate systems used to build and run it, the Pune office and staff working remotely in India, in accordance with the Statement of Applicability version {{1.3}}.

## 3. What is in scope

### 3.1 Organisation
- Example Co Pvt Ltd (CIN {{U72900MH2019PTC000000}}), all departments: Engineering, Operations/SRE, Customer Support, Sales, Finance, HR and Management.

### 3.2 Locations
| Location | Type | Notes |
|---|---|---|
| {{Pune head office, 3rd floor, Example Tower}} | Physical | Office network, meeting rooms, small equipment room (network gear only) |
| Remote working (India) | Virtual | Company-managed laptops under the Remote Working Policy |
| Oracle Cloud tenancy `{{example-prod}}`, region ap-mumbai-1 | Cloud | Production and staging |
| AWS account `{{1111-2222-3333}}`, region ap-south-1 | Cloud | Encrypted backups and disaster recovery |

### 3.3 Products and services
- ExampleCloud SaaS platform (web application, public API, mobile app back end).
- Customer onboarding, support and incident communication for ExampleCloud.

### 3.4 Information
- Customer data processed by ExampleCloud (including personal data of customers' end users).
- Source code, infrastructure-as-code and secrets.
- Employee and contractor personal data held by HR.
- Commercial information: contracts, pricing, financial records.

### 3.5 Technology and supporting services
| Category | In scope |
|---|---|
| Identity | {{Google Workspace}} (SSO and MFA for all staff) |
| Code and delivery | {{GitHub}} organisation `{{example-co}}`, GitHub Actions |
| Work tracking | {{Jira}}, {{Confluence}} |
| On-call and alerting | {{PagerDuty}} |
| Endpoints | Company laptops (macOS and Windows) with MDM |
| Networks | Office LAN and Wi-Fi; cloud VCNs/VPCs |

### 3.6 Key suppliers (interfaces managed through agreements — see Supplier Register)
- Oracle Cloud Infrastructure and Amazon Web Services (infrastructure).
- Google, GitHub, Atlassian, PagerDuty (SaaS).
- {{Payroll provider}} (HR data processor).

## 4. Exclusions

| Excluded | Reason | How the interface is controlled |
|---|---|---|
| Hardware resale division | Separate legal entity (Example Devices LLP) since {{2025-03}}; own network, accounts and staff; no access to ExampleCloud systems or customer data | Shared office reception only — covered by the Physical Security Policy; no network route between the two LANs (verified in the yearly firewall review) |

No Annex A controls are excluded *because of* this scope boundary; control exclusions, if any, are justified in the Statement of Applicability.

## 5. Inputs considered
- External and internal issues — Context Register (ISMS-DOC-02, section 1).
- Requirements of interested parties — Context Register (ISMS-DOC-02, section 2), including customer contracts requiring data residency in India and the Digital Personal Data Protection Act 2023.
- Interfaces and dependencies with suppliers — Supplier Register.

## 6. Boundary diagram

```
 Staff (Pune office + remote) ──SSO/MFA──► Google Workspace
        │                                       │
        ▼                                       ▼
   GitHub + CI ───deploy──► OCI prod (ap-mumbai-1) ◄──backup── AWS DR (ap-south-1)
                                ▲
 Customers ──HTTPS──────────────┘

 OUT OF SCOPE: Resale division LAN — no route to the above
```

## 7. Review and change
This scope is reviewed at least once a year at the management review, and also when any of the following happens: a new product or service, a new legal entity or acquisition, a new office, a new cloud account or region, or a major new supplier. Changes are approved by the CEO and communicated to the certification body.

## 8. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.3}} | {{2026-02-14}} | Added AWS DR account (ap-south-1) | CEO |
| {{1.2}} | {{2025-08-03}} | Annual review — no change | CEO |
| {{1.1}} | {{2025-03-10}} | Excluded resale division after spin-off | CEO |
| {{1.0}} | {{2024-11-20}} | First issue | CEO |
