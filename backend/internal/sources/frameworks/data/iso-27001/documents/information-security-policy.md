---
slug: information-security-policy
title: Information Security Policy
kind: policy
mandatory: true
clauses: ["5.1", "5.2", "5.3", "6.2", "7.3", "7.4"]
controls: ["A.5.1", "A.5.2", "A.5.4", "A.6.4"]
owner: ISMS Manager
approver: CEO
review: Annually at the management review, and after significant changes to the business, law, contracts or the ISMS scope
purpose: Top management's statement of direction for information security — what Example Co aims to achieve, the commitments it makes, how objectives are set, who is responsible, and the set of topic-specific policies that implement it.
audience: All employees, contractors and interns; customers and suppliers on request; the certification body
tips:
  - Keep it to two or three pages of plain language — technical rules belong in topic-specific policies and standards.
  - Make sure both commitments are clearly present - meeting applicable requirements and continual improvement - and that it either contains objectives or says how they are set.
  - Do not promise what you do not do; customers will read this and hold you to it.
  - Decide in advance what you share externally - a public summary, the full policy under NDA - and who may send it.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own.

# Information Security Policy

| | |
|---|---|
| Document ID | ISMS-DOC-03 |
| Version | {{3.0}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-01-22}} |
| Classification | Internal — may be shared with customers and suppliers under NDA; a summary is public |
| Next review | {{2027-01-22}} |

## 1. Purpose

Example Co builds and runs ExampleCloud, a software-as-a-service platform that our customers trust with their business data and the personal data of their own users. That trust is what we sell. This policy sets out how we protect information — its **confidentiality**, **integrity** and **availability** — and the direction top management gives to everyone who works for or with Example Co.

## 2. Scope

This policy applies to:

- all information created, received, stored or processed by Example Co, in any form;
- all systems, cloud services (including Oracle Cloud tenancy `{{example-prod}}` and AWS account `{{1111-2222-3333}}`), SaaS tools, devices and networks used for Example Co's business;
- all employees, contractors, interns and third parties who access Example Co information or systems, wherever they work — the Pune office, at home or travelling.

The boundaries of the information security management system (ISMS) are defined in the ISMS Scope Statement (ISMS-DOC-01).

## 3. Our security principles

1. **Customer data is protected as if it were our own** — only people who need it can access it, it stays in India, and it is encrypted in transit and at rest.
2. **Risk-based decisions** — we assess information security risks regularly and spend effort where the risk is highest. Risks above our acceptance level are treated or formally accepted by an accountable owner.
3. **Least privilege and strong identity** — every person has their own account with single sign-on and multi-factor authentication; access is granted for a role, reviewed regularly and removed promptly.
4. **Secure by default** — security is designed into ExampleCloud and our infrastructure, which is defined as code, peer-reviewed and deployed through controlled pipelines.
5. **Assume things will go wrong** — we monitor, detect and respond to incidents quickly, keep tested backups and can recover our service.
6. **Suppliers meet our standards** — we choose and manage suppliers according to the risk they bring.
7. **Everyone is responsible** — security is part of every role, and people are trained and supported to do the right thing.

## 4. Information security objectives

Top management sets measurable information security objectives each year. Objectives:

- follow from this policy, the results of risk assessment, the context register (ISMS-DOC-02) and the requirements of customers, regulators and other interested parties;
- are specific and measurable, with an owner, the resources needed, a deadline and how results will be evaluated;
- are recorded in the Security Objectives document (ISMS-DOC-09), communicated to the people who must achieve them, monitored monthly by the ISMS Manager and reviewed at every management review.

For reference, the objectives for {{FY2026-27}} include: achieving ISO/IEC 27001 certification for ExampleCloud by {{2026-09-30}}; maintaining 100% MFA coverage for workforce accounts; patching critical vulnerabilities in production within 7 days in at least 95% of cases; and ensuring at least two engineers can restore production from backup within the 4-hour recovery time objective.

## 5. Commitments of top management

Top management of Example Co commits to:

1. **Meet applicable requirements** — comply with the information security requirements that apply to us, including the Digital Personal Data Protection Act 2023, the Information Technology Act 2000 and its rules, CERT-In directions (including incident reporting within 6 hours and log retention for 180 days in India), our contracts with customers and suppliers, and our own policies.
2. **Continually improve** — continually improve the suitability, adequacy and effectiveness of the ISMS using the results of monitoring, internal audits, incidents, management reviews and feedback.
3. **Provide resources** — provide the people, time, budget and tools the ISMS needs, approved at least annually.
4. **Lead by example** — follow this policy and the topic-specific policies without exception for seniority.
5. **Integrate security** — build ISMS requirements into how we develop the product, hire and offboard staff, buy services and serve customers.

## 6. Roles and responsibilities (summary)

| Role | Main responsibilities |
|---|---|
| CEO (top management) | Accountable for the ISMS; approves this policy, objectives, budget and residual risk acceptance above the threshold; chairs the management review |
| CTO | Owns technology risks and the security of ExampleCloud architecture and infrastructure; deputy for the ISMS Manager |
| ISMS Manager | Responsible and has authority for ensuring the ISMS conforms to ISO/IEC 27001 and for reporting its performance to the CEO monthly and at management review; maintains policies, risk register and SoA; coordinates audits |
| Head of Engineering | Secure development, change management and access approval for engineering systems |
| SRE lead | Production operations, monitoring, backups, incident command, quarterly production access reviews |
| HR manager | Screening, joiner/mover/leaver process, policy acknowledgement, disciplinary process |
| Support lead | Secure handling of customer data in support channels |
| Finance head | Contracts and supplier payments, insurance, budget tracking |
| Risk and asset owners | Decide on treatment of their risks; approve access to their assets |
| All staff and contractors | Follow policies, protect information, complete training, report incidents and weaknesses |

Full details, authorities and the RACI are in Roles and Responsibilities (ISMS-DOC-04).

## 7. Topic-specific policies

This policy is supported by topic-specific policies, each owned by a named role, approved by the CEO or CTO and reviewed at least annually.

| Policy | Owner | Covers (main Annex A controls) |
|---|---|---|
| Acceptable Use Policy | ISMS Manager | Use of devices, email, internet, AI tools (A.5.10) |
| Access Control Policy | CTO | Identity, MFA, privileged access, reviews (A.5.15–A.5.18, A.8.2, A.8.5) |
| Asset Management and Classification Policy | ISMS Manager | Inventory, ownership, labelling, handling (A.5.9–A.5.13) |
| Cryptography Policy | CTO | Encryption and key management (A.8.24) |
| Secure Development Policy | Head of Engineering | SDLC, code review, testing, dependencies (A.8.25–A.8.29) |
| Change Management Policy | Head of Engineering | Production changes (A.8.32) |
| Logging and Monitoring Policy | SRE lead | Log collection, 180-day retention, alerting (A.8.15, A.8.16) |
| Backup and Recovery Policy | SRE lead | Backups, restore tests, DR (A.8.13, A.5.30) |
| Incident Management Policy | ISMS Manager | Reporting, response, CERT-In and customer notification (A.5.24–A.5.28, A.6.8) |
| Supplier Security Policy | ISMS Manager | Supplier selection, contracts, review, cloud (A.5.19–A.5.23) |
| Data Protection Policy | ISMS Manager | Personal data under the DPDP Act (A.5.34) |
| Human Resources Security Policy | HR manager | Screening, terms, awareness, disciplinary, leavers (A.6.1–A.6.5) |
| Remote Working and Endpoint Policy | CTO | Laptops, MDM, home working (A.6.7, A.8.1) |
| Physical Security Policy | ISMS Manager | Pune office, equipment room, clear desk (A.7) |

## 8. Compliance and consequences

- Compliance with this policy is checked through monitoring, access reviews, internal audits and management review.
- Breaches of this policy or of topic-specific policies may lead to disciplinary action under the HR disciplinary procedure, up to and including termination of employment or contract, and may be reported to the authorities where required by law.
- Anyone who suspects a breach, an incident or a security weakness must report it immediately in Slack `#security`, by email to `{{security@example.co}}` or to their manager. Reports made in good faith will never lead to negative consequences for the reporter.

## 9. Exceptions

Where a requirement of this policy or a topic-specific policy cannot be met:

1. The requester raises an exception request in Jira project `{{ISMS}}` stating the requirement, the business reason, the risk, compensating controls and the proposed duration.
2. The ISMS Manager assesses the risk using the risk methodology (ISMS-DOC-05).
3. Approval: risks scored Low or Medium — the risk owner and ISMS Manager; risks scored High — the CEO.
4. Exceptions are time-limited (maximum 6 months, renewable after reassessment), recorded in the exception register and reviewed at every management review.

| Exception (sample) | Requirement | Approved by | Expires |
|---|---|---|---|
| EXC-2026-03 — legacy SFTP for one customer integration | Encryption with modern protocols only | CEO | {{2026-07-14}} |
| EXC-2026-05 — shared test account in staging | Named accounts only | ISMS Manager + CTO | {{2026-06-30}} |

## 10. Communication and availability

- **Internal:** published on Confluence ("ISMS → Policies"), linked from the employee handbook, presented at onboarding and at the all-hands after each major revision.
- **Acknowledgement:** every employee, contractor and intern acknowledges this policy within their first week and after each major revision; HR tracks completion and chases missing acknowledgements.
- **External:** a summary is published at `{{https://example.co/security}}`; the full policy is shared with customers, prospects, suppliers and auditors on request under NDA by the ISMS Manager or Sales via the trust portal.

## 11. Review

The ISMS Manager reviews this policy at least once a year before the management review, and also after significant changes such as a new product, a new law, a major incident, an acquisition or a change to the ISMS scope. Every review is recorded, even when no change is made. The CEO approves each new version.

## 12. Approval

Approved on behalf of Example Co Pvt Ltd:

| Name / role | Signature | Date |
|---|---|---|
| {{CEO}} | {{approved in Confluence workflow}} | {{2026-01-22}} |

## Annex A — Acknowledgement

> I have read and understood the Example Co Information Security Policy version {{3.0}} and the topic-specific policies that apply to my role. I agree to follow them, and I understand that breaches may lead to disciplinary action. I know how to report a security incident or weakness.
>
> Name: ______________________ Role: ______________________
>
> Employee/contractor ID: ______________ Date: ______________

## Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{3.0}} | {{2026-01-22}} | Added AI tools to acceptable use, DPDP Act commitments, exception approval levels; updated topic policy index | CEO |
| {{2.1}} | {{2025-07-15}} | Annual review — role titles updated (ISMS Manager, SRE lead) | CEO |
| {{2.0}} | {{2025-01-10}} | Rewritten for ISO/IEC 27001:2022 | CEO |
| {{1.0}} | {{2024-03-01}} | First issue | CEO |
