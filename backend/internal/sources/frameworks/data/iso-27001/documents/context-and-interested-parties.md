---
slug: context-and-interested-parties
title: Context and Interested Parties Register
kind: register
mandatory: false
clauses: ["4.1", "4.2", "4.3", "6.1", "9.3"]
controls: ["A.5.31"]
owner: ISMS Manager
approver: CEO
review: Annually before the management review, and whenever a significant business, legal or contractual change occurs
purpose: Records the external and internal issues that affect the ISMS and the interested parties with their information security requirements, and shows how each issue and requirement is handled through the ISMS.
audience: Top management, ISMS Manager, risk owners, the certification body
tips:
  - Write each issue so it could only describe your company — "cyber threats" is not an issue, "ransomware gangs targeting SaaS providers through stolen developer tokens" is.
  - Every high-impact issue and every mandatory requirement must point to something real - a risk ID, control, objective or scope decision.
  - Read your largest customers' contracts yourself; most real requirements are in security schedules and DPAs, not in what Sales remembers.
  - Record a conclusion on climate change even when the effect is low; leaving it blank attracts a finding.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own.

# Context and Interested Parties Register

| | |
|---|---|
| Document ID | ISMS-DOC-02 |
| Version | {{2.0}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-03-12}} |
| Classification | Internal |
| Next review | {{2027-03-12}} (or before the next management review, whichever is earlier) |

## 1. Purpose and how to use this register

This register records what Example Co knows about its own situation and about the people and organisations that depend on its information security. It supports ISO/IEC 27001:2022 clauses 4.1 (context) and 4.2 (interested parties), and is an input to:

- the ISMS scope (ISMS-DOC-01),
- the risk assessment and risk register (ISMS-DOC-05, ISMS-DOC-07),
- the Statement of Applicability (ISMS-DOC-06),
- the security objectives (ISMS-DOC-09),
- the management review (ISMS-DOC-17), where changes to issues and requirements are a standing agenda item.

Each row has an ID that other documents reference. Rows are never deleted: closed rows are marked **Closed** with the date and reason so the history remains visible.

## 2. Method

| Step | What we do | Who |
|---|---|---|
| 1 | Collect inputs: business plan, board pack, top customer contracts and DPAs, supplier terms, regulatory watch log, incident summary, last risk assessment, staff survey | ISMS Manager |
| 2 | Context workshop (90 min): PESTLE for external issues, strengths/weaknesses for internal issues | CEO, CTO, ISMS Manager, Head of Engineering, Finance head, HR manager |
| 3 | Rate each issue: **Effect** (positive + / negative −), **Impact on ISMS** (High / Medium / Low), **Trend** (↑ rising, → stable, ↓ falling) | Workshop |
| 4 | Link each issue to how it is handled: risk ID, objective, scope decision, control, or "monitor" | ISMS Manager |
| 5 | Interested parties: list parties, extract requirements with their source, classify as Law / Contract / Expectation, decide whether and how addressed | ISMS Manager with Finance head (contracts) and legal counsel |
| 6 | Approval by CEO; summary presented at the management review | CEO |
| 7 | Quarterly horizon scan (section 6) updates rows between annual reviews | ISMS Manager |

**Inputs used for this version:** {{FY2026-27 business plan}}, {{top 10 customer MSAs and DPAs}}, {{OCI and AWS customer agreements}}, CERT-In directions of 28 April 2022, Digital Personal Data Protection Act 2023 and Rules, {{Q4 2025 incident summary}}, {{2025 staff engagement survey}}, {{risk register v2.3}}.

**Workshop:** {{2026-03-05}}, 10:00–11:30, Pune office and video. Attendees: CEO, CTO, ISMS Manager, Head of Engineering, Finance head, HR manager.

## 3. External issues (PESTLE)

| ID | Category | Issue | Effect | Impact | Trend | Handled by | Status |
|---|---|---|---|---|---|---|---|
| E-01 | Political | Data localisation expectations from Indian enterprise and public-sector buyers | − | Medium | ↑ | Scope: production and backups only in India (OCI ap-mumbai-1, AWS ap-south-1); risk R-07 | Open |
| E-02 | Economic | Tight funding climate; investors expect cost control | − | Medium | → | ISMS budget approved with contingency; prefer built-in cloud controls over new tools | Open |
| E-03 | Legal | CERT-In directions: report specified incidents within 6 hours; keep ICT system logs for 180 days within India | − | High | → | IR runbook step 4; log retention 190 days in OCI Logging; risk R-12; A.5.24, A.8.15 | Open |
| E-04 | Legal | Digital Personal Data Protection Act 2023 and Rules: lawful processing, notice, breach notification to the Data Protection Board and affected people | − | High | ↑ | Privacy notice, DPA templates, IR procedure §7; risk R-17; objective O-05 | Open |
| E-05 | Economic | Cloud cost pressure (OCI/AWS price changes) tempts teams to cut redundancy or log retention | − | Medium | ↑ | Retention set by policy, not by cost team; change approval for logging/backup changes | Open |
| E-06 | Technological | Attacks on SaaS supply chain: stolen GitHub tokens, malicious open-source packages | − | High | ↑ | Risks R-19, R-20; fine-grained PATs, SBOM scanning, A.8.28 | Open |
| E-07 | Market | Three enterprise prospects require ISO/IEC 27001 certification by {{Q4 2026}} | + | High | ↑ | Objective O-01 certify by {{2026-09-30}}; scope v1.0 | Open |
| E-08 | Social | Phishing and social engineering aimed at remote staff and support agents | − | High | ↑ | Awareness programme, phishing simulation; risk R-02 | Open |
| E-09 | Environmental | Climate change: heat waves and flooding may disrupt cloud data centres and suppliers; monsoon flooding and power cuts affect the Pune office | − | Medium | ↑ | Cloud region resilience reviewed; DR in separate provider; remote working fallback; risk R-15; A.5.30 | Open |
| E-10 | Technological | Customers expect AI features; use of third-party LLM APIs introduces new data flows | +/− | Medium | ↑ | Supplier assessment for LLM providers; AI usage section in policy; risk R-22 | Open |
| E-11 | Legal | Customers in banking apply regulator-driven vendor risk requirements (right to audit, pen test reports) | − | Medium | ↑ | Interested party IP-12; pen test plan | Open |
| E-12 | Market | Concentration: one customer is {{38%}} of revenue | − | Medium | → | Business risk; security incidents affecting that customer treated as critical | Monitor |
| E-02a | Economic | Bridge round uncertainty (FY25) | − | — | — | — | Closed {{2025-11-30}} — funding secured |

## 4. Internal issues (strengths and weaknesses)

| ID | Category | Issue | Effect | Impact | Trend | Handled by | Status |
|---|---|---|---|---|---|---|---|
| I-01 | Strategy | Company strategy is to move upmarket to enterprise customers within 24 months | + | High | ↑ | ISMS objectives aligned; SOC 2 readiness considered for FY27 | Open |
| I-02 | People | Only one SRE knows the disaster recovery process end to end | − | High | → | Risk R-08; objective O-04 two people able to restore production | Open |
| I-03 | Culture | Strong engineering culture of code review and infrastructure-as-code | + | Medium | → | Used as basis for change management (A.8.32) | Strength |
| I-04 | Technology | All infrastructure in Terraform; production changes via GitHub Actions only | + | Medium | → | Evidence of configuration control (A.8.9) | Strength |
| I-05 | Technology | Legacy internal admin panel without SSO, used by support for customer data | − | High | ↓ | Risk R-04; treatment RTP-04 SSO by {{2026-05-15}} | In treatment |
| I-06 | People | Attrition in support team ({{30%}} yearly) means frequent joiners/leavers with customer-data access | − | Medium | → | Joiner/leaver process with 24h deprovisioning; risk R-09 | Open |
| I-07 | Resources | ISMS Manager is a 60% role; limited security headcount | − | Medium | → | External internal-auditor; automation of evidence; management review monitors capacity | Open |
| I-08 | Governance | Leadership team is small and meets weekly — decisions can be quick | + | Medium | → | Security standing item in leadership meeting | Strength |
| I-09 | Processes | No formal supplier security review before 2025 | − | Medium | ↓ | Supplier register and review (A.5.19–A.5.22) | In treatment |
| I-10 | Technology | Secrets historically stored in CI variables without rotation | − | Medium | ↓ | OCI Vault migration; risk R-19 | In treatment |

### 4.1 Summary SWOT

| Strengths | Weaknesses |
|---|---|
| Infrastructure as code, peer review culture (I-03, I-04); fast leadership decisions (I-08) | Key-person dependency in DR (I-02); legacy admin panel (I-05); limited security headcount (I-07) |
| **Opportunities** | **Threats** |
| Enterprise demand for certification (E-07, I-01); AI features (E-10) | Supply-chain attacks (E-06); phishing of remote staff (E-08); regulatory penalties under DPDP and CERT-In (E-03, E-04); climate disruption (E-09) |

## 5. Interested parties and their requirements

**Type:** Law = legal or regulatory; Contract = contractual obligation; Expectation = need we have chosen to commit to. **Addressed?** Yes / Partly / No (with reason).

| ID | Interested party | Requirement | Source | Type | Addressed? | How it is addressed | Owner |
|---|---|---|---|---|---|---|---|
| IP-01 | Enterprise customers | Notify security incidents affecting their data within 24 hours | Standard MSA §9.2 | Contract | Yes | IR procedure §6 customer notification; A.5.24–A.5.26 | ISMS Manager |
| IP-02 | Enterprise customers | Store and process customer data only in India | MSA §11.1 | Contract | Yes | Scope limited to OCI ap-mumbai-1 and AWS ap-south-1; A.5.23 | CTO |
| IP-03 | Enterprise customers | 99.9% monthly availability | MSA Schedule 2 | Contract | Yes | Capacity monitoring, DR plan, A.8.6, A.8.14; PagerDuty on-call | SRE lead |
| IP-04 | Enterprise customers | Independent certification (ISO 27001) or equivalent report | Prospect security questionnaires | Contract | Partly | Certification project; objective O-01 | ISMS Manager |
| IP-05 | CERT-In | Report specified cyber incidents within 6 hours; maintain ICT logs 180 days in India; synchronise clocks to NTP | CERT-In directions, 28 April 2022 | Law | Yes | IR runbook step 4; log retention 190 days; NTP via OCI/AWS time service; A.8.15, A.8.17 | SRE lead |
| IP-06 | Data Protection Board of India / data principals | Lawful processing, notice, reasonable security safeguards, breach notification | DPDP Act 2023 and Rules | Law | Yes | Privacy notice, DPA, IR §7, A.5.34 | ISMS Manager |
| IP-07 | Customers (as data fiduciaries) | Advance notice of new sub-processors | DPA §5 | Contract | Yes | Sub-processor list on website, 30-day notice process | ISMS Manager |
| IP-08 | Employees and contractors | Confidentiality of HR and payroll data; clear rules on monitoring of company devices | DPDP Act; employment terms | Law / Expectation | Yes | HR privacy notice; access to HR system limited to HR; Acceptable Use Policy | HR manager |
| IP-09 | Cyber insurer | MFA on email and remote access; offline/immutable backups; incident notification within 48 hours | Policy warranties | Contract | Yes | Google SSO+MFA; AWS backup vault lock; IR contact list | Finance head |
| IP-10 | Investors / board | Regular reporting on material security risks and incidents | Shareholders' agreement | Contract | Yes | Quarterly board security update | CEO |
| IP-11 | Oracle Cloud / AWS | Customer responsibilities under shared-responsibility model; acceptable use | Cloud service agreements | Contract | Yes | Cloud hardening standard, A.5.23 | CTO |
| IP-12 | Banking customers | Right to audit with 30 days notice; share annual pen test summary | Acme Bank MSA Schedule 3 | Contract | Partly | Pen test yearly (A.8.8); audit-request procedure drafted, due {{2026-06-30}} | ISMS Manager |
| IP-13 | Certification body | Access to records and people; notification of significant changes | Certification agreement | Contract | Yes | Audit coordination by ISMS Manager | ISMS Manager |
| IP-14 | Prospect B | Customer-held keys in their own HSM | RFP 2026-02 | Expectation | No | Product does not support it; risk of losing the deal accepted by CEO {{2026-04-10}}; revisit with roadmap item {{PRD-212}} | CTO |
| IP-15 | Staff | Usable security that does not block work; clear guidance | Staff survey 2025 | Expectation | Yes | SSO everywhere, password manager, #security help channel | ISMS Manager |
| IP-16 | Payroll provider (supplier) | Secure transfer of payroll files; named contacts | Processor agreement | Contract | Yes | SFTP with key auth; contact list maintained | HR manager |

### 5.1 Coverage summary

| Measure | Value |
|---|---|
| Interested parties listed | 13 |
| Requirements recorded | 16 |
| Mandatory (Law + Contract) | 14 |
| Mandatory fully addressed | 12 |
| Mandatory partly addressed (with plan) | 2 (IP-04, IP-12) |
| Not addressed (accepted by top management) | 1 (IP-14) |

## 6. Horizon scan log (changes between reviews)

| Date | Source | Item | Decision | Rows changed |
|---|---|---|---|---|
| {{2026-01-14}} | CERT-In | Advisory on VPN appliance exploitation | No action — no VPN appliances in scope | — |
| {{2026-02-03}} | MeitY | DPDP Rules notified | Update E-04; new risk R-17 | E-04 |
| {{2026-02-20}} | Sales | Acme Bank MSA signed with right-to-audit clause | New requirement | IP-12 |
| {{2026-04-22}} | OCI | Block storage price change | Update E-05 | E-05 |

## 7. Traceability to the ISMS

| Item | Feeds scope (ISMS-DOC-01) | Feeds risks (ISMS-DOC-07) | Feeds objectives (ISMS-DOC-09) | Feeds SoA (ISMS-DOC-06) |
|---|---|---|---|---|
| E-01, IP-02 | India-only cloud regions | R-07 | — | A.5.23 |
| E-03, IP-05 | — | R-12 | — | A.5.24, A.8.15, A.8.17 |
| E-04, IP-06 | Personal data in scope | R-17 | O-05 | A.5.34 |
| E-07, IP-04 | ExampleCloud platform in scope | — | O-01 | — |
| I-02 | — | R-08 | O-04 | A.5.30 |
| I-05 | — | R-04 | O-03 | A.8.5 |

## 8. Review and approval

This register is reviewed at least once a year before the management review and updated whenever a horizon-scan item, a new contract with non-standard security terms, a new law, a reorganisation, a new product or an acquisition changes the picture. The CEO approves each new version; changes are summarised in the management review minutes.

## 9. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{2.0}} | {{2026-03-12}} | Annual review: added E-10, E-11, I-09, I-10, IP-12, IP-14; closed E-02a | CEO |
| {{1.2}} | {{2025-09-08}} | Added CERT-In log retention detail; insurer requirements | CEO |
| {{1.1}} | {{2025-03-10}} | Resale division spun off — removed related issues | CEO |
| {{1.0}} | {{2024-11-15}} | First issue | CEO |
