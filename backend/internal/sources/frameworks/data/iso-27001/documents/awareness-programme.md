---
slug: awareness-programme
title: Information Security Awareness Programme
kind: plan
mandatory: false
clauses: ["7.3", "7.4"]
controls: ["A.6.3", "A.6.8", "A.5.10"]
owner: ISMS Manager
approver: CEO
review: Annually (plan for the next year), quarterly review of metrics, and after any significant incident caused by human error
purpose: Plans how every person working for the organisation learns the security policy, understands their part in keeping information safe and knows the consequences of not following the rules — with audiences, topics, schedule, methods and metrics.
audience: All staff and contractors (summary), ISMS Manager, HR, management, auditors
tips:
  - Measure reporting, not just clicking — a rising report rate and falling time-to-report are the best signs of a healthy culture.
  - Use your own (anonymised) incidents and near misses as examples; they are far more memorable than generic content.
  - Get written approval before any phishing simulation, and never use simulations to shame or discipline individuals for a first click.
  - Reconcile completion records with the identity provider's active user list so contractors and late joiners are not missed.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own.

# Information Security Awareness Programme {{FY 2026–27}}

| | |
|---|---|
| Document ID | ISMS-DOC-11 |
| Version | {{1.2}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-03-25}} |
| Classification | Internal |
| Next review | {{2027-03-25}} |

## 1. Purpose

This programme makes sure everyone working for Example Co:

- knows the Information Security Policy (ISMS-DOC-03) exists, where to find it and its key rules;
- understands how their own day-to-day behaviour protects customers and the company, and how it helps the ISMS meet its objectives;
- knows what happens if the rules are not followed — incidents, harm to customers, regulatory consequences (CERT-In, DPDP Act 2023) and the disciplinary process;
- knows exactly how to report a security concern.

It covers ISO/IEC 27001:2022 clause 7.3 and Annex A control A.6.3. Role-specific competence (clause 7.2) is handled through the Competence Records (ISMS-DOC-10).

## 2. Scope and audiences

| Audience | Size | Specific risks | Extra content |
|---|---|---|---|
| All staff and contractors | 45 + 3 | Phishing, password reuse, data handling, lost devices | Core programme |
| Engineering and SRE | 22 | Secrets in code, supply chain, production access, cloud misconfiguration | Engineering track |
| Customer Support | 6 | Social engineering by fake customers, customer data in tickets | Support track |
| Finance and HR | 5 | Invoice/payment fraud, payroll diversion, employee data | Finance/HR track |
| Management (CEO, CTO, heads) | 6 | Whaling, incident decision-making, regulatory duties | Leadership briefing |
| New joiners and contractors | ~12/yr | Unfamiliar with rules | Induction within week one |

## 3. Key messages ("Security essentials")

Every activity reinforces these ten rules:

1. Use your company Google account with MFA; never approve an MFA prompt you did not start.
2. Passwords live in the company password manager — unique for every service.
3. Lock your screen whenever you step away; keep your laptop with you when travelling.
4. Customer data stays in ExampleCloud and approved tools — never in personal email, personal drives or public AI chatbots.
5. Only install approved software; MDM must stay enabled.
6. Verify any request to change bank details, pay urgently or share data — call back on a known number.
7. Classify and share information according to its label (Public, Internal, Confidential, Restricted).
8. Report anything suspicious within 15 minutes: **#security-report** in Slack, the **Report phishing** button in Gmail, or **{{security@example.co}}**.
9. Reporting a mistake is never punished; hiding one can be.
10. Deliberate or repeated breaches of policy are handled under the Disciplinary Policy (HR-POL-07).

## 4. Programme components

| Component | Audience | When | Duration | Method | Completion target |
|---|---|---|---|---|---|
| Security induction | New joiners, contractors | Within 5 working days of start, before production access | 45 min | Live session by ISMS Manager + quiz (pass 80%) + policy acknowledgement | 100% within 5 days |
| Annual refresher | All | April each year | 45 min | Live session (recorded) + quiz | 100% by 31 May |
| Phishing simulations | All | Quarterly (Jun, Sep, Dec, Mar) | — | GoPhish, self-hosted; instant feedback page | See metrics |
| Monthly security tip | All | First Monday | 2 min read | Slack #general + Confluence | — |
| Role tracks | Per section 2 | Once a year per track | 30–60 min | Workshop / brown-bag | 100% of audience |
| Leadership briefing | Management | Twice a year | 30 min | Briefing at leadership meeting | 100% |
| Just-in-time alerts | Affected group | Within 2 working days of a relevant incident or threat | 5 min | Slack post / email | — |
| Policy change notices | All | On approval of a material change | — | Email + acknowledgement form | 100% in 14 days |

## 5. Yearly plan {{FY 2026–27}}

| Month | Theme | Audience | Activity | Owner | Status |
|---|---|---|---|---|---|
| Apr 2026 | Annual refresher: "What changed this year" — new policy v2.0, INC-2026-007 lessons, AI tool rules | All | Live session + quiz | ISMS Mgr | Done (44/45 by 30 Apr; 45/45 by 9 May) |
| May 2026 | Invoice fraud and payment changes | Finance, CEO, HR | Workshop + call-back drill | Finance head | Done |
| Jun 2026 | Phishing simulation Q1 | All | "Payroll update" lure | ISMS Mgr | Done |
| Jul 2026 | Secrets in code and supply chain | Engineering | Brown-bag + gitleaks demo | Head of Eng | Done |
| Aug 2026 | Incident reporting and the CERT-In clock | All + leadership briefing | Tip + tabletop for leaders | ISMS Mgr | Done |
| Sep 2026 | Phishing simulation Q2 | All | "Shared drive" lure | ISMS Mgr | Done |
| Oct 2026 | Social engineering by fake customers | Support | Role-play of identity verification | Support lead | Done |
| Nov 2026 | Personal data and the DPDP Act | All | Short module + quiz | ISMS Mgr | In progress |
| Dec 2026 | Phishing simulation Q3 (holiday-themed) | All | Gift voucher lure | ISMS Mgr | Planned |
| Jan 2027 | Travel and remote working security | All | Tip + checklist | SRE lead | Planned |
| Feb 2027 | Leadership briefing: risk acceptance and ransomware decisions | Management | Briefing | ISMS Mgr | Planned |
| Mar 2027 | Phishing simulation Q4; programme review | All / ISMS Mgr | Simulation + review | ISMS Mgr | Planned |

## 6. Topic library

| Topic | Key points | Linked policy |
|---|---|---|
| Phishing and BEC | Check sender domain, hover links, urgency is a red flag, use Report button | ISMS-POL-02 Acceptable Use |
| MFA fatigue | Deny unexpected prompts and report them | ISMS-POL-04 Access Control |
| Passwords | Password manager, unique passwords, no sharing | ISMS-POL-04 |
| Data handling | Classification labels, approved tools, no customer data in personal or AI tools | ISMS-POL-05 Information Classification |
| Devices | MDM, encryption, screen lock, lost-device reporting within 1 hour | ISMS-POL-08 Endpoint |
| Remote working | Home Wi-Fi, public places, video call backgrounds | ISMS-POL-09 Remote Working |
| Secure development | Secrets, dependency updates, code review | ISMS-STD-03 Secure SDLC |
| Incident reporting | What to report, how, the 15-minute rule, why speed matters (CERT-In 6 h) | ISMS-PRO-05 Incident Response |
| Personal data | DPDP basics: purpose, minimisation, consent, breach reporting | ISMS-POL-11 Privacy |
| Consequences | Real impacts of incidents; disciplinary process explained neutrally | HR-POL-07 Disciplinary |

## 7. Phishing simulation rules

- Approved in writing by the CEO for the year ({{approval 2026-03-25}}); IT/SRE allowlists the simulation sender.
- Lures must not impersonate real government bodies, health or bonus announcements that could cause distress.
- People who click see an instant learning page. First click: no action. Repeat clicker (2 in 12 months): 15-minute 1:1 coaching. No public naming.
- Individual results are visible only to the ISMS Manager and are anonymised after follow-up (90 days); only aggregates are reported.

## 8. Metrics and targets

| Metric | Calculation | Target | Q1 (Jun) | Q2 (Sep) | Q3 (Dec) |
|---|---|---|---|---|---|
| Induction within 5 days | on time ÷ joiners | 100% | 3/3 | 4/4 | {{ }} |
| Refresher completion | completed ÷ in-scope people | 100% by 31 May | 100% (9 May) | — | — |
| Phishing click rate | clicked ÷ delivered | < 10% | 17.8% (8/45) | 13.3% (6/45) | {{ }} |
| Credential submission rate | submitted ÷ delivered | < 3% | 6.7% (3/45) | 4.4% (2/45) | {{ }} |
| Report rate | reported ÷ delivered | > 50% | 42.2% (19/45) | 53.3% (24/45) | {{ }} |
| Resilience ratio | reported ÷ clicked | > 3 | 2.4 | 4.0 | {{ }} |
| Time to first report | minutes from send | < 10 min | 7 min | 4 min | {{ }} |
| Real phishing reported by staff | count / month | rising | 11 | 14 | {{ }} |
| Incidents caused by human error | count / quarter | falling | 2 | 1 | {{ }} |
| Pre-audit interview check | staff able to state reporting channel | 100% | — | 5/5 | — |

**Worked example (Q2):** 45 delivered, 6 clicked, 2 submitted credentials, 24 reported. Click rate = 6 ÷ 45 = 13.3%; report rate = 24 ÷ 45 = 53.3%; resilience = 24 ÷ 6 = 4.0. Click rate still above target → December campaign plus a 5-minute refresher on link checking for Sales and Support, where 4 of 6 clicks occurred.

## 9. Records

| Record | Where | Retention |
|---|---|---|
| Induction and refresher attendance, quiz scores | Competence Records (ISMS-DOC-10) section 8 | Employment + 3 years |
| Policy acknowledgements | Google Form export, HR drive | Employment + 3 years |
| Simulation results (aggregate) | /ISMS/Records/Awareness | 3 years |
| Simulation results (individual) | GoPhish, ISMS Manager only | 90 days, then anonymised |
| Session materials and recordings | Confluence ISMS space | 3 years |

## 10. Review

The ISMS Manager reviews metrics every quarter and reports them to the leadership meeting (see Communication Plan ISMS-DOC-12) and to the management review (ISMS-DOC-17). The next year's plan is built from: metric trends, incidents and near misses, audit findings, new threats (from Pahredar News & advisories), new tools or policies, and staff feedback.

## 11. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.2}} | {{2026-03-25}} | FY 2026–27 plan; added DPDP module and AI tool rules | CEO |
| {{1.1}} | {{2025-09-10}} | Added resilience ratio and repeat-clicker coaching | CEO |
| {{1.0}} | {{2025-03-20}} | First issue | CEO |
