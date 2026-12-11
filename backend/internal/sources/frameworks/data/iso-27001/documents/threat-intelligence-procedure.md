---
slug: threat-intelligence-procedure
title: Threat Intelligence Procedure
kind: procedure
mandatory: false
clauses: ["6.1", "8.2"]
controls: ["A.5.7", "A.5.6", "A.8.8", "A.8.16", "A.5.24"]
owner: ISMS Manager
approver: CTO
review: Annually, after any major incident where intelligence was missed or late, and when metrics show sources are noisy or stale
purpose: Defines how Example Co collects threat information at strategic, tactical and operational level, decides what is relevant, turns it into concrete actions with deadlines, shares it safely, and measures whether the process works.
audience: ISMS Manager, SRE lead and on-call engineers, Head of Engineering, CTO, Support lead
tips:
  - Start from the decisions you want intelligence to support (patch priority, detection, risk assessment), then pick sources — not the other way round.
  - Compute relevance against your real inventory and SBOM; "does this affect us?" should be answered by data, not memory.
  - Write action rules with timings so the on-call engineer does not need to ask permission to patch a known-exploited bug.
  - Log dismissed items with a one-line reason; it is the best proof that triage happens.
  - Prune sources whose noise rate stays high; fewer good feeds beat many ignored ones.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Feed URLs and API details must be checked against each provider's current documentation.

# Threat Intelligence Procedure

| | |
|---|---|
| Document ID | ISMS-DOC-20 |
| Version | {{1.2}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CTO}} on {{2026-02-02}} |
| Classification | Internal |
| Next review | {{2027-02-02}} |

## 1. Purpose

This procedure describes how Example Co gathers and uses threat intelligence so that we act on the threats most likely to affect ExampleCloud, our staff and our customers — before they are exploited where possible. It implements Annex A control A.5.7 and feeds the risk assessment (clauses 6.1.2 and 8.2), vulnerability management (A.8.8), monitoring (A.8.16) and incident management (A.5.24–A.5.28).

## 2. Scope

- All systems in the ISMS scope (ISMS-DOC-01): the ExampleCloud platform in OCI tenancy `{{example-prod}}` (ap-mumbai-1), the DR environment in AWS account `{{1111-2222-3333}}` (ap-south-1), Google Workspace, GitHub org `{{example-co}}`, company laptops and the SaaS tools in the supplier register.
- Threats to people (phishing, social engineering, impersonation of Example Co) as well as to technology.
- Intelligence about our suppliers where it affects us (e.g. a breach at a SaaS provider).

## 3. Objectives — what intelligence must help us decide

| # | Decision supported | Consumer | Level |
|---|---|---|---|
| O1 | Which vulnerabilities to fix first and how fast | SRE lead, Head of Engineering | Operational |
| O2 | What to block (domains, IPs, URLs, file hashes) | SRE lead | Operational |
| O3 | Which attacker techniques we must be able to detect and prevent | SRE lead, CTO | Tactical |
| O4 | What staff need to be warned about (current phishing lures, scams) | ISMS Manager, Support lead | Tactical |
| O5 | How likely our top risks are and whether new risks are emerging | ISMS Manager, CTO, CEO | Strategic |
| O6 | Whether a supplier incident affects us and what to ask them | ISMS Manager, Finance head | Operational / strategic |

## 4. Roles

| Role | Responsibility |
|---|---|
| ISMS Manager | Owns this procedure; runs the weekly triage; writes the quarterly strategic summary; reports metrics |
| SRE on-call (rota in PagerDuty) | Daily first-pass triage of `#sec-intel`; applies operational action rules; opens tickets |
| SRE lead | Owns indicator blocking, KEV/SBOM matching jobs and detection rules |
| Head of Engineering | Owns application dependency advisories and fixes |
| CTO | Approves source changes and sharing of any Example Co incident information; owns SIG-11 (ISAC) |
| Support lead | Turns phishing/scam intelligence into customer-facing guidance where needed |

## 5. Sources

Sources are listed with owners in the External Contacts Register (ISMS-DOC-19, section 3). Summary:

| Level | Source | Delivery | Relevance filter |
|---|---|---|---|
| Operational | CISA Known Exploited Vulnerabilities (KEV) catalogue | Daily JSON pull | Automatic match against SBOM and OCI inventory CVEs |
| Operational | CERT-In advisories and vulnerability notes | Email list → `#sec-intel` | Manual: product/version check against inventory |
| Operational | Vendor PSIRTs — Oracle (CPU, OCI alerts), AWS bulletins, Google Workspace, GitHub, Atlassian, PagerDuty, MDM vendor | RSS/email → `#sec-intel` | Manual: is the product in the supplier register / inventory? |
| Operational | OSV.dev and GitHub advisories | SBOM scanner, Dependabot | Automatic per repository |
| Operational | abuse.ch URLhaus, ThreatFox, Feodo Tracker | API/feeds, daily | All indicators deployed to DNS filter with expiry; no manual triage |
| Tactical | MITRE ATT&CK updates, vendor research blogs, OWASP/null community talks, incident write-ups from peers | Reading list, meetups | Weekly triage: does it change a detection, hardening or training need? |
| Tactical / strategic | {{Sector ISAC / SaaS peer group}} | Member portal, MISP | Weekly triage |
| Strategic | CERT-In annual reports, major vendor threat reports, DPDP and regulator enforcement news, customer questionnaire trends | Quarterly reading | Quarterly summary: does it change likelihood or impact of a risk? |

### 5.1 Source quality rules
- Prefer primary sources (vendor advisory, CERT-In, CISA) over news articles.
- Each source has an owner, an expected volume and a noise rate measured quarterly (section 10).
- A source whose items are more than 80% irrelevant for two consecutive quarters is reviewed for removal or better filtering.

## 6. Process

```
 Collect ──► Filter for relevance ──► Analyse & prioritise ──► Act ──► Record ──► Measure & review
   │               │                          │                  │
 feeds, lists   inventory/SBOM match,     action rules (§7),   tickets, blocks,
 meetups        product/version check     severity, KEV/EPSS   detections, briefs
```

### 6.1 Collect
- Automated feeds post to Slack `#sec-intel` (hourly job) or go straight to controls (abuse.ch → DNS filter).
- The KEV/SBOM matching job runs daily at 18:30 UTC and opens Jira tickets in project `VULN` for any match.
- Staff who learn something relevant elsewhere post it in `#sec-intel` with the source link.

### 6.2 Filter for relevance (daily, on-call SRE)
For each item in `#sec-intel` the on-call engineer reacts within one business day:
- ✅ **Relevant** — product/technique present in our environment (checked in the SBOM scanner, the OCI inventory collector or the supplier register) → create an `Intel` issue in Jira project `ISMS` and apply section 7.
- ❌ **Not relevant** — reply in thread with a one-line reason (e.g. "Exchange — not in inventory"). The weekly export captures these as dismissed items.
- ❓ **Unsure** — tag `@isms-manager` for the weekly triage.

### 6.3 Analyse and prioritise
Prioritise operational items by exploitation status first, then exposure, then severity:

| Factor | Question | Source |
|---|---|---|
| Exploitation | Is it in KEV, confirmed exploited by the vendor or CERT-In, or EPSS ≥ 0.5? | KEV, advisory, EPSS (CVE explorer) |
| Exposure | Is the affected component internet-facing or reachable by untrusted users? | Asset inventory, endpoint scanner, OCI ingress rules |
| Severity | CVSS base score and vendor rating | Advisory |
| Asset criticality | Criticality of the affected asset (High / Medium / Low) | Asset inventory |
| Compensating controls | Is a WAF rule, config change or feature flag available? | SRE lead |

### 6.4 Act — see section 7.

### 6.5 Record
Every relevant item becomes an `Intel` issue (fields: source, level, date received, affected assets, decision, linked action tickets, closed date). Dismissed items are exported weekly from Slack into the intel log as one line each.

### 6.6 Weekly triage (30 minutes, ISMS Manager + SRE lead)
- Review new `Intel` issues, unsure items and overdue actions.
- Review tactical items: any new technique that needs a detection, hardening or awareness action?
- Confirm blocks are deploying and feed jobs are healthy (Data sync page).

### 6.7 Quarterly strategic summary
The ISMS Manager writes a one-to-two page summary for the risk review and the management review: main threat trends for SaaS companies in India, what happened to peers and suppliers, changes in regulation and enforcement, and **explicit recommendations** — risk likelihood or impact changes, new risks, new controls.

## 7. Action rules

| Rule | Trigger | Action | Deadline | Owner |
|---|---|---|---|---|
| AR-1 | Known exploited (KEV / vendor / CERT-In) **and** internet-facing component we run | Mitigate (WAF rule, disable feature, restrict access) then patch; Jira priority Highest | Mitigate ≤ 24 h, patch ≤ 72 h | SRE lead / Head of Engineering |
| AR-2 | Known exploited, internal component | Patch | ≤ 7 days | SRE lead / Head of Engineering |
| AR-3 | Critical/High, not known exploited | Normal vulnerability SLA (A.8.8) | Critical 7 days, High 30 days | Asset owner |
| AR-4 | Indicators (domains/IPs/URLs/hashes) from trusted feeds | Deploy to DNS filter / OCI WAF / MDM; 30-day expiry | ≤ 1 day (automated) | SRE lead |
| AR-5 | Indicator seen in our logs (hit) | Open security event; investigate per incident procedure | Triage ≤ 4 h | SRE on-call |
| AR-6 | New technique relevant to our stack | Detection or hardening ticket; check coverage | Assess within 2 weeks | SRE lead |
| AR-7 | Active phishing / scam campaign against our staff, customers or brand | Awareness bulletin; customer advisory if customers targeted; takedown request | ≤ 1 business day | ISMS Manager / Support lead |
| AR-8 | Breach or vulnerability at a supplier | Ask supplier for impact statement; assess our exposure; rotate shared credentials | Query ≤ 1 business day | ISMS Manager |
| AR-9 | Strategic change affecting a risk | Propose risk register update at next risk review (or immediately if Critical) | Next review | ISMS Manager |

Any action that cannot meet its deadline is escalated to the CTO and, if a risk remains, recorded as a temporary exception (ISMS-DOC-03, section 9).

### 7.1 Worked example — known exploited vulnerability (AR-1)

| Time (IST) | Event |
|---|---|
| Day 0 09:10 | CERT-In advisory on an nginx vulnerability with active exploitation posted to `#sec-intel` |
| 09:40 | On-call SRE checks the OCI inventory collector: nginx 1.24 on 4 production VMs, internet-facing → relevant; `TI-2026-061` created, AR-1 applies; `VULN-412` priority Highest |
| 13:00 | Temporary OCI WAF rule blocks the exploit pattern (mitigation 3 h 50 min after triage) |
| 18:00 | CISA adds the CVE to KEV; daily matching job confirms the existing ticket |
| Day 1 16:30 | Patched via change `CHG-2026-118`; endpoint scanner re-scan confirms new version; WAF rule kept 7 days then removed |
| Recorded | Advisory-to-triage 30 min; advisory-to-patch 31 h 20 min — within AR-1 |

### 7.2 Worked example — tactical intelligence (AR-6, AR-7)

Peer ISAC reports adversary-in-the-middle phishing kits that steal Google Workspace session cookies from admins of Indian SaaS firms. Weekly triage on {{2026-03-04}}: relevant to risk R-001. Actions: `ISMS-231` move all admins to FIDO2 security keys (already RTP-01 — priority raised); `ISMS-232` Workspace alert rule for suspicious session from new ASN; awareness bulletin to all staff with screenshots of the lure (AR-7). Strategic summary Q1 recommends keeping R-001 likelihood at 4 until RTP-01 completes.

## 8. Sharing with communities

- Traffic Light Protocol 2.0 applies to everything we receive and share: **TLP:CLEAR** — may be shared freely; **TLP:GREEN** — within the community; **TLP:AMBER** — need-to-know inside Example Co (and customers only if the source allows); **TLP:RED** — named recipients only.
- Never share customer names, personal data, credentials, internal hostnames, unpatched vulnerability details of our own systems, or anything under NDA.
- Indicators from our own incidents may be shared, sanitised, after **CTO approval**, through the ISAC or CERT-In.
- Staff speak in communities as individuals unless the CEO has approved representing Example Co.

## 9. Tooling

| Need | Tool |
|---|---|
| Feed collection and posting | Scheduled GitHub Actions workflow `sec-intel.yml` → Slack `#sec-intel` |
| Advisory, CVE, KEV and EPSS lookup | Pahredar News & advisories (`/advisories`), CVE explorer (`/cves`) |
| Indicators | Pahredar Threat intelligence (`/threats`); DNS filter blocklist job |
| Relevance against what we run | Pahredar SBOM scanner (`/sbom`) and OCI inventory collector (`/sync?section=inventory`) |
| Feed health | Pahredar Data sync (`/sync`) — failing or stale sources show as alerts |
| Records | Jira project `ISMS` (issue type `Intel`), project `VULN` |

Example: daily KEV match against the SBOM export.

```bash
curl -fsS https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
  | jq -r '.vulnerabilities[].cveID' | sort -u > kev.txt
comm -12 kev.txt <(sort -u sbom-cves.txt) > kev-hits.txt
wc -l < kev-hits.txt   # any hit → Jira VULN ticket, priority Highest, label kev
```

## 10. Measurement

Reported quarterly in the security metrics (ISMS-DOC-14) and at management review.

| Metric | Target | Q1 2026 | Q2 2026 |
|---|---|---|---|
| Median time advisory → triage (operational) | ≤ 1 business day | 6 h | 3 h |
| KEV hits in our stack mitigated/patched within AR-1/AR-2 deadlines | 100% | 3 of 4 | 5 of 5 |
| Intel-driven actions completed (patch / block / detection / awareness / supplier) | track | 14 | 21 |
| Blocked lookups to feed indicators | track | 37 | 52 |
| Noise rate (items dismissed ÷ items received) | ≤ 70% | 81% | 64% |
| Strategic summary delivered before risk review | each quarter | Yes | Yes |
| Feed outages longer than 24 h | 0 | 1 (ThreatFox key expired) | 0 |

Q1 2026 miss: one KEV hit (`VULN-398`, an internal library) was patched in 5 days instead of 72 h because the owner was on leave; mitigated on day 1. Corrective action: on-call SRE may now apply dependency patches with Head of Engineering approval by Slack.

## 11. Records and retention

| Record | Where | Retention |
|---|---|---|
| Intel issues and dismissed-item log | Jira `ISMS` | 3 years |
| Action tickets | Jira `VULN`, `ISMS` | 3 years |
| Strategic summaries | Confluence "ISMS → Threat intelligence" | 3 years |
| Feed job logs | GitHub Actions artifacts | 1 year |
| Blocklist versions | Object Storage bucket `sec-intel` (ap-mumbai-1) | 1 year |

## 12. Version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.2}} | {{2026-02-02}} | Added EPSS to prioritisation; on-call may patch dependencies (after VULN-398); TLP 2.0 | CTO |
| {{1.1}} | {{2025-10-14}} | Added abuse.ch automation with 30-day expiry; noise-rate metric | CTO |
| {{1.0}} | {{2025-06-10}} | First issue for ISO/IEC 27001:2022 A.5.7 | CTO |
