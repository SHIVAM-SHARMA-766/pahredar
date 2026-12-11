---
slug: acceptable-use-policy
title: Acceptable Use Policy
kind: policy
mandatory: false
clauses: ["7.3"]
controls: ["A.5.10", "A.5.11", "A.5.14", "A.6.2", "A.6.4", "A.6.7", "A.7.7", "A.8.1"]
owner: ISMS Manager
approver: CEO
review: Annually; the generative AI section every 6 months; and after any significant change in tools, threats or law
purpose: Sets out, in plain language, what employees, contractors and other authorised users may and may not do with Example Co information, accounts, devices and services, including generative AI tools and personal devices, and what monitoring and consequences apply.
audience: All employees, contractors, interns and third-party users with access to Example Co information or systems
tips:
  - Keep it short and concrete; people should be able to read it in ten minutes. Put deep technical detail in standards it links to.
  - Name the actual tools (Google Workspace, GitHub, approved AI tools); generic wording is ignored and does not survive an auditor's interview.
  - Pair each important rule with the technical control that backs it (MDM, DLP, push protection) — it shows the rule is real.
  - Collect acknowledgement before account handover and again after each major version.
  - Explain monitoring honestly and align it with the employee privacy notice under the DPDP Act.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business. Replace everything in `{{double braces}}` and every Example Co detail with your own. Classification levels refer to the Information Classification Policy (ISMS-DOC-24).

# Acceptable Use Policy

| | |
|---|---|
| Document ID | ISMS-DOC-23 |
| Version | {{3.0}} |
| Owner | {{ISMS Manager}} |
| Approved by | {{CEO}} on {{2026-07-01}} |
| Classification | Internal |
| Next review | {{2027-07-01}} (section 6 by {{2027-01-01}}) |

## 1. Purpose

Example Co trusts its people with customer data, source code and production systems. This policy explains what we expect when you use them, so you can work quickly without putting customers, colleagues or the company at risk. It puts the Information Security Policy (ISMS-DOC-03) into everyday rules.

## 2. Scope

Applies to all employees, contractors, interns and third-party users ("you") using:
- Example Co information in any form, at any classification level;
- company-issued devices (laptops, phones, security keys) and personal devices used for work;
- company accounts and services — Google Workspace, GitHub, Jira/Confluence, PagerDuty, OCI, AWS, and any other tool used for Example Co work.

## 3. General principles

1. Use Example Co information and systems for Example Co business. Limited personal use of your laptop and email is fine if it is lawful, does not interfere with work and does not put data at risk (section 4.4).
2. Handle information according to its classification. If unsure, treat it as **Confidential** and ask the owner.
3. Access only what you need for your role, even if you technically can see more.
4. You are accountable for actions taken with your accounts.
5. When in doubt, ask security@example.co — asking is never wrong.

## 4. Devices

### 4.1 Company laptops
- Keep the laptop enrolled in MDM. Do not remove profiles, disable FileVault/BitLocker, the firewall or endpoint protection. *(Enforced: MDM compliance; non-compliant devices lose Workspace access.)*
- Lock your screen when you step away (Ctrl+Cmd+Q / Win+L); auto-lock is 5 minutes.
- Install software only from the company app catalogue or with approval from the SRE lead. Pirated software, remote-access tools (TeamViewer, AnyDesk), torrent clients and crypto miners are prohibited. *(Enforced: MDM blocked-app list.)*
- Browser extensions: only those on the allow-list. *(Enforced: Chrome policy.)*
- Do not let family members or anyone else use your company laptop.
- Install updates within 7 days of the prompt; critical updates within 48 hours.

### 4.2 Security keys and access cards
- Keep your YubiKey with you or locked away; never leave it plugged into an unattended laptop.
- Report loss of a key, card or laptop to security@example.co within **1 hour** of noticing.

### 4.3 Travel and public places
- Use a privacy screen in public places; never leave devices unattended or in a car.
- Do not work on **Restricted** information in public places (trains, cafés, airports).
- Use your phone's hotspot or the company VPN on public Wi-Fi.

### 4.4 Personal use
Acceptable: personal browsing, personal email in a browser tab, personal calendar entries. Not acceptable: storing personal files in company Drive in large volumes, running a side business, illegal or offensive content, gaming platforms, anything that installs software outside the catalogue.

## 5. Accounts, passwords and MFA

- Never share your account, password, MFA codes or security key. Shared accounts are only allowed where listed in the password manager's shared vaults with an owner.
- Use the company password manager for all work passwords; generated, unique, at least 16 characters.
- Approve MFA prompts only for sign-ins you started. An unexpected prompt is an incident — report it.
- Never put credentials, API keys or tokens in code, tickets, chat, documents or AI tools. *(Enforced: GitHub push protection and secret scanning.)*
- Do not use your company email to sign up for personal services, or your personal email for company services.

## 6. Generative AI and LLM tools

### 6.1 Approved tools

| Tool | Approved for | Conditions |
|---|---|---|
| Gemini in Google Workspace (company account) | Up to Confidential | Company account only; no personal Gemini |
| GitHub Copilot Business (org seat) | Source code (Confidential) | Org settings: no prompt retention, public-code-matching suggestions blocked |
| Internal LLM gateway {{llm.example.co}} | Up to Confidential | Logs retained 30 days; no Restricted data |
| Any other AI tool, plugin, browser extension, meeting bot | Nothing until approved | Request via ISMS ticket; supplier review (A.5.19) |

### 6.2 Never enter into any AI tool
- Customer personal data, production database extracts, support tickets with end-user details.
- Secrets, keys, tokens, passwords, connection strings, unredacted logs.
- Unfixed security vulnerabilities, pentest findings, incident evidence.
- Employee personal data (salaries, performance, health, ID numbers).

### 6.3 Using AI output
- You own what you ship. AI-generated code goes through normal PR review and tests; check licences of large suggested snippets.
- Do not send AI-written content to customers, regulators or auditors without human review.
- Do not use AI tools to make or materially support decisions about individuals (hiring, performance, termination) without HR approval.
- AI meeting recorders/note-takers may not join external meetings without the participants' consent.

### 6.4 Mistakes
If you pasted something you should not have, report it to security@example.co immediately. Fast reporting is treated as responsible behaviour, not misconduct.

## 7. Email, chat and file sharing

- Follow the Information Transfer Policy (ISMS-DOC-25) for anything leaving the company.
- Do not auto-forward company email to personal accounts. *(Enforced: Gmail auto-forwarding disabled.)*
- Share files as Drive links to named people, not "anyone with the link". Restricted files go only to allow-listed customer domains with expiry. *(Enforced: Workspace sharing settings and DLP.)*
- Never store company information in personal cloud storage (personal Google Drive, Dropbox, iCloud), personal email or personal messaging apps (WhatsApp, Telegram).
- Treat unexpected attachments, links and payment or bank-detail change requests with suspicion; verify by phone using a known number. Report phishing with the Gmail "Report phishing" button.

## 8. Personal devices (BYOD)

| Tier | Device | Allowed | Requirements |
|---|---|---|---|
| Phone — standard | Personal Android/iOS | Gmail, Calendar, Chat, Drive (view) via Workspace apps | Workspace management profile, screen lock, OS supported by vendor, no jailbreak/root |
| Phone — admin | Personal phone of an on-call engineer | Above + PagerDuty app | Same, plus PagerDuty app PIN |
| Personal laptop | Any | **Not allowed** for GitHub, OCI, AWS, Restricted or Confidential data | Webmail only in exceptional cases, approved by CTO |

On leaving or losing a personal device, company data is removed by a selective wipe of the work profile only; personal data is not touched.

## 9. Source code and production

- Code lives in the `example-co` GitHub org only — no copies in personal accounts or public gists.
- Production access is just-in-time via the OCI Bastion with your own identity; no shared admin accounts.
- Do not copy production data to laptops or staging. Use synthetic data (ISMS risk R-010).

## 10. Social media and public communication

- Do not disclose customer names, incidents, internal architecture, roadmap or security weaknesses.
- Only the CEO or delegates speak publicly for Example Co about security matters.
- Be aware of oversharing that helps social engineering (job titles + org charts + tools).

## 11. Printing and paper

Avoid printing Confidential information; Restricted information may be printed only with the owner's approval. Collect printouts immediately; shred when done (office shredder, cross-cut). Clear your desk of papers at the end of the day.

## 12. Monitoring

To protect customers and meet legal obligations (including CERT-In log retention), Example Co records:
- device inventory and security posture (MDM);
- sign-in, admin and audit logs in Google Workspace, GitHub, OCI, AWS, Jira (retained 365 days);
- DLP alerts on sharing of Restricted data.

We do **not** record keystrokes, screens or webcam, and do not read personal content unless investigating a specific incident with HR and ISMS Manager approval. See the Employee Privacy Notice for your rights under the DPDP Act 2023.

## 13. Reporting

Report suspected incidents, lost devices, phishing, mistakes and policy breaches to **security@example.co** or the #security channel, or call the on-call number in PagerDuty for urgent issues. You will not be penalised for reporting in good faith.

## 14. Return of assets

When you leave or change role, return all company equipment and information and delete Example Co information from any personal account or device; you will sign a declaration (Return of Assets procedure, A.5.11).

## 15. Breaches

Breaches are handled under the disciplinary process (A.6.4), proportionate to intent, impact and history — from coaching for an honest mistake to termination and legal action for deliberate misuse. Contractors' breaches are handled under their contract.

## 16. Exceptions

Exceptions must be requested via an ISMS ticket, justified, time-limited and approved by the ISMS Manager (and the CTO for technical exceptions). They are recorded in the exceptions register.

## 17. Acknowledgement

I have read and understood the Example Co Acceptable Use Policy version {{3.0}} and agree to follow it.

Name: ______________ Role: ______________ Date: ______________ (acknowledged electronically in {{HR system}})

| Population | Version | Acknowledged | Outstanding |
|---|---|---|---|
| Employees | 3.0 | 44 / 45 | 1 (on leave — due on return) |
| Contractors | 3.0 | 6 / 6 | 0 |

## 18. Version history

| Version | Date | Change | Approved |
|---|---|---|---|
| 1.0 | {{2024-11-01}} | First issue | CEO |
| 2.0 | {{2025-07-01}} | Aligned with four-level classification; MDM enforcement noted | CEO |
| 2.1 | {{2026-01-15}} | USB mass storage no longer allowed | CTO |
| 3.0 | {{2026-07-01}} | New section 6 Generative AI tools; BYOD tiers (section 8); monitoring section rewritten for DPDP | CEO |
