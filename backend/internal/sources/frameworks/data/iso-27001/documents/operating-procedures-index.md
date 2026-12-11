---
slug: operating-procedures-index
title: Operating Procedures (Runbook) Index
kind: register
mandatory: false
clauses: ["7.5", "8.1"]
controls: ["A.5.37", "A.5.18", "A.5.26", "A.5.29", "A.5.30", "A.8.13", "A.8.14", "A.8.32"]
owner: SRE lead
approver: CTO
review: Index reviewed quarterly; each runbook reviewed on its own cycle (6-monthly for Critical, yearly for others) and after any related change, incident or failed test
purpose: Lists every documented operating procedure for ExampleCloud and internal systems with owner, location, criticality, review and test dates, sets the runbook standard, and includes a complete sample runbook (production database point-in-time restore) to show the expected level of detail.
audience: SRE and on-call engineers, Head of Engineering, CTO, ISMS Manager, internal and external auditors
tips:
  - Test critical runbooks by having someone other than the author execute them — reading a runbook does not find the step that references last year's subnet.
  - Keep runbooks next to the code they operate (ops repo) so a change to the system and its runbook go through the same pull request.
  - Make sure runbooks are reachable when the primary tools are down — an encrypted offline bundle in the DR account is cheap insurance.
  - Never put secrets in runbooks; reference the vault path or break-glass procedure instead.
---
> **SAMPLE** — written for a fictional company, *Example Co Pvt Ltd*, a 45-person SaaS business in Pune selling ExampleCloud. Replace everything in `{{double braces}}` and every Example Co detail with your own. Commands are illustrative and must be adapted to your own systems and tested before use.

# Operating Procedures (Runbook) Index

| | |
|---|---|
| Document ID | ISMS-DOC-36 |
| Version | {{1.6}} |
| Owner | {{SRE lead}} |
| Approved by | {{CTO}} on {{2026-10-05}} |
| Classification | Internal |
| Next review | {{2027-01-05}} (quarterly index review) |

## 1. Purpose

Operational work on ExampleCloud and Example Co's internal systems must be repeatable, safe to delegate and possible under stress by any trained on-call engineer — not only by the person who built the system. This index lists every documented operating procedure ("runbook"), who owns it, where it lives and when it was last reviewed and tested.

## 2. Scope

Operating procedures for: production and staging in OCI `example-prod` (ap-mumbai-1), DR and backups in AWS account `{{1111-2222-3333}}` (ap-south-1), CI/CD in GitHub `example-co`, identity in Google Workspace, alerting in PagerDuty, and company laptops under MDM. Product user documentation is out of scope.

## 3. Where runbooks live

| Location | Content | Controls |
|---|---|---|
| GitHub `example-co/ops`, folder `runbooks/` | All runbooks as Markdown, one file per runbook (`RB-nn-short-name.md`) | Branch protection; CODEOWNERS = owner + SRE lead; PR approval recorded; gitleaks check in CI |
| Offline bundle `s3://example-dr-runbooks/` (AWS ap-south-1) | Weekly encrypted export (age) of `runbooks/` | Decryptable by on-call engineers' keys; available if GitHub, Google SSO or OCI are down |
| PagerDuty service descriptions and alert annotations | Link to the relevant runbook | 95%+ of paging alerts carry a `runbook_url` |
| Confluence `ISMS / Operations` | This index (published copy) and links | Edit restricted to `isms-editors` |

## 4. Runbook standard

Every runbook uses the template in `runbooks/_TEMPLATE.md` with these sections: ID and title; owner, approver, criticality, last reviewed, last tested (and by whom); when to use and when not to; prerequisites and required permissions; numbered steps with exact commands and expected output; verification; rollback; escalation contacts; records to keep; version history.

| Criticality | Meaning | Review | Test |
|---|---|---|---|
| Critical | Recovery of production or customer data; security incident containment | Every 6 months | Executed by a non-author at least quarterly (restore) or yearly (failover game day) |
| High | Routine production changes; access provisioning/removal; secret rotation | Yearly | Executed in staging or observed during real use yearly |
| Medium | Internal tools and supporting tasks | Yearly | On real use |

A runbook must also be updated: after any postmortem action that touches it; when the system it operates changes (the change ticket lists affected runbooks); and when a test finds a deviation.

## 5. Index

| ID | Runbook | Owner | Criticality | Location | Last review | Last test (by) | Linked controls |
|---|---|---|---|---|---|---|---|
| RB-01 | Deploy and roll back ExampleCloud (GitHub Actions → OCI) | Head of Engineering | High | ops/runbooks/RB-01-deploy-rollback.md | {{2026-08-12}} | {{2026-11-20}} (on-call engineer) | A.8.32, A.8.31 |
| RB-02 | Emergency change and hotfix | Head of Engineering | High | ops/runbooks/RB-02-emergency-change.md | {{2026-08-12}} | {{2026-10-03}} (real use) | A.8.32 |
| RB-03 | Joiner access provisioning (Google, GitHub, OCI, PagerDuty, Jira) | SRE lead | High | ops/runbooks/RB-03-joiner-access.md | {{2026-08-10}} | {{2026-11-04}} (observed by HR manager) | A.5.16, A.5.18 |
| RB-04 | Leaver and role-change access removal | SRE lead | High | ops/runbooks/RB-04-leaver-access.md | {{2026-08-10}} | {{2026-11-28}} (real use) | A.5.18, A.6.5 |
| RB-05 | Break-glass access to production | CTO | Critical | ops/runbooks/RB-05-break-glass.md | {{2026-09-01}} | {{2026-09-14}} (SRE engineer) | A.8.2, A.5.15 |
| RB-06 | Daily backup verification and alert handling | SRE lead | High | ops/runbooks/RB-06-backup-verification.md | {{2026-07-28}} | Daily (automated) | A.8.13 |
| **RB-07** | **Production database point-in-time restore** (full sample in §7) | SRE lead | Critical | ops/runbooks/RB-07-db-restore.md | {{2026-10-02}} | {{2026-09-18}} (Head of Engineering) | A.8.13, A.5.29, A.5.30 |
| RB-08 | DR failover of ExampleCloud to AWS ap-south-1 | SRE lead | Critical | ops/runbooks/RB-08-dr-failover.md | {{2026-06-30}} | {{2026-07-24}} (game day, CTO + SRE) | A.5.30, A.8.14 |
| RB-09 | Autonomous Database capacity alarms — storage / CPU pressure and auto-scaling limits (`core-db`, `billing-db`) | SRE lead | High | ops/runbooks/RB-09-adb-capacity.md | {{2026-05-20}} | {{2026-08-11}} (real use, storage alarm) | A.8.6, A.8.14 |
| RB-10 | Secret and API key rotation (OCI, AWS, GitHub, third-party) | SRE lead | High | ops/runbooks/RB-10-secret-rotation.md | {{2026-04-15}} | {{2026-10-09}} (real use after INC-2026-007 follow-up) | A.5.17, A.8.24 |
| RB-11 | TLS certificate renewal and expiry alert | SRE lead | Medium | ops/runbooks/RB-11-tls-certs.md | {{2026-03-02}} | {{2026-09-30}} (real use) | A.8.24 |
| RB-12 | Single-tenant data fix (no full restore) | Head of Engineering | High | ops/runbooks/RB-12-tenant-data-fix.md | {{2026-06-01}} | {{2026-10-21}} (real use) | A.8.32 |
| RB-13 | OS patching of OCI VMs (monthly + emergency) | SRE lead | High | ops/runbooks/RB-13-patching.md | {{2026-07-01}} | {{2026-12-02}} (real use) | A.8.8 |
| RB-14 | New customer tenant onboarding | Support lead | Medium | ops/runbooks/RB-14-tenant-onboarding.md | {{2026-02-11}} | {{2026-11-12}} (real use) | A.5.14 |
| RB-15 | Customer exit — data export and tenant deletion with certificate | CTO | High | ops/runbooks/RB-15-tenant-deletion.md | {{2026-05-06}} | {{2026-08-29}} (real use, Retailer D) | A.8.10, A.5.34 |
| RB-16 | Security incident first response (on-call) | ISMS Manager | Critical | ops/runbooks/RB-16-incident-first-response.md | {{2026-06-02}} | {{2026-06-18}} (tabletop) | A.5.24, A.5.26 |
| RB-17 | CERT-In incident report submission | ISMS Manager | Critical | ops/runbooks/RB-17-certin-report.md | {{2026-06-02}} | {{2026-06-18}} (tabletop: draft at T+2 h 40 m) | A.5.24, A.5.5 |
| RB-18 | Evidence collection and preservation (hashing, chain of custody) | SRE lead | High | ops/runbooks/RB-18-evidence.md | {{2026-06-02}} | {{2026-11-03}} (INC-2026-037) | A.5.28 |
| RB-19 | Log retention verification (OCI, AWS, SaaS exports) | SRE lead | Medium | ops/runbooks/RB-19-log-retention-check.md | {{2026-07-01}} | {{2026-10-01}} (quarterly run) | A.8.15, A.5.33 |
| RB-20 | Lost or stolen laptop (MDM lock/wipe, access revoke) | SRE lead | High | ops/runbooks/RB-20-lost-device.md | {{2026-04-20}} | {{2026-09-07}} (real use, LT-029) | A.8.1, A.7.9 |
| RB-21 | Law-enforcement and government data requests | CEO | Medium | ops/runbooks/RB-21-legal-requests.md | {{2026-02-10}} | Not yet used (tabletop planned {{2027-Q1}}) | A.5.31, A.5.5 |
| RB-22 | Offline runbook bundle — build and access | SRE lead | High | ops/runbooks/RB-22-offline-bundle.md | {{2026-07-24}} | {{2026-07-24}} (game day: SSO disabled) | A.5.37 |

**Status at this review ({{2026-10-05}}):** 22 runbooks; 0 Critical overdue for review; 1 overdue for test (RB-21 — accepted, scheduled); 2 paging alerts without runbook link (ISMS-575).

## 6. Review and test log (last quarter)

| Date | Runbook | Activity | By | Result | Follow-up |
|---|---|---|---|---|---|
| {{2026-09-18}} | RB-07 | Part A point-in-time clone of `core-db` into isolated compartment, full verification pack | Head of Engineering | Pass — 3 h 05 m (RTO 8 h), data loss window 6 min (RPO 1 h) | Step 4 private-endpoint subnet and NSG names corrected → v3.2 |
| {{2026-09-14}} | RB-05 | Break-glass exercise | SRE engineer | Pass — access granted in 6 min, auto-revoked after 4 h, alert fired | None |
| {{2026-10-01}} | RB-19 | Quarterly retention check | SRE lead | Pass — all logs ≥ 180 d in Mumbai | None |
| {{2026-10-02}} | RB-07 | 6-monthly review | SRE lead, approved CTO | Part B (import of the nightly Data Pump DR copy from AWS S3) added; subnet/NSG names updated | PR #301 |

## 7. Sample runbook — RB-07 Production database point-in-time restore

> This is the full text of RB-07 as kept in `ops/runbooks/RB-07-db-restore.md`.

| | |
|---|---|
| Runbook ID | RB-07 |
| Version | {{3.2}} |
| Owner | {{SRE lead}} |
| Approver | {{CTO}} |
| Criticality | Critical |
| Last reviewed | {{2026-10-02}} |
| Last tested | {{2026-09-18}} by {{Head of Engineering}} (non-author) |
| Targets | In-region (Part A): RTO 8 h · RPO 1 h. From DR copy (Part B): RTO 24 h · RPO 24 h (Business Continuity Plan ISMS-DOC-33, service S2) |

### 7.1 When to use

- Data corruption or mass deletion in the production database `core-db` (application bug, failed migration, operator error, malicious action) — **Part A**, point-in-time recovery from the Autonomous Database automatic backups.
- Ransomware or compromise where the current contents of `core-db` cannot be trusted — **Part A** to a time before the attacker's first action.
- The automatic backups cannot be used (database terminated together with its backups, backups suspected tampered with, PITR window exceeded) while the Mumbai region is still available — **Part B**, import of the latest nightly Data Pump DR copy from AWS S3 into a new Autonomous Database.

**Do not use** for a fix affecting a single tenant or a few rows — use RB-12. For loss of the whole OCI ap-mumbai-1 region, use RB-08 (DR failover to AWS ap-south-1); RB-08 reuses the download, checksum and import steps of Part B against the DR database it builds.

### 7.2 Architecture reminder

- `core-db` is an **OCI Autonomous Transaction Processing** database (Autonomous Database Serverless, {{4}} ECPU base with compute auto-scaling, {{1}} TB storage with storage auto-scaling) in compartment `example-prod`, region ap-mumbai-1, with a private endpoint in subnet `adb-private-subnet` and NSG `nsg-core-db`.
- Automatic backups are managed by Oracle: retention **60 days**, which is the point-in-time recovery window. They cannot be deleted by operators while the database exists, but **terminating the database also deletes its automatic backups** — this is why the DR copy exists and why `core-db` has termination protection through an IAM deny on `AUTONOMOUS_DATABASE_DELETE` outside break-glass.
- DR copy: a nightly Data Pump export (`expdp`, 01:30 IST, encrypted with the export password from vault path `prod/core-db/dp-export`) is written to the AWS S3 bucket `example-prod-backups` (prefix `datapump/core-db/`, ap-south-1, account `{{1111-2222-3333}}`), with a SHA-256 checksum file per run. The bucket has Object Lock COMPLIANCE 35 days and is protected by the AWS Backup plan in `example-dr-vault` (Vault Lock).
- The application runs on OKE cluster `prod-oke`, namespace `examplecloud`, deployments `api` and `worker`. It connects with a wallet and the TNS alias `coredb_tp`. The wallet and connection string live in OCI Vault secret `core-db-conn` and are synced into the Kubernetes secret `core-db-wallet` by External Secrets Operator — so a restore is promoted by updating one secret and rolling the deployments, not by editing manifests.

### 7.3 Prerequisites and permissions

1. A SEV-1 or SEV-2 incident is declared in PagerDuty and an incident ticket exists (RB-16). The incident commander is not the person executing the restore.
2. **CTO approval** (or CEO if the CTO is unavailable) recorded in the incident channel — a restore replaces production data and defines the customer data-loss window.
3. Break-glass role `db-restore` activated via RB-05 (time-limited, 4 h). It grants: manage `autonomous-databases` in `example-prod` and `example-prod-restore`, read on `autonomous-database-backups`, update on Vault secret `core-db-conn`, `kubectl` rollout rights in namespace `examplecloud` on `prod-oke`, and (Part B) read on the S3 prefix through the `dr-restore` role in the AWS DR account.
4. The ADB admin password, wallet password and Data Pump export password are read from OCI Vault (`prod/core-db/*`) during break-glass — never copy them into the ticket or chat.
5. Decide the **target time** with the incident commander: the last known-good moment from application logs or the audit trail. Write it in the ticket in both IST and UTC (e.g. "2026-09-18 05:58:00 IST = 2026-09-18T00:28:00Z"); the OCI CLI takes UTC.
6. If the cause is a compromise, the security lead confirms the target time predates the attacker's first action and that credentials have been rotated (RB-10) — otherwise you may restore the attacker's access along with the data.
7. Open the timing sheet in the ticket: incident start, decision time, and a start/end column for every step below. Times are compared with RTO/RPO at the end.

### 7.4 Steps — Part A: in-region point-in-time recovery (default)

**Step 1 — Freeze writes (target: 10 min).** Put ExampleCloud in maintenance mode so no new writes reach the damaged database. Queued requests stay in the queue for replay.

```
gh workflow run maintenance.yml --repo example-co/examplecloud -f mode=on -f reason="INC-{{nnnn}} DB restore"
kubectl --context prod-oke -n examplecloud scale deploy/worker --replicas=0
```

Expected: status page shows "Maintenance"; API returns 503 with the maintenance body; no `worker` pods running. The Support lead posts the first customer update (template CUST-MAINT).

**Step 2 — Preserve the damaged database (target: 10 min, A.5.28).** Do not terminate or restore over anything yet. Tag `core-db` as held so nobody cleans it up, and record its state.

```
oci db autonomous-database update --autonomous-database-id "$CORE_DB_OCID" \
  --freeform-tags '{"incident":"INC-{{nnnn}}","hold":"true"}' --force
oci db autonomous-database get --autonomous-database-id "$CORE_DB_OCID" \
  --query 'data.{state:"lifecycle-state",lastBackup:"time-of-last-backup",retention:"backup-retention-period-in-days"}' \
  > INC-{{nnnn}}-core-db-state.json
```

Expected: tags applied; state `AVAILABLE`. If the incident may be malicious, also export the unified audit trail for the incident window and hash it (RB-18) before any restore. If you will use the **in-place** option in Step 4b, first make a full clone of the current, damaged state for investigation (`oci db autonomous-database create-from-clone --source-id "$CORE_DB_OCID" --clone-type FULL --db-name coredbev{{nnnn}} ...` into `example-prod-restore`) — an in-place restore destroys that evidence.

**Step 3 — Confirm a usable backup covers the target time (target: 10 min).** (Added after INC-2026-031.)

```
oci db autonomous-database-backup list --autonomous-database-id "$CORE_DB_OCID" --all \
  --query 'data[?"lifecycle-state"==`ACTIVE`].{name:"display-name",type:type,start:"time-started",end:"time-ended"}' \
  --output table
```

Expected: daily automatic backups (`INCREMENTAL`, weekly `FULL`) in state `ACTIVE`, the oldest within the 60-day window and at least one completed **before** the target time. If none covers the target time, or the list is empty, stop and go to Part B.

**Step 4a — Clone to the target time (preferred; target: 60–120 min for ~{{400}} GB).** A clone leaves `core-db` untouched, lets you verify before cutover, and keeps rollback trivial.

```
oci db autonomous-database create-from-backup-timestamp \
  --autonomous-database-id "$CORE_DB_OCID" \
  --timestamp "2026-09-18T00:28:00Z" \
  --clone-type FULL \
  --compartment-id "$PROD_COMPARTMENT_OCID" \
  --db-name coredbr{{nnnn}} --display-name "core-db-restore-INC-{{nnnn}}" \
  --compute-model ECPU --compute-count 8 --data-storage-size-in-tbs 1 \
  --subnet-id "$ADB_PRIVATE_SUBNET_OCID" --nsg-ids '["'"$NSG_CORE_DB_OCID"'"]' \
  --admin-password "$ADB_ADMIN_PW" \
  --freeform-tags '{"incident":"INC-{{nnnn}}"}' \
  --wait-for-state AVAILABLE --max-wait-seconds 14400
```

Expected: new database `core-db-restore-INC-{{nnnn}}` in state `AVAILABLE`, private endpoint in `adb-private-subnet`. The clone is created with 8 ECPU so verification and catch-up run fast; it is scaled back to the production base after go-live. Record the new OCID and the start/end time. If you prefer the latest possible point (e.g. the database was lost, not corrupted), use `--use-latest-available-backup-time-stamp true` instead of `--timestamp`.

**Step 4b — In-place restore (only when appropriate).** Use only when the whole database must go back, there is no need to compare old and new side by side, evidence has been preserved by the Step 2 clone, and the CTO has approved it explicitly in the incident channel (typical case: a failed migration in the last hour with nothing worth keeping after it).

```
oci db autonomous-database restore --autonomous-database-id "$CORE_DB_OCID" \
  --timestamp "2026-09-18T00:28:00Z" \
  --wait-for-state AVAILABLE --max-wait-seconds 14400
```

Expected: `core-db` goes to `RESTORE_IN_PROGRESS` and back to `AVAILABLE`; everything after the target time is gone. The wallet and connection string do not change: run Step 5 with `$CORE_DB_OCID` in place of `$RESTORE_DB_OCID` (alias `coredb_tp`), skip Step 6, then roll `api`/`worker` and continue with Step 7.

**Step 5 — Verify data (target: 30 min).** Download a wallet for the restored database and run the verification pack against it — not against production.

```
oci db autonomous-database generate-wallet --autonomous-database-id "$RESTORE_DB_OCID" \
  --password "$WALLET_PW" --file /secure/INC-{{nnnn}}/wallet.zip
export TNS_ADMIN=/secure/INC-{{nnnn}}/wallet && unzip -o -q /secure/INC-{{nnnn}}/wallet.zip -d "$TNS_ADMIN"
sql -S verify/"$VERIFY_PW"@coredbr{{nnnn}}_tp @ops/sql/verify_restore.sql > INC-{{nnnn}}-verify.txt
```

`ops/sql/verify_restore.sql` (excerpt):

```sql
-- 1. Restored up to, and not beyond, the target time
SELECT MAX(created_at) AS last_event FROM app.audit_events;
-- 2. Row counts vs the last nightly snapshot captured from production (one line per major table in the full script)
SELECT 'TENANTS' AS table_name,
       (SELECT COUNT(*) FROM app.tenants) AS restored_rows,
       (SELECT row_count FROM ops_metrics.table_counts
         WHERE table_name = 'TENANTS' AND snapshot_date = TRUNC(SYSDATE) - 1) AS snapshot_rows
FROM   dual;
-- 3. Canary written every 5 minutes by the integrity job
SELECT MAX(written_at) AS last_canary, COUNT(*) AS canaries_today
FROM   app.checksum_canary WHERE written_at >= TRUNC(SYSDATE);
-- 4. No invalid objects after recovery
SELECT owner, object_type, COUNT(*) FROM dba_objects
WHERE  status = 'INVALID' AND owner IN ('APP','OPS_METRICS') GROUP BY owner, object_type;
```

Expected:
- `last_event` in `audit_events` is just before the target time (e.g. 05:57 IST for a 05:58 target).
- Row counts per major table within ±1% of the last nightly snapshot, allowing for activity since.
- `last_canary` is the last 5-minute canary before the target time; no gaps earlier that day.
- No invalid objects in `APP` or `OPS_METRICS`.
- The incident commander's check query shows no rows from the damaging action.

If verification fails, choose a new target time and repeat Step 4a (terminate the failed clone only after recording why it failed).

**Step 6 — Switch the application to the restored database (target: 20 min).** Update the connection secret in OCI Vault with the new wallet and alias, force External Secrets Operator to resync, and roll the deployments. (Rewritten after INC-2026-031, where a stale wallet path cost ~2 h.)

```
base64 -w0 /secure/INC-{{nnnn}}/wallet.zip > /secure/INC-{{nnnn}}/wallet.b64
jq -n --arg w "$(cat /secure/INC-{{nnnn}}/wallet.b64)" --arg a coredbr{{nnnn}}_tp \
  '{wallet_zip_b64:$w, tns_alias:$a}' | base64 -w0 > /secure/INC-{{nnnn}}/secret.b64
oci vault secret update-base64 --secret-id "$CORE_DB_CONN_SECRET_OCID" \
  --secret-content-content "$(cat /secure/INC-{{nnnn}}/secret.b64)"
kubectl --context prod-oke -n examplecloud annotate externalsecret core-db-wallet \
  force-sync="$(date +%s)" --overwrite
kubectl --context prod-oke -n examplecloud rollout restart deploy/api
kubectl --context prod-oke -n examplecloud rollout status deploy/api --timeout=5m
kubectl --context prod-oke -n examplecloud scale deploy/worker --replicas=4
```

Expected: a new secret version in Vault (record its version number — it is the rollback point); `core-db-wallet` shows a fresh `refreshTime`; `api` pods roll out and `/healthz/db` returns `ok` with `db_name=COREDBR{{nnnn}}`. Shred `/secure/INC-{{nnnn}}` once the incident is closed.

**Step 7 — Smoke test and reopen (target: 20 min).**

```
gh workflow run smoke-prod.yml --repo example-co/examplecloud
gh workflow run maintenance.yml --repo example-co/examplecloud -f mode=off
```

Expected: smoke suite green (login, tenant list, create/read record, export). Queued requests replayed by `worker`. Status page back to operational. The Support lead posts the resolution update including the **data loss window** (time between target and incident), so customers know what to re-enter.

**Step 8 — Restore normal operation (same day).**
- Scale the restored database to the production base: `oci db autonomous-database update --autonomous-database-id "$RESTORE_DB_OCID" --compute-count 4 --is-auto-scaling-enabled true --is-auto-scaling-for-storage-enabled true --force`.
- Check its first automatic backup completes overnight (`oci db autonomous-database-backup list`, RB-06) and that the nightly Data Pump job now targets the new database (update the job's connection secret; confirm the next export lands in S3 with its checksum).
- Move the OCI Monitoring alarms (RB-09 storage/CPU alarms, availability alarm) to the new database OCID and update the asset inventory entry for `core-db`.
- Stop — do not terminate — the damaged database: `oci db autonomous-database stop --autonomous-database-id "$CORE_DB_OCID"`.

### 7.5 Steps — Part B: recovery from the nightly DR copy (RPO 24 h)

Use when Step 3 shows no usable automatic backup. Steps 1, 2 and 7 of Part A apply unchanged; Part B replaces Steps 3–6. RPO is the time of the last successful export (normally under 24 h).

**Step B1 — Find and fetch the latest good export (target: 30 min).**

```
aws s3 ls s3://example-prod-backups/datapump/core-db/ --profile dr --region ap-south-1 | tail -3
aws s3 cp s3://example-prod-backups/datapump/core-db/{{2026-09-17}}/ /restore/INC-{{nnnn}}/ \
  --recursive --profile dr --region ap-south-1
cd /restore/INC-{{nnnn}} && sha256sum -c core-db_{{2026-09-17}}.dmp.sha256
```

Expected: one folder per night; checksum `OK` for every dump piece. If the objects are missing or fail the checksum, restore the S3 recovery point from `example-dr-vault` with AWS Backup (BCP RP-02 commands) and repeat. Never import a dump that fails its checksum.

**Step B2 — Create an empty target database (target: 20 min).**

```
oci db autonomous-database create --compartment-id "$PROD_COMPARTMENT_OCID" \
  --db-name coredbx{{nnnn}} --display-name "core-db-dr-import-INC-{{nnnn}}" \
  --db-workload OLTP --compute-model ECPU --compute-count 8 --data-storage-size-in-tbs 1 \
  --subnet-id "$ADB_PRIVATE_SUBNET_OCID" --nsg-ids '["'"$NSG_CORE_DB_OCID"'"]' \
  --admin-password "$ADB_ADMIN_PW" --wait-for-state AVAILABLE
```

**Step B3 — Stage the dump in OCI Object Storage and import (target: 2–4 h for ~{{400}} GB).** Autonomous Database imports Data Pump files from Object Storage using a stored credential.

```
oci os object bulk-upload --bucket-name restore-staging --src-dir /restore/INC-{{nnnn}} \
  --prefix INC-{{nnnn}}/ --include 'core-db_*.dmp'
sql -S admin/"$ADB_ADMIN_PW"@coredbx{{nnnn}}_high <<'SQL'
BEGIN
  DBMS_CLOUD.CREATE_CREDENTIAL(credential_name => 'RESTORE_CRED',
    username => '{{oci-user@example.com}}', password => '{{auth-token-from-vault}}');
END;
/
SQL
impdp admin@coredbx{{nnnn}}_high credential=RESTORE_CRED \
  dumpfile=https://objectstorage.ap-mumbai-1.oraclecloud.com/n/{{namespace}}/b/restore-staging/o/INC-{{nnnn}}/core-db_%U.dmp \
  schemas=APP,OPS_METRICS parallel=8 encryption_pwd_prompt=yes \
  exclude=cluster,indextype,db_link logfile=DATA_PUMP_DIR:imp_core_INC-{{nnnn}}.log
```

Expected: import ends with `Job "ADMIN"."SYS_IMPORT_SCHEMA_01" successfully completed` or only known, documented warnings (list in `ops/runbooks/RB-07-known-impdp-warnings.md`). Copy the import log to the ticket (`DBMS_CLOUD.PUT_OBJECT` from `DATA_PUMP_DIR`).

**Step B4 — Verify, switch and reopen.** Run Part A Step 5 against `coredbx{{nnnn}}_tp`; `last_event` is now the export time, not the incident time — record the real data-loss window. Then Part A Steps 6, 7 and 8 with the new OCID. Delete the staged dump from `restore-staging` and revoke the auth token after go-live.

### 7.6 Rollback

- Part A clone or Part B import: the original `core-db` is untouched (stopped and tagged `hold=true`). To roll back, re-point the Vault secret `core-db-conn` to the previous secret version (`oci vault secret update-base64` with the saved content, or ask the SRE lead to promote the previous version), force-sync `core-db-wallet` and roll `api`/`worker` as in Step 6. Alternatively clone again to a different target time.
- Part A in-place restore: rollback is only possible from the evidence clone made in Step 2 or another restore to a different time — which is why 4b needs explicit CTO approval.
- Keep the damaged database stopped for at least **30 days** (BCP RP-01), access restricted. Do not terminate it without CTO approval and confirmation from the incident commander that no evidence or data is still needed (legal hold check, ISMS-DOC-13 §10) — terminating it also deletes its automatic backups.

### 7.7 Escalation

| Order | Contact | How |
|---|---|---|
| 1 | SRE lead (owner) | PagerDuty "SRE-primary" |
| 2 | CTO | PagerDuty "Engineering-leadership", phone in PagerDuty profile |
| 3 | Head of Engineering (backup executor, last tester) | PagerDuty |
| 4 | Oracle Cloud support (clone/restore stuck, backups missing) | Severity 1 service request from the OCI console, product "Autonomous Database" (CSI number in vault `prod/oci/support`) |
| 5 | AWS support (S3 / AWS Backup access for Part B) | Business support case, account `{{1111-2222-3333}}` |

### 7.8 Records to keep

- Incident ticket with: target time (IST and UTC) and who chose it, CTO approval (and the explicit approval if 4b was used), the timing sheet with start/end per step, verification output, data loss window, customer communications.
- OCIDs of the damaged database, the evidence clone (if any) and the restored database; the Vault secret version before and after the switch; evidence hashes (RB-18).
- RTO/RPO result: e.g. "decision 10:05 → service open 13:10 = 3 h 05 m vs RTO 8 h; data loss 6 min vs RPO 1 h".
- Postmortem within 5 business days with runbook improvement actions.
- Retention: incident records 5 years after closure (ISMS-REC-04).

### 7.9 RB-07 version history

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{3.2}} | {{2026-10-02}} | Part B added (import of the nightly Data Pump DR copy from AWS S3 when automatic backups are unusable); private-endpoint subnet and NSG names corrected after the 2026-09-18 test | CTO (PR #301) |
| {{3.1}} | {{2026-07-28}} | After INC-2026-031: Step 3 backup check added; Step 6 rewritten to switch the OCI Vault connection secret instead of a hand-copied wallet (postmortem PM-11) | CTO |
| {{3.0}} | {{2026-01-15}} | Moved from manual Data Pump export restore to Autonomous Database clone-from-timestamp (PITR); in-region RPO 1 h, RTO 8 h | CTO |

## 8. Version history of this index

| Version | Date | Change | Approved by |
|---|---|---|---|
| {{1.6}} | {{2026-10-05}} | Quarterly review; RB-22 added; RB-07 sample updated to v3.2 | CTO |
| {{1.5}} | {{2026-07-05}} | Test-by-non-author rule for Critical runbooks | CTO |
| {{1.0}} | {{2025-03-10}} | First issue | CTO |
