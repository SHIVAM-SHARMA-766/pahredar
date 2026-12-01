import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, CheckCircle2, Clock, Database, ExternalLink, Loader2, PauseCircle, Play, RefreshCw, XCircle } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { SourceHealth, SyncRun } from '../api/types'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { useAuth } from '../lib/auth'
import { duration, fmtDateTime, fmtNumber, relativeTime } from '../lib/format'
import { ErrorPanel, Loading } from './AttackKit'

// Per-section data sources: each section (CVE, detection, threat intel,
// news & advisories, knowledge bases) shows the sources that feed it, with
// health against the schedule, the last 20 runs, what each source holds and
// a "Sync now" for admins. Backed by GET /api/v1/sync/sources.

export type SourceGroup = 'cve' | 'exploits' | 'detection' | 'threat' | 'feeds' | 'kb' | 'standards' | 'derived'

export const SOURCE_META: Record<string, { label: string; group: SourceGroup; blurb: string; unit: string; url?: string }> = {
  cvelist: { label: 'CVE List', group: 'cve', blurb: 'Every CVE record from the CVE Program (cvelistV5).', unit: 'CVE records', url: 'https://github.com/CVEProject/cvelistV5' },
  nvd: { label: 'NVD', group: 'cve', blurb: 'NIST NVD analysis: CVSS scores, CPEs, CWE classification.', unit: 'CVEs with NVD data', url: 'https://nvd.nist.gov/' },
  kev: { label: 'CISA KEV', group: 'cve', blurb: 'Known Exploited Vulnerabilities catalog.', unit: 'exploited CVEs', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
  epss: { label: 'EPSS', group: 'cve', blurb: 'FIRST exploit-probability scores, refreshed daily.', unit: 'scored CVEs', url: 'https://www.first.org/epss/' },
  euvd: { label: 'ENISA EUVD', group: 'cve', blurb: 'EU Vulnerability Database exploited list.', unit: 'exploited CVEs', url: 'https://euvd.enisa.europa.eu/' },
  vulncheck: { label: 'VulnCheck KEV', group: 'cve', blurb: 'VulnCheck’s wider exploited list (needs an API token).', unit: 'exploited CVEs', url: 'https://vulncheck.com/kev' },
  ghsa: { label: 'GitHub Advisories', group: 'cve', blurb: 'Reviewed open-source package advisories (GHSA).', unit: 'advisories', url: 'https://github.com/advisories' },
  debian: { label: 'Debian Security Tracker', group: 'cve', blurb: 'Per-release fix status for Debian packages.', unit: 'package statuses', url: 'https://security-tracker.debian.org/' },
  stats: { label: 'Vendor & product stats', group: 'derived', blurb: 'Rollups behind the vendor and product pages.', unit: 'vendors' },
  rederive: { label: 'Re-derive', group: 'derived', blurb: 'Recomputes derived CVE fields after model changes.', unit: '' },
  exploitdb: { label: 'Exploit-DB', group: 'exploits', blurb: 'Public exploits from Offensive Security’s archive.', unit: 'exploits', url: 'https://www.exploit-db.com/' },
  metasploit: { label: 'Metasploit', group: 'exploits', blurb: 'Framework modules, with check-capable ones flagged.', unit: 'modules', url: 'https://github.com/rapid7/metasploit-framework' },
  nuclei: { label: 'Nuclei templates', group: 'exploits', blurb: 'ProjectDiscovery detection templates.', unit: 'templates', url: 'https://github.com/projectdiscovery/nuclei-templates' },
  github: { label: 'GitHub PoCs', group: 'exploits', blurb: 'Proof-of-concept repositories (PoC-in-GitHub).', unit: 'PoCs', url: 'https://github.com/nomi-sec/PoC-in-GitHub' },
  trickest: { label: 'Trickest write-ups', group: 'exploits', blurb: 'Exploit references collected by trickest/cve.', unit: 'references', url: 'https://github.com/trickest/cve' },
  sigma: { label: 'Sigma', group: 'detection', blurb: 'Vendor-neutral SIEM rules from SigmaHQ.', unit: 'rules', url: 'https://github.com/SigmaHQ/sigma' },
  suricata: { label: 'Suricata (ET Open)', group: 'detection', blurb: 'Emerging Threats Open network rules.', unit: 'rules', url: 'https://rules.emergingthreats.net/' },
  snort: { label: 'Snort 3 community', group: 'detection', blurb: 'Cisco Talos community ruleset.', unit: 'rules', url: 'https://www.snort.org/' },
  nmap: { label: 'Nmap NSE', group: 'detection', blurb: 'Nmap scripts that check for specific CVEs.', unit: 'scripts', url: 'https://nmap.org/nsedoc/' },
  splunk: { label: 'Splunk ESCU', group: 'detection', blurb: 'Splunk security_content detections.', unit: 'detections', url: 'https://github.com/splunk/security_content' },
  elastic: { label: 'Elastic rules', group: 'detection', blurb: 'elastic/detection-rules.', unit: 'rules', url: 'https://github.com/elastic/detection-rules' },
  yara: { label: 'YARA (signature-base)', group: 'detection', blurb: 'Florian Roth’s signature-base rules.', unit: 'rules', url: 'https://github.com/Neo23x0/signature-base' },
  greenbone: { label: 'Greenbone feed', group: 'detection', blurb: 'Greenbone Community Feed vulnerability tests (weekly).', unit: 'tests', url: 'https://greenbone.github.io/docs/latest/' },
  ioc: { label: 'abuse.ch feeds', group: 'threat', blurb: 'ThreatFox, Feodo Tracker, URLhaus and MalwareBazaar indicators.', unit: 'indicators', url: 'https://abuse.ch/' },
  feeds: { label: 'News & advisory feeds', group: 'feeds', blurb: 'Security news, research, vendor PSIRT and government feeds, tagged and mapped.', unit: 'articles' },
  attack: { label: 'ATT&CK ↔ CVE (CTID)', group: 'kb', blurb: 'CTID’s mapping of KEV CVEs to ATT&CK techniques.', unit: 'mappings', url: 'https://center-for-threat-informed-defense.github.io/mappings-explorer/' },
  attack_matrix: { label: 'ATT&CK Enterprise', group: 'kb', blurb: 'Tactics, techniques, groups, software, mitigations.', unit: 'techniques', url: 'https://attack.mitre.org/' },
  attack_domains: { label: 'ATT&CK ICS & Mobile', group: 'kb', blurb: 'The ICS and Mobile ATT&CK knowledge bases.', unit: 'techniques', url: 'https://attack.mitre.org/' },
  capec: { label: 'CAPEC', group: 'kb', blurb: 'MITRE attack-pattern catalogue.', unit: 'patterns', url: 'https://capec.mitre.org/' },
  cwe: { label: 'CWE', group: 'kb', blurb: 'MITRE weakness dictionary.', unit: 'weaknesses', url: 'https://cwe.mitre.org/' },
  d3fend: { label: 'D3FEND', group: 'kb', blurb: 'MITRE defensive countermeasures.', unit: 'countermeasures', url: 'https://d3fend.mitre.org/' },
  d3fend_map: { label: 'D3FEND ↔ ATT&CK', group: 'kb', blurb: 'Which countermeasures answer which techniques.', unit: 'mappings', url: 'https://d3fend.mitre.org/' },
  car: { label: 'CAR', group: 'kb', blurb: 'MITRE Cyber Analytics Repository.', unit: 'analytics', url: 'https://car.mitre.org/' },
  controls: { label: '800-53 ↔ ATT&CK', group: 'standards', blurb: 'CTID mapping of NIST 800-53 controls to techniques.', unit: 'mappings', url: 'https://center-for-threat-informed-defense.github.io/mappings-explorer/' },
  frameworks: { label: 'Security frameworks', group: 'standards', blurb: 'NIST 800-53, 800-171, SSDF, CPG and the summaries.', unit: 'controls' },
  csf: { label: 'NIST CSF 2.0', group: 'standards', blurb: 'Cybersecurity Framework functions and outcomes.', unit: 'elements', url: 'https://www.nist.gov/cyberframework' },
  opencre: { label: 'OpenCRE', group: 'standards', blurb: 'Cross-standard topic map.', unit: 'topics', url: 'https://www.opencre.org/' },
  asvs: { label: 'OWASP ASVS', group: 'standards', blurb: 'Application Security Verification Standard.', unit: 'requirements', url: 'https://owasp.org/www-project-application-security-verification-standard/' },
  masvs: { label: 'OWASP MASVS', group: 'standards', blurb: 'Mobile Application Security Verification Standard.', unit: 'controls', url: 'https://mas.owasp.org/' },
  wstg: { label: 'OWASP WSTG', group: 'standards', blurb: 'Web Security Testing Guide.', unit: 'tests', url: 'https://owasp.org/www-project-web-security-testing-guide/' },
}

export const GROUP_LABEL: Record<SourceGroup, string> = {
  cve: 'Vulnerability records', exploits: 'Exploits & PoCs', detection: 'Detection rules', threat: 'Threat intelligence',
  feeds: 'News & advisory feeds', kb: 'Knowledge bases', standards: 'Standards & mappings', derived: 'Derived data',
}

export type Health = 'healthy' | 'running' | 'stale' | 'failing' | 'never' | 'manual'

// health judges a source by its last run and how long since it last
// succeeded, measured against its schedule.
export function health(s: SourceHealth): Health {
  const last = s.runs[0]
  if (last?.status === 'running') return 'running'
  if (last?.status === 'failed') return 'failing'
  if (!s.last_success_at) return s.interval_seconds ? 'never' : 'manual'
  if (s.interval_seconds) {
    const age = (Date.now() - new Date(s.last_success_at).getTime()) / 1000
    if (age > s.interval_seconds * 2.5 + 3600) return 'stale'
  }
  return s.interval_seconds ? 'healthy' : 'manual'
}

const HEALTH: Record<Health, { label: string; tone: Tone; icon: LucideIcon }> = {
  healthy: { label: 'Healthy', tone: 'emerald', icon: CheckCircle2 },
  running: { label: 'Running', tone: 'sky', icon: Loader2 },
  stale: { label: 'Stale', tone: 'amber', icon: Clock },
  failing: { label: 'Failing', tone: 'red', icon: XCircle },
  never: { label: 'Not run yet', tone: 'zinc', icon: PauseCircle },
  manual: { label: 'Manual', tone: 'zinc', icon: PauseCircle },
}

export function useSources() {
  return useQuery({ queryKey: ['sync-sources'], queryFn: api.syncSources, refetchInterval: 30_000 })
}

function every(sec: number) {
  if (!sec) return 'not scheduled'
  if (sec % 86400 === 0) return sec === 86400 ? 'daily' : `every ${sec / 86400} days`
  if (sec % 3600 === 0) return sec === 3600 ? 'hourly' : `every ${sec / 3600} h`
  return `every ${Math.round(sec / 60)} min`
}

// SourcesPanel: the sources of some groups, as cards.
export function SourcesPanel({ groups, title = 'Data sources', intro }: { groups: SourceGroup[]; title?: string; intro?: string }) {
  const q = useSources()
  if (q.isPending) return <Loading />
  if (q.isError) return <ErrorPanel error={q.error} />
  const all = q.data.sources.filter((s) => groups.includes(SOURCE_META[s.source]?.group))
  const counts = all.reduce<Record<Health, number>>((m, s) => { const h = health(s); m[h] = (m[h] ?? 0) + 1; return m }, {} as Record<Health, number>)
  return (
    <div className="space-y-5">
      <section className="flex flex-wrap items-center gap-4 rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-4">
        <Database className="h-5 w-5 text-sky-400" />
        <div className="min-w-0 flex-1">
          <h2 className="text-[15px] font-semibold text-zinc-100">{title}</h2>
          <p className="text-xs text-zinc-500">{intro ?? 'Where this section’s data comes from, how fresh each source is against its schedule, and its last 20 runs.'}{!q.data.scheduler_enabled && ' The scheduler is off (SYNC_ENABLED=false); run syncs with the CLI.'}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {(['healthy', 'running', 'stale', 'failing', 'never'] as Health[]).filter((h) => counts[h]).map((h) => {
            const m = HEALTH[h]
            return <span key={h} className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ring-1 ring-inset ${TONE[m.tone].pill}`}><m.icon className="h-3.5 w-3.5" />{counts[h]} {m.label.toLowerCase()}</span>
          })}
        </div>
      </section>
      {groups.map((g) => {
        const list = all.filter((s) => SOURCE_META[s.source]?.group === g)
        if (!list.length) return null
        return (
          <div key={g}>
            {groups.length > 1 && <h3 className="mb-2.5 text-[11px] font-semibold tracking-[0.16em] text-zinc-500 uppercase">{GROUP_LABEL[g]}</h3>}
            <div className="grid gap-3 lg:grid-cols-2 2xl:grid-cols-3">{list.map((s) => <SourceCard key={s.source} s={s} />)}</div>
          </div>
        )
      })}
    </div>
  )
}

function SourceCard({ s }: { s: SourceHealth }) {
  const meta = SOURCE_META[s.source] ?? { label: s.source, group: 'derived' as SourceGroup, blurb: '', unit: '' }
  const h = health(s)
  const hm = HEALTH[h]
  const { can } = useAuth()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const trigger = useMutation({
    mutationFn: () => api.triggerSync(s.source),
    onSettled: () => setTimeout(() => qc.invalidateQueries({ queryKey: ['sync-sources'] }), 1500),
  })
  const done = s.runs.filter((r) => r.status !== 'running')
  const ok = done.filter((r) => r.status === 'success').length
  const rate = done.length ? Math.round((ok / done.length) * 100) : null
  const avg = done.length ? done.reduce((n, r) => n + (r.finished_at ? new Date(r.finished_at).getTime() - new Date(r.started_at).getTime() : 0), 0) / done.length / 1000 : 0
  const last = s.runs[0]
  const next = s.last_success_at && s.interval_seconds ? new Date(new Date(s.last_success_at).getTime() + s.interval_seconds * 1000) : null
  return (
    <article className={`flex flex-col overflow-hidden rounded-xl border bg-zinc-900/40 ${h === 'failing' ? 'border-red-500/40' : h === 'stale' ? 'border-amber-500/30' : 'border-zinc-800'}`}>
      <div className="flex items-start gap-3 px-4 pt-4">
        <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ring-1 ${TONE[hm.tone].tile}`}><hm.icon className={`h-4 w-4 ${TONE[hm.tone].text} ${h === 'running' ? 'animate-spin' : ''}`} /></span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h4 className="text-sm font-semibold text-zinc-100">{meta.label}</h4>
            <span className={`rounded-full px-2 py-px text-[11px] font-medium ring-1 ring-inset ${TONE[hm.tone].pill}`}>{hm.label}</span>
            {meta.url && <a href={meta.url} target="_blank" rel="noreferrer" title="Upstream source" className="text-zinc-600 hover:text-zinc-300"><ExternalLink className="h-3.5 w-3.5" /></a>}
          </div>
          <p className="mt-0.5 line-clamp-2 text-xs text-zinc-500">{meta.blurb}</p>
        </div>
        {can('admin') && (
          <button onClick={() => trigger.mutate()} disabled={trigger.isPending || h === 'running'} title="Run this source now"
            className="inline-flex shrink-0 items-center gap-1 rounded-lg px-2 py-1 text-xs text-sky-300 ring-1 ring-sky-500/30 hover:bg-sky-500/10 disabled:opacity-40">
            {trigger.isSuccess ? <RefreshCw className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}{trigger.isSuccess ? 'Queued' : 'Sync now'}
          </button>
        )}
      </div>

      <dl className="mt-3 grid grid-cols-3 gap-px border-y border-zinc-800/70 bg-zinc-800/60 text-center">
        <Stat label={meta.unit || 'records'} value={s.records != null ? fmtNumber(s.records) : '—'} />
        <Stat label="last success" value={s.last_success_at ? relativeTime(s.last_success_at) : 'never'} title={s.last_success_at ? fmtDateTime(s.last_success_at) : undefined} />
        <Stat label={every(s.interval_seconds)} value={next ? (next.getTime() < Date.now() ? 'due' : relativeIn(next)) : '—'} title={next ? `Next run around ${fmtDateTime(next.toISOString())}` : undefined} />
      </dl>

      <div className="flex items-end gap-3 px-4 pt-3">
        <RunBars runs={s.runs} />
        <div className="shrink-0 text-right text-[11px] text-zinc-500">
          {rate != null && <div><span className={`font-semibold ${rate === 100 ? 'text-emerald-300' : rate >= 80 ? 'text-amber-300' : 'text-red-300'}`}>{rate}%</span> ok</div>}
          {done.length > 0 && <div>avg {avg < 60 ? `${Math.round(avg)}s` : `${Math.round(avg / 60)}m`}</div>}
        </div>
      </div>

      <div className="mt-auto px-4 pt-2 pb-3">
        {last ? (
          <button onClick={() => setOpen(!open)} className="w-full text-left text-[11px] text-zinc-500 hover:text-zinc-300">
            Last run {relativeTime(last.started_at)} · {last.status}{last.finished_at && ` in ${duration(last.started_at, last.finished_at)}`} · +{fmtNumber(last.inserted)} ~{fmtNumber(last.updated)}{last.deleted ? ` −${fmtNumber(last.deleted)}` : ''} {open ? '▴' : '▾'}
          </button>
        ) : <span className="text-[11px] text-zinc-600">No runs recorded.</span>}
        {last?.error && <p className="mt-1.5 flex gap-1.5 rounded-md bg-red-500/[0.07] px-2 py-1.5 text-[11px] break-words text-red-200 ring-1 ring-red-500/20"><AlertTriangle className="mt-px h-3 w-3 shrink-0" />{last.error}</p>}
        {open && s.runs.length > 0 && (
          <ul className="mt-2 max-h-48 space-y-0.5 overflow-y-auto text-[11px]">
            {s.runs.map((r) => (
              <li key={r.id} className="flex items-center gap-2 text-zinc-500">
                <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${r.status === 'success' ? 'bg-emerald-400' : r.status === 'failed' ? 'bg-red-400' : 'bg-sky-400'}`} />
                <span className="w-32 shrink-0 tabular-nums">{fmtDateTime(r.started_at)}</span>
                <span className="w-14 shrink-0">{r.kind === 'bootstrap' ? 'full' : 'update'}</span>
                <span className="shrink-0 tabular-nums">{r.finished_at ? duration(r.started_at, r.finished_at) : '…'}</span>
                <span className="ml-auto tabular-nums">+{fmtNumber(r.inserted)} ~{fmtNumber(r.updated)}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </article>
  )
}

function Stat({ label, value, title }: { label: string; value: string; title?: string }) {
  return (
    <div className="bg-zinc-950/60 px-2 py-2" title={title}>
      <div className="truncate text-sm font-semibold text-zinc-100 tabular-nums">{value}</div>
      <div className="truncate text-[10px] text-zinc-500">{label}</div>
    </div>
  )
}

function relativeIn(d: Date) {
  const s = Math.round((d.getTime() - Date.now()) / 1000)
  if (s < 3600) return `in ${Math.max(1, Math.round(s / 60))} min`
  if (s < 86400) return `in ${Math.round(s / 3600)} h`
  return `in ${Math.round(s / 86400)} d`
}

// RunBars: the last runs oldest → newest; height is how much changed,
// colour is the outcome.
function RunBars({ runs }: { runs: SyncRun[] }) {
  const list = [...runs].reverse()
  const changes = list.map((r) => r.inserted + r.updated + r.deleted)
  const max = Math.max(1, ...changes)
  return (
    <div className="flex h-10 min-w-0 flex-1 items-end gap-[3px]" aria-label="Recent runs">
      {list.length === 0 && <span className="text-[11px] text-zinc-600">no history</span>}
      {list.map((r, i) => (
        <span key={r.id} title={`${fmtDateTime(r.started_at)} · ${r.status} · +${r.inserted} ~${r.updated}`}
          className={`w-full max-w-3 rounded-sm ${r.status === 'success' ? 'bg-emerald-500/70' : r.status === 'failed' ? 'bg-red-500/80' : 'bg-sky-400/80'}`}
          style={{ height: r.status === 'failed' ? '100%' : `${Math.max(12, Math.sqrt(changes[i] / max) * 100)}%` }} />
      ))}
    </div>
  )
}

// HealthSummary: one line per group with counts, linking to its sources view.
export function HealthSummary() {
  const q = useSources()
  if (!q.data) return null
  const groups: [string, SourceGroup[], string][] = [
    ['CVE & exploits', ['cve', 'exploits', 'derived'], '/cves/sources'],
    ['Detection', ['detection'], '/cves/sources#detection'],
    ['Threat intel', ['threat'], '/threats/sources'],
    ['News & advisories', ['feeds'], '/news/sources'],
    ['Library & standards', ['kb', 'standards'], '/kb/sources'],
  ]
  return (
    <ul className="divide-y divide-zinc-800/70">
      {groups.map(([label, gs, to]) => {
        const list = q.data.sources.filter((s) => gs.includes(SOURCE_META[s.source]?.group))
        const failing = list.filter((s) => health(s) === 'failing').length
        const stale = list.filter((s) => health(s) === 'stale').length
        return (
          <li key={label}>
            <Link to={to} className="flex items-center gap-3 px-5 py-2.5 hover:bg-zinc-800/30">
              <span className={`h-2 w-2 shrink-0 rounded-full ${failing ? 'bg-red-400' : stale ? 'bg-amber-400' : 'bg-emerald-400'}`} />
              <span className="flex-1 text-sm text-zinc-200">{label}</span>
              <span className="text-xs text-zinc-500">{list.length} sources{failing ? ` · ${failing} failing` : ''}{stale ? ` · ${stale} stale` : ''}</span>
            </Link>
          </li>
        )
      })}
    </ul>
  )
}
