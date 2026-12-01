import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Activity, BarChart3, Check, Copy, Crosshair, Database, ExternalLink, FileCode2, Globe, Link2, Radar, ScanSearch, Server, ShieldAlert, Skull, Sparkles, Tags, X } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useDeferredValue, useState } from 'react'
import { useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { IOC, IOCStats } from '../api/types'
import type { Crumb, NavItem } from '../components/AttackKit'
import { Link } from 'react-router'
import { AboutCard, Empty, ErrorPanel, FilterSelect, Loading, MitreShell, Pager, ROW, StatCard, TD, Table, Toolbar } from '../components/AttackKit'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { fmtNumber, relativeTime } from '../lib/format'

// ThreatsPage is the IOC feed: malicious IPs, domains, URLs and file hashes
// from public threat-intel feeds (abuse.ch ThreatFox, Feodo Tracker), with
// malware family, threat type, confidence and freshness. Filters live in the
// URL (?type= &source= &malware= &threat= &q=) so a view can be shared.

export const TYPES: { key: string; label: string; plural: string; icon: LucideIcon; tone: Tone }[] = [
  { key: 'ip', label: 'IP', plural: 'IP addresses', icon: Server, tone: 'red' },
  { key: 'domain', label: 'Domain', plural: 'Domains', icon: Globe, tone: 'amber' },
  { key: 'url', label: 'URL', plural: 'URLs', icon: Link2, tone: 'violet' },
  { key: 'hash', label: 'Hash', plural: 'File hashes', icon: FileCode2, tone: 'cyan' },
]
export const typeMeta = (t: string) => TYPES.find((x) => x.key === t) ?? { key: t, label: t, plural: t, icon: Crosshair, tone: 'zinc' as Tone }

const THREAT_LABEL: Record<string, string> = {
  botnet_cc: 'Botnet C2',
  payload: 'Malware payload',
  payload_delivery: 'Payload delivery',
  cc_skimming: 'Card skimming',
}
export const threatLabel = (t: string) => THREAT_LABEL[t] ?? t.replace(/_/g, ' ')

export function ThreatsPage() {
  const [params, setParams] = useSearchParams()
  const type = params.get('type') ?? ''
  const source = params.get('source') ?? ''
  const malware = params.get('malware') ?? ''
  const threat = params.get('threat') ?? ''
  const q = params.get('q') ?? ''
  const query = useDeferredValue(q.trim())
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)

  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k)
    setParams(next, { replace: true })
    setPage(1)
  }

  const stats = useQuery({ queryKey: ['threat-stats'], queryFn: () => api.threatStats(), staleTime: 60_000 })
  const list = useQuery({
    queryKey: ['threats', type, source, malware, threat, query, page, size],
    queryFn: () => api.threats({ type, source, malware, threat_type: threat, q: query, limit: size, offset: (page - 1) * size }),
    placeholderData: keepPreviousData,
  })
  const s = stats.data
  const ins = s?.insights
  const filtered = !!(type || source || malware || threat || q)

  const nav = threatNav(type)

  return (
    <ThreatShell nav={nav}>
      {stats.isError ? <ErrorPanel error={stats.error} /> : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[1fr_1fr_1fr_1fr_1.6fr]">
            <StatCard icon={ShieldAlert} tone="rose" value={s ? fmtNumber(s.total) : '—'} label="Indicators" />
            <StatCard icon={Sparkles} tone="orange" value={ins ? fmtNumber(ins.new_7d) : '—'} label={ins ? `New this week · ${fmtNumber(ins.new_24h)} today` : 'New this week'} />
            <StatCard icon={Crosshair} tone="emerald" value={ins ? fmtNumber(ins.high_confidence) : '—'} label="High confidence (≥ 75%)" />
            <StatCard icon={Skull} tone="violet" value={ins ? fmtNumber(ins.malware.length) : '—'} label="Top malware families" />
            <AboutCard title="Weigh before you block" icon={ScanSearch}>One report doesn’t make a value malicious. Check confidence and recency{ins?.last_synced ? ` — feed synced ${relativeTime(ins.last_synced)}` : ''}.</AboutCard>
          </div>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
            <Panel icon={Activity} title="New indicators · last 30 days" action={ins && <span className="text-xs text-zinc-500 tabular-nums">{fmtNumber(ins.daily.reduce((n, d) => n + d.count, 0))} total</span>}>
              {ins ? <DailyBars days={ins.daily} /> : <Loading />}
            </Panel>
            <Panel icon={BarChart3} title="By type & source">
              {s ? <TypeMix s={s} active={type} onType={(t) => set({ type: t === type ? '' : t })} /> : <Loading />}
            </Panel>
          </div>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
            <Panel icon={Skull} title="Malware families" action={<span className="text-xs text-zinc-500">click to filter</span>} flush>
              {ins ? <Families rows={ins.malware} active={malware} onPick={(m) => set({ malware: m === malware ? '' : m })} /> : <div className="p-5"><Loading /></div>}
            </Panel>
            <Panel icon={Tags} title="Threat types" flush>
              {ins ? (
                <ul className="divide-y divide-zinc-800/70">
                  {ins.threat_types.map((t) => {
                    const on = threat === t.name
                    const pct = s?.total ? (t.count / s.total) * 100 : 0
                    return (
                      <li key={t.name}>
                        <button onClick={() => set({ threat: on ? '' : t.name })} className={`w-full px-5 py-3 text-left transition-colors ${on ? 'bg-rose-500/[0.08]' : 'hover:bg-zinc-800/40'}`}>
                          <div className="flex items-baseline justify-between gap-3">
                            <span className={`text-sm font-medium ${on ? 'text-rose-200' : 'text-zinc-200'}`}>{threatLabel(t.name)}</span>
                            <span className="text-sm text-zinc-400 tabular-nums">{fmtNumber(t.count)} <span className="text-xs text-zinc-600">{pct.toFixed(0)}%</span></span>
                          </div>
                          <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-zinc-800"><div className="h-full rounded-full bg-rose-500/80" style={{ width: `${Math.max(2, pct)}%` }} /></div>
                        </button>
                      </li>
                    )
                  })}
                </ul>
              ) : <div className="p-5"><Loading /></div>}
            </Panel>
          </div>
        </>
      )}

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        <div className="flex flex-wrap items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
          <Crosshair className="h-[18px] w-[18px] text-rose-400" />
          <h2 className="text-[15px] font-semibold text-zinc-100">Indicators</h2>
          {list.data && <span className="text-sm text-zinc-400"><span className="font-semibold text-zinc-200 tabular-nums">{fmtNumber(list.data.total)}</span>{filtered && ' matching'}</span>}
        </div>
        <div className="border-b border-zinc-800/70 p-4">
          <Toolbar query={q} onQuery={(v) => set({ q: v })} placeholder="Search an IP, domain, URL, hash or malware name…" onClear={() => setParams({}, { replace: true })} canClear={filtered}>
            <FilterSelect label="Type" value={type} onChange={(v) => set({ type: v })} options={TYPES.map((t) => ({ value: t.key, label: t.plural }))} />
            <FilterSelect label="Source" value={source} onChange={(v) => set({ source: v })} options={Object.keys(s?.by_source ?? {}).sort().map((x) => ({ value: x, label: x }))} />
            {malware && <FilterChip label="Malware" value={malware} onClear={() => set({ malware: '' })} />}
            {threat && <FilterChip label="Threat" value={threatLabel(threat)} onClear={() => set({ threat: '' })} />}
          </Toolbar>
        </div>
        {list.isPending ? <div className="p-5"><Loading /></div> : list.isError ? <div className="p-5"><ErrorPanel error={list.error} /></div> : list.data.items.length === 0 ? (
          <Empty>No indicators{filtered ? ' match these filters' : ' yet — the feed syncs hourly once an abuse.ch Auth-Key is configured'}.</Empty>
        ) : (
          <div className={list.isPlaceholderData ? 'opacity-60' : ''}>
            <IocTable items={list.data.items} onMalware={(m) => set({ malware: m })} />
            <Pager page={page} pages={Math.max(1, Math.ceil(list.data.total / size))} size={size} total={list.data.total} noun="indicators" setPage={(n) => { setPage(n); window.scrollTo({ top: 0 }) }} setSize={(n) => { setSize(n); setPage(1) }} />
          </div>
        )}
      </section>
    </ThreatShell>
  )
}

// ThreatShell is the banner frame for the threat-intel pages.
export function ThreatShell({ nav, crumbs, children }: { nav: NavItem[]; crumbs?: Crumb[]; children: React.ReactNode }) {
  return (
    <MitreShell
      brand="threat"
      art="radar"
      mark={<span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-rose-500/10 ring-1 ring-rose-500/30 sm:h-16 sm:w-16"><Radar className="h-8 w-8 text-rose-400" /></span>}
      title="Threat intelligence"
      subtitle="Indicators of compromise from public feeds — malicious IPs, domains, URLs and file hashes, with the malware behind them, how confident the feed is, and how fresh."
      url="https://threatfox.abuse.ch/"
      nav={nav}
      root={{ label: 'Threat intelligence', to: '/threats' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function threatNav(type: string): NavItem[] {
  return [
    { to: '/threats', label: 'All indicators', icon: Database, active: !type },
    ...TYPES.map((t) => ({ to: `/threats?type=${t.key}`, label: t.plural, icon: t.icon, active: type === t.key })),
  ]
}

export function Panel({ icon: Icon, title, action, flush, children }: { icon: LucideIcon; title: string; action?: React.ReactNode; flush?: boolean; children: React.ReactNode }) {
  return (
    <section className="min-w-0 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Icon className="h-[18px] w-[18px] shrink-0 text-rose-400" />
        <h2 className="min-w-0 flex-1 truncate text-[15px] font-semibold text-zinc-100">{title}</h2>
        {action}
      </div>
      <div className={flush ? '' : 'p-5'}>{children}</div>
    </section>
  )
}

function FilterChip({ label, value, onClear }: { label: string; value: string; onClear: () => void }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 py-1.5 pr-1.5 pl-3 text-sm text-rose-200">
      <span className="text-rose-300/60">{label}:</span>{value}
      <button onClick={onClear} aria-label={`Clear ${label}`} className="rounded p-0.5 hover:bg-rose-500/20"><X className="h-3.5 w-3.5" /></button>
    </span>
  )
}

// DailyBars: indicators first seen per day; hover shows the date and count.
function DailyBars({ days }: { days: { name: string; count: number }[] }) {
  const max = Math.max(1, ...days.map((d) => d.count))
  const [hover, setHover] = useState<number | null>(null)
  const h = hover !== null ? days[hover] : null
  return (
    <div>
      <div className="mb-2 h-5 text-xs text-zinc-400">
        {h ? <><span className="text-zinc-200">{new Date(h.name).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}</span> · <span className="font-semibold text-white tabular-nums">{fmtNumber(h.count)}</span> new</> : <span className="text-zinc-600">Hover a bar for the day’s count</span>}
      </div>
      <div className="flex h-40 items-end gap-[3px]" onMouseLeave={() => setHover(null)}>
        {days.map((d, i) => (
          <div key={d.name} className="flex h-full flex-1 items-end" onMouseEnter={() => setHover(i)}>
            <div className={`w-full rounded-t-[4px] transition-colors ${hover === i ? 'bg-rose-300' : d.count ? 'bg-rose-500/80' : 'bg-zinc-800'}`} style={{ height: d.count ? `${Math.max(4, (d.count / max) * 100)}%` : '2px' }} />
          </div>
        ))}
      </div>
      <div className="mt-2 flex justify-between text-[11px] text-zinc-600 tabular-nums">
        <span>{days[0] && new Date(days[0].name).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}</span>
        <span>today</span>
      </div>
    </div>
  )
}

function TypeMix({ s, active, onType }: { s: IOCStats; active: string; onType: (t: string) => void }) {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-2">
        {TYPES.map((t) => {
          const n = s.by_type[t.key] ?? 0
          const on = active === t.key
          const Icon = t.icon
          return (
            <button key={t.key} onClick={() => onType(t.key)} className={`flex items-center gap-3 rounded-xl border p-3 text-left transition-colors ${on ? `border-transparent ring-2 ${TONE[t.tone].tile}` : 'border-zinc-800 bg-zinc-950/40 hover:border-zinc-700'}`}>
              <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ring-1 ${TONE[t.tone].tile}`}><Icon className={`h-4 w-4 ${TONE[t.tone].text}`} /></span>
              <span className="min-w-0">
                <span className="block text-lg leading-tight font-bold text-white tabular-nums">{fmtNumber(n)}</span>
                <span className="block truncate text-xs text-zinc-500">{t.plural} · {s.total ? ((n / s.total) * 100).toFixed(0) : 0}%</span>
              </span>
            </button>
          )
        })}
      </div>
      <div>
        <div className="mb-1.5 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">Sources</div>
        <div className="flex flex-wrap gap-1.5">
          {Object.entries(s.by_source).sort((a, b) => b[1] - a[1]).map(([k, n]) => (
            <span key={k} className="inline-flex items-center gap-1.5 rounded-full bg-zinc-800/80 px-2.5 py-0.5 text-xs text-zinc-300 ring-1 ring-zinc-700">{k}<span className="text-zinc-500 tabular-nums">{fmtNumber(n)}</span></span>
          ))}
        </div>
      </div>
    </div>
  )
}

function Families({ rows, active, onPick }: { rows: IOCStats['insights']['malware']; active: string; onPick: (m: string) => void }) {
  if (rows.length === 0) return <Empty>No malware attribution yet.</Empty>
  const max = Math.max(...rows.map((r) => r.count))
  return (
    <ul className="divide-y divide-zinc-800/70">
      {rows.map((r) => {
        const on = active === r.name
        return (
          <li key={r.name}>
            <button onClick={() => onPick(r.name)} className={`grid w-full grid-cols-[minmax(0,11rem)_minmax(0,1fr)_3.5rem] items-center gap-4 px-5 py-2.5 text-left transition-colors ${on ? 'bg-rose-500/[0.08]' : 'hover:bg-zinc-800/40'}`}>
              <span className={`truncate text-sm font-medium ${on ? 'text-rose-200' : r.name.startsWith('Unknown') ? 'text-zinc-500' : 'text-zinc-200'}`}>{r.name}</span>
              <span className="flex h-2.5 gap-0.5 overflow-hidden rounded-full" style={{ width: `${Math.max(3, (r.count / max) * 100)}%` }}>
                {TYPES.filter((t) => r.by_type[t.key]).map((t) => (
                  <span key={t.key} className={`h-full ${TONE[t.tone].bar}`} style={{ flexGrow: r.by_type[t.key] }} title={`${t.plural}: ${r.by_type[t.key]}`} />
                ))}
              </span>
              <span className="text-right text-sm text-zinc-300 tabular-nums">{fmtNumber(r.count)}</span>
            </button>
          </li>
        )
      })}
      <li className="flex flex-wrap gap-3 px-5 py-2.5 text-[11px] text-zinc-500">
        {TYPES.map((t) => <span key={t.key} className="inline-flex items-center gap-1.5"><span className={`h-2 w-2 rounded-sm ${TONE[t.tone].bar}`} />{t.plural}</span>)}
      </li>
    </ul>
  )
}

function confTone(c: number) {
  return c >= 75 ? 'bg-emerald-500' : c >= 50 ? 'bg-amber-500' : 'bg-zinc-500'
}

function IocTable({ items, onMalware }: { items: IOC[]; onMalware: (m: string) => void }) {
  return (
    <Table columns={[{ label: 'Indicator' }, { label: 'Malware', className: 'hidden md:table-cell' }, { label: 'Threat', className: 'hidden lg:table-cell' }, { label: 'Confidence', className: 'hidden sm:table-cell w-36' }, { label: 'Source', className: 'hidden xl:table-cell' }, { label: 'Seen', className: 'text-right' }]}>
      {items.map((i) => {
        const t = typeMeta(i.type)
        const Icon = t.icon
        const seen = i.last_seen ?? i.first_seen
        return (
          <tr key={i.id} className={ROW}>
            <td className={`${TD} max-w-0 min-w-[14rem]`}>
              <div className="flex items-center gap-3">
                <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ring-1 ${TONE[t.tone].tile}`} title={t.label}><Icon className={`h-4 w-4 ${TONE[t.tone].text}`} /></span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <Link to={`/threats/${i.id}`} className="truncate font-mono text-[13px] text-zinc-100 hover:text-rose-200" title={i.value}>{i.value}</Link>
                    <CopyButton value={i.value} />
                    {i.reference && <a href={i.reference} target="_blank" rel="noreferrer" title="Open the feed’s report" className="shrink-0 text-zinc-500 hover:text-rose-300"><ExternalLink className="h-3.5 w-3.5" /></a>}
                  </div>
                  <div className="text-[11px] tracking-wide text-zinc-500 uppercase">{t.label}{i.malware && <span className="normal-case md:hidden"> · {i.malware}</span>}</div>
                </div>
              </div>
            </td>
            <td className={`${TD} hidden md:table-cell`}>
              {i.malware ? <button onClick={() => onMalware(i.malware!)} className={`rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${i.malware.startsWith('Unknown') ? TONE.zinc.pill : TONE.rose.pill} hover:brightness-125`}>{i.malware}</button> : <span className="text-zinc-600">—</span>}
            </td>
            <td className={`${TD} hidden text-xs text-zinc-400 lg:table-cell`}>{i.threat_type ? threatLabel(i.threat_type) : '—'}</td>
            <td className={`${TD} hidden sm:table-cell`}>
              {i.confidence ? (
                <div className="flex items-center gap-2">
                  <div className="h-1.5 w-16 overflow-hidden rounded-full bg-zinc-800"><div className={`h-full rounded-full ${confTone(i.confidence)}`} style={{ width: `${i.confidence}%` }} /></div>
                  <span className="text-xs text-zinc-300 tabular-nums">{i.confidence}%</span>
                </div>
              ) : <span className="text-zinc-600">—</span>}
            </td>
            <td className={`${TD} hidden text-xs text-zinc-400 xl:table-cell`}>{i.source}</td>
            <td className={`${TD} text-right text-xs whitespace-nowrap text-zinc-500 tabular-nums`} title={seen ?? undefined}>{seen ? relativeTime(seen) : '—'}</td>
          </tr>
        )
      })}
    </Table>
  )
}

export function CopyButton({ value }: { value: string }) {
  const [done, setDone] = useState(false)
  return (
    <button
      onClick={() => navigator.clipboard?.writeText(value).then(() => { setDone(true); setTimeout(() => setDone(false), 1200) }).catch(() => {})}
      title="Copy"
      aria-label="Copy indicator"
      className="shrink-0 text-zinc-600 hover:text-zinc-200"
    >
      {done ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
    </button>
  )
}
