import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { ArrowRight, Building2, ExternalLink, Landmark, Layers, PackageOpen, Search, ShieldCheck } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { useDeferredValue, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { Advisory, CveBadge, FacetCount, NewsArticle, Severity } from '../api/types'
import { Empty, ErrorPanel, Loading, Pager } from '../components/AttackKit'
import { EntityChips, RangeTabs } from '../components/NewsKit'
import { SeverityBadge } from '../components/ui'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { fmtNumber, relativeTime, vendorPath } from '../lib/format'
import { useOrigin } from '../lib/origin'

// AdvisoriesPage (/advisories) is an "advisory desk", deliberately unlike
// the knowledge-base pages: a compact header with the numbers inline, a
// segmented switch between vendor, government and open-source bulletins,
// and a day-by-day timeline where each bulletin shows the time it landed,
// who published it, how severe its worst CVE is, and what it maps to in
// Pahredar (CVEs, vendors, actors, techniques, indicators).

const PAGE_SIZE = 40
const COUNTRY: Record<string, string> = {
  cisa: 'US', 'cisa-ics': 'US', certcc: 'US', 'cert-in': 'IN', jvn: 'JP', cccs: 'CA', 'cert-eu': 'EU', 'cert-fr': 'FR', 'cert-fr-alerts': 'FR',
  'ncsc-nl': 'NL', 'cert-pl': 'PL', hkcert: 'HK', 'bsi-cert-bund': 'DE', 'ncsc-uk': 'GB', 'cert-br': 'BR',
}
const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }

type View = 'all' | 'vendor' | 'government' | 'oss'
const VIEWS: { key: View; label: string; icon: LucideIcon }[] = [
  { key: 'all', label: 'All', icon: Layers },
  { key: 'vendor', label: 'Vendors', icon: Building2 },
  { key: 'government', label: 'Governments', icon: Landmark },
  { key: 'oss', label: 'Open source', icon: PackageOpen },
]

// AdvisoryShell: the desk header (title, the numbers, the view switch).
export function AdvisoryShell({ view, crumbs, stats, children }: { view?: View; crumbs?: { label: string; to?: string }[]; stats?: ReactNode; children: ReactNode }) {
  return (
    <div className="space-y-5">
      <header className="rounded-2xl border border-teal-500/20 bg-[radial-gradient(ellipse_at_top_left,rgba(20,184,166,0.12),transparent_60%)] px-6 py-5">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-[11px] font-semibold tracking-[0.2em] text-teal-300/80 uppercase"><ShieldCheck className="h-3.5 w-3.5" />Advisory desk</div>
            <h1 className="mt-1 text-2xl font-bold tracking-tight text-white">{crumbs?.length ? <Link to="/advisories" className="hover:text-teal-100">Security advisories</Link> : 'Security advisories'}</h1>
            {crumbs?.map((c) => <div key={c.label} className="mt-0.5 max-w-xl truncate text-sm text-zinc-400">{c.label}</div>)}
          </div>
          {stats && <div className="flex flex-wrap items-stretch divide-x divide-zinc-800">{stats}</div>}
          {view && (
            <div className="ml-auto inline-flex rounded-xl bg-zinc-950/60 p-1 ring-1 ring-zinc-800" role="tablist">
              {VIEWS.map((v) => (
                <Link key={v.key} to={v.key === 'all' ? '/advisories' : `/advisories?view=${v.key}`} role="tab" aria-selected={view === v.key}
                  className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm transition-colors ${view === v.key ? 'bg-teal-500/15 font-medium text-teal-100 ring-1 ring-teal-400/40' : 'text-zinc-400 hover:text-zinc-200'}`}>
                  <v.icon className="h-4 w-4" />{v.label}
                </Link>
              ))}
            </div>
          )}
        </div>
      </header>
      {children}
    </div>
  )
}

function Stat({ value, label, tone = 'text-white', onClick, active }: { value?: number; label: string; tone?: string; onClick?: () => void; active?: boolean }) {
  const body = <><div className={`text-2xl font-bold tabular-nums ${tone}`}>{value === undefined ? '—' : fmtNumber(value)}</div><div className="text-[11px] text-zinc-500">{label}</div></>
  const cls = `px-5 first:pl-0 text-left ${active ? 'underline decoration-teal-400 decoration-2 underline-offset-8' : ''}`
  return onClick ? <button onClick={onClick} className={`${cls} hover:opacity-80`}>{body}</button> : <div className={cls}>{body}</div>
}

export function AdvisoriesPage() {
  const [params] = useSearchParams()
  useOrigin('Advisories')
  const view = (['vendor', 'government', 'oss'].includes(params.get('view') ?? '') ? params.get('view') : 'all') as View
  return view === 'oss' ? <AdvisoryShell view="oss"><OssAdvisories /></AdvisoryShell> : <Bulletins view={view} />
}

function Bulletins({ view }: { view: View }) {
  const [params, setParams] = useSearchParams()
  const kind = view === 'all' ? 'advisories' : view
  const q = params.get('q') ?? ''
  const feed = params.get('feed') ?? ''
  const vendor = params.get('vendor') ?? ''
  const actor = params.get('actor') ?? ''
  const has = (params.get('has') ?? '') as '' | 'iocs' | 'cves' | 'kev'
  const days = params.has('days') ? Number(params.get('days')) : 30
  const page = Math.max(1, Number(params.get('page')) || 1)
  const deferredQ = useDeferredValue(q.trim())
  const filtered = !!(q || feed || vendor || actor || has)

  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k)
    if (!('page' in changes)) next.delete('page')
    setParams(next, { replace: true })
  }
  const toggle = (k: string, v: string) => set({ [k]: params.get(k) === v ? '' : v })

  const facets = useQuery({ queryKey: ['news-facets', kind, days], queryFn: () => api.newsFacets(kind, days || 3650), staleTime: 5 * 60_000 })
  const list = useQuery({
    queryKey: ['news', kind, feed, deferredQ, days, has, vendor, actor, page],
    queryFn: () => api.news({ kind: kind as 'vendor', feed: feed || undefined, q: deferredQ, days, has, vendor, actor, sort: 'newest', page, limit: PAGE_SIZE }),
    placeholderData: keepPreviousData,
  })
  const f = facets.data
  const vendorFeeds = (f?.feeds ?? []).filter((x) => x.kind === 'vendor')
  const govFeeds = (f?.feeds ?? []).filter((x) => x.kind === 'government')

  // Group the page's bulletins by the day they were published.
  const groups: { day: string; items: NewsArticle[] }[] = []
  for (const a of list.data?.items ?? []) {
    const d = a.published.slice(0, 10)
    const g = groups[groups.length - 1]
    if (g && g.day === d) g.items.push(a)
    else groups.push({ day: d, items: [a] })
  }

  return (
    <AdvisoryShell view={view} stats={<>
      <Stat value={f?.total} label={`bulletins · ${days ? `${days}d` : 'all'}`} />
      <Stat value={f?.with_cves} label="name a CVE" onClick={() => toggle('has', 'cves')} active={has === 'cves'} />
      <Stat value={f?.with_kev} label="exploited CVE" tone="text-red-300" onClick={() => toggle('has', 'kev')} active={has === 'kev'} />
      <Stat value={f?.with_iocs} label="carry IOCs" tone="text-emerald-300" onClick={() => toggle('has', 'iocs')} active={has === 'iocs'} />
    </>}>
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-4 py-2.5">
            <label className="relative min-w-[14rem] flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-0 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input value={q} onChange={(e) => set({ q: e.target.value })} placeholder="Search bulletins…" className="w-full border-0 bg-transparent py-1 pl-6 text-sm text-zinc-100 placeholder:text-zinc-600 focus:outline-none" />
            </label>
            <RangeTabs tone="teal" value={days} options={[[7, '7d'], [30, '30d'], [60, '60d'], [0, 'All']]} onChange={(v) => set({ days: v === 30 ? '' : String(v) })} />
            {vendor && <Chip label="Vendor" value={f?.vendors.find((v) => v.id === vendor)?.name ?? vendor} onClear={() => set({ vendor: '' })} />}
            {actor && <Chip label="Actor" value={f?.actors.find((a) => a.id === actor)?.name ?? actor} onClear={() => set({ actor: '' })} />}
            {feed && <Chip label="Publisher" value={f?.feeds.find((x) => x.id === feed)?.name ?? feed} onClear={() => set({ feed: '' })} />}
            {filtered && <button onClick={() => setParams(view === 'all' ? {} : { view }, { replace: true })} className="text-xs text-zinc-500 hover:text-zinc-200">clear</button>}
          </div>

          {list.isPending ? <div className="py-6"><Loading /></div> : list.isError ? <ErrorPanel error={list.error} /> : groups.length === 0 ? <Empty>No bulletins match.</Empty> : (
            <div className={list.isPlaceholderData ? 'opacity-60' : ''}>
              {groups.map((g) => (
                <section key={g.day} className="mt-5">
                  <h2 className="sticky top-0 z-10 -mx-1 flex items-baseline gap-3 bg-zinc-950/90 px-1 py-2 backdrop-blur">
                    <span className="text-sm font-semibold text-zinc-100">{dayLabel(g.day)}</span>
                    <span className="text-xs text-zinc-500">{g.items.length} bulletin{g.items.length === 1 ? '' : 's'}</span>
                    <span className="h-px flex-1 self-center bg-zinc-800" />
                  </h2>
                  <ol className="relative ml-[3.25rem] border-l border-zinc-800">
                    {g.items.map((a) => <Entry key={a.id} a={a} badges={list.data!.cves} />)}
                  </ol>
                </section>
              ))}
              <div className="mt-5 overflow-hidden rounded-lg border border-zinc-800">
                <Pager page={page} pages={Math.max(1, Math.ceil(list.data!.total / PAGE_SIZE))} size={PAGE_SIZE} total={list.data!.total} noun="bulletins" setPage={(n) => { set({ page: n > 1 ? String(n) : '' }); window.scrollTo({ top: 0 }) }} setSize={() => {}} />
              </div>
            </div>
          )}
        </div>

        <aside className="min-w-0 space-y-6">
          {view !== 'government' && vendorFeeds.length > 0 && <Publishers icon={Building2} title="Vendor PSIRTs" items={vendorFeeds} active={feed} onPick={(id) => toggle('feed', id)} />}
          {view !== 'vendor' && govFeeds.length > 0 && <Publishers icon={Landmark} title="Governments & CERTs" items={govFeeds} active={feed} onPick={(id) => toggle('feed', id)} country />}
          <Mapped title="Vendors concerned" items={(f?.vendors ?? []).slice(0, 10)} active={vendor} keyOf={(x) => x.id!} onPick={(x) => toggle('vendor', x.id!)} link={(x) => vendorPath(x.id!)} />
          {(f?.actors.length ?? 0) > 0 && <Mapped title="Threat actors named" items={f!.actors} active={actor} keyOf={(x) => x.id!} onPick={(x) => toggle('actor', x.id!)} link={(x) => `/attack/groups/${x.id}`} />}
        </aside>
      </div>
    </AdvisoryShell>
  )
}

function dayLabel(day: string) {
  const d = new Date(day + 'T00:00:00')
  const today = new Date(); today.setHours(0, 0, 0, 0)
  const diff = Math.round((today.getTime() - d.getTime()) / 86_400_000)
  const date = d.toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' })
  return diff === 0 ? `Today · ${date}` : diff === 1 ? `Yesterday · ${date}` : date
}

function worst(ids: string[], badges: Record<string, CveBadge>): { tone: Tone; label: string } | null {
  let best = 0
  let exploited = false
  for (const id of ids) {
    const b = badges[id]
    if (!b) continue
    exploited ||= b.exploited
    best = Math.max(best, SEV_RANK[b.severity] ?? 0)
  }
  if (exploited) return { tone: 'red', label: 'Exploited' }
  return best === 4 ? { tone: 'red', label: 'Critical' } : best === 3 ? { tone: 'orange', label: 'High' } : best === 2 ? { tone: 'amber', label: 'Medium' } : best === 1 ? { tone: 'sky', label: 'Low' } : null
}

function Entry({ a, badges }: { a: NewsArticle; badges: Record<string, CveBadge> }) {
  const w = worst(a.cve_ids, badges)
  const country = COUNTRY[a.feed]
  const gov = a.feed_kind === 'government'
  const time = new Date(a.published).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false })
  return (
    <li className="group relative py-3 pl-6">
      <span className="absolute top-4 -left-[3.25rem] w-10 text-right font-mono text-[11px] text-zinc-500 tabular-nums">{time}</span>
      <span className={`absolute top-[1.15rem] -left-[5px] h-2.5 w-2.5 rounded-full ring-4 ring-zinc-950 ${w ? TONE[w.tone].bar : gov ? 'bg-teal-500' : 'bg-zinc-600'}`} />
      <div className="rounded-lg border border-transparent px-3 py-2 transition-colors group-hover:border-zinc-800 group-hover:bg-zinc-900/50">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px]">
          <span className={`inline-flex items-center gap-1 font-semibold ${gov ? 'text-teal-300' : 'text-amber-300'}`}>{gov ? <Landmark className="h-3 w-3" /> : <Building2 className="h-3 w-3" />}{a.feed_name}</span>
          {country && <span className="rounded bg-zinc-800 px-1 font-mono text-[10px] text-zinc-400">{country}</span>}
          {w && <span className={`rounded-full px-2 py-px font-semibold ring-1 ring-inset ${TONE[w.tone].pill}`}>{w.label}</span>}
          <span className="ml-auto flex gap-1 opacity-0 transition-opacity group-hover:opacity-100">
            <a href={a.url} target="_blank" rel="noreferrer" title={`Open at ${a.feed_name}`} className="rounded p-1 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"><ExternalLink className="h-3.5 w-3.5" /></a>
          </span>
        </div>
        <Link to={`/advisories/${a.id}`} className="mt-1 block text-[15px] leading-snug font-medium text-zinc-100 hover:text-teal-200">{a.title}</Link>
        {a.summary && <p className="mt-0.5 line-clamp-1 text-[13px] text-zinc-500">{a.summary}</p>}
        <div className="mt-2"><EntityChips cveIds={a.cve_ids} badges={badges} entities={a.entities} max={8} compact /></div>
      </div>
    </li>
  )
}

function Chip({ label, value, onClear }: { label: string; value: string; onClear: () => void }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-teal-500/10 px-2.5 py-0.5 text-xs text-teal-200 ring-1 ring-teal-500/30">
      <span className="text-teal-300/60">{label}</span>{value}
      <button onClick={onClear} aria-label={`Clear ${label}`} className="text-teal-300/70 hover:text-white">×</button>
    </span>
  )
}

function SideHead({ icon: Icon, title, n }: { icon?: LucideIcon; title: string; n?: number }) {
  return (
    <h3 className="flex items-center gap-2 pb-2 text-[11px] font-bold tracking-[0.16em] text-zinc-400 uppercase">
      {Icon && <Icon className="h-3.5 w-3.5 text-teal-400" />}{title}{n !== undefined && <span className="ml-auto font-normal tracking-normal text-zinc-600">{n}</span>}
    </h3>
  )
}

function Publishers({ icon, title, items, active, onPick, country }: { icon: LucideIcon; title: string; items: (FacetCount & { kind: string })[]; active: string; onPick: (id: string) => void; country?: boolean }) {
  const max = Math.max(1, ...items.map((i) => i.count))
  return (
    <section>
      <SideHead icon={icon} title={title} n={items.length} />
      <ul className="max-h-80 space-y-0.5 overflow-y-auto">
        {items.map((x) => (
          <li key={x.id}>
            <button onClick={() => onPick(x.id!)} className={`relative flex w-full items-center gap-2 overflow-hidden rounded-md px-2 py-1.5 text-left text-xs ${active === x.id ? 'text-white ring-1 ring-teal-500/40' : 'text-zinc-400 hover:text-zinc-100'}`}>
              <span className="absolute inset-y-0 left-0 bg-teal-500/[0.08]" style={{ width: `${(x.count / max) * 100}%` }} />
              <span className="relative min-w-0 flex-1 truncate">{x.name}</span>
              {country && COUNTRY[x.id!] && <span className="relative font-mono text-[10px] text-zinc-500">{COUNTRY[x.id!]}</span>}
              <span className="relative text-zinc-500 tabular-nums">{x.count}</span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  )
}

function Mapped({ title, items, active, keyOf, onPick, link }: { title: string; items: FacetCount[]; active: string; keyOf: (x: FacetCount) => string; onPick: (x: FacetCount) => void; link: (x: FacetCount) => string }) {
  return (
    <section>
      <SideHead title={title} />
      {items.length === 0 ? <p className="text-xs text-zinc-600">None yet.</p> : (
        <div className="flex flex-wrap gap-1.5">
          {items.map((x) => (
            <span key={keyOf(x)} className={`group inline-flex items-center overflow-hidden rounded-full text-xs ring-1 ${active === keyOf(x) ? 'ring-teal-400/60' : 'ring-zinc-800'}`}>
              <button onClick={() => onPick(x)} className={`px-2.5 py-1 ${active === keyOf(x) ? 'bg-teal-500/15 text-teal-100' : 'bg-zinc-900 text-zinc-300 hover:text-white'}`}>{x.name} <span className="text-zinc-500 tabular-nums">{x.count}</span></button>
              <Link to={link(x)} title="Open in Pahredar" className="bg-zinc-900 py-1 pr-2 text-zinc-600 hover:text-zinc-200"><ArrowRight className="h-3 w-3" /></Link>
            </span>
          ))}
        </div>
      )}
    </section>
  )
}

// --- open-source package advisories (GitHub Advisory Database) ---------------

const SEVS = [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']]
const ECOS = ['npm', 'pip', 'maven', 'go', 'rust', 'composer', 'nuget', 'rubygems', 'actions', 'pub', 'swift', 'erlang']

function OssAdvisories() {
  const [params, setParams] = useSearchParams()
  const severity = params.get('severity') ?? ''
  const ecosystem = params.get('ecosystem') ?? ''
  const q = params.get('q') ?? ''
  const query = useDeferredValue(q.trim())
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(25)
  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k)
    setParams(next, { replace: true })
    setPage(1)
  }
  const list = useQuery({
    queryKey: ['advisories', severity, ecosystem, query, page, size],
    queryFn: () => api.advisories({ severity, ecosystem, q: query, limit: size, offset: (page - 1) * size }),
    placeholderData: keepPreviousData,
  })
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-4 py-2.5">
        <label className="relative min-w-[14rem] flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-0 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <input value={q} onChange={(e) => set({ q: e.target.value })} placeholder="Search summary, GHSA / CVE id or package…" className="w-full border-0 bg-transparent py-1 pl-6 text-sm text-zinc-100 placeholder:text-zinc-600 focus:outline-none" />
        </label>
        <div className="inline-flex rounded-lg border border-zinc-800 p-0.5">
          {[['', 'Any'], ...SEVS].map(([v, l]) => <button key={v} onClick={() => set({ severity: v })} className={`rounded-md px-2.5 py-1 text-xs ${severity === v ? 'bg-teal-500/15 text-teal-100 ring-1 ring-teal-400/40' : 'text-zinc-400 hover:text-zinc-200'}`}>{l}</button>)}
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {ECOS.map((e) => <button key={e} onClick={() => set({ ecosystem: ecosystem === e ? '' : e })} className={`rounded-full px-3 py-1 font-mono text-xs ring-1 transition-colors ${ecosystem === e ? 'bg-teal-500/15 text-teal-100 ring-teal-400/50' : 'text-zinc-400 ring-zinc-800 hover:text-zinc-200'}`}>{e}</button>)}
      </div>
      {list.isPending ? <Loading /> : list.isError ? <ErrorPanel error={list.error} /> : list.data.items.length === 0 ? <Empty>No package advisories match.</Empty> : (
        <div className={list.isPlaceholderData ? 'opacity-60' : ''}>
          <div className="mb-2 text-xs text-zinc-500"><span className="font-semibold text-zinc-300 tabular-nums">{fmtNumber(list.data.total)}</span> reviewed advisories from the GitHub Advisory Database</div>
          <div className="grid gap-3 md:grid-cols-2">{list.data.items.map((a) => <OssCard key={a.ghsa_id} a={a} />)}</div>
          <div className="mt-4 overflow-hidden rounded-lg border border-zinc-800">
            <Pager page={page} pages={Math.max(1, Math.ceil(list.data.total / size))} size={size} total={list.data.total} noun="advisories" setPage={(n) => { setPage(n); window.scrollTo({ top: 0 }) }} setSize={(n) => { setSize(n); setPage(1) }} />
          </div>
        </div>
      )}
    </div>
  )
}

function OssCard({ a }: { a: Advisory }) {
  return (
    <article className="flex flex-col rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
      <div className="flex items-center gap-2">
        <SeverityBadge severity={(a.severity || 'none').toUpperCase() as Severity} />
        {a.ecosystems.map((e) => <span key={e} className={`rounded px-1.5 py-px font-mono text-[11px] ring-1 ring-inset ${TONE.teal.pill}`}>{e}</span>)}
        <span className="ml-auto text-[11px] text-zinc-500 tabular-nums">{a.published ? relativeTime(a.published) : ''}</span>
      </div>
      <p className="mt-2 flex-1 text-sm font-medium text-zinc-100">{a.summary}</p>
      {a.packages.length > 0 && <div className="mt-2 flex flex-wrap gap-1.5">{a.packages.slice(0, 4).map((p) => <span key={p} className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-300">{p}</span>)}{a.packages.length > 4 && <span className="text-[11px] text-zinc-500">+{a.packages.length - 4}</span>}</div>}
      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-zinc-800/70 pt-2.5 text-[11px]">
        {a.url ? <a href={a.url} target="_blank" rel="noreferrer" className="font-mono text-zinc-400 hover:text-teal-200">{a.ghsa_id}</a> : <span className="font-mono text-zinc-400">{a.ghsa_id}</span>}
        {a.cve_id && <Link to={`/cves/${a.cve_id}`} className="font-mono text-amber-300 hover:text-amber-200">{a.cve_id}</Link>}
        {a.cwe_ids.slice(0, 2).map((w) => <Link key={w} to={`/cwe/${w}`} className="font-mono text-rose-300 hover:text-rose-200">{w}</Link>)}
      </div>
    </article>
  )
}
