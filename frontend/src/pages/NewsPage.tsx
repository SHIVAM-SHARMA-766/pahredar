import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AlertTriangle, ArrowRight, ArrowUpRight, Bomb, Building2, ExternalLink, Flame, Layers, Rss, Search, Users } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { useDeferredValue } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { CveBadge, FacetCount, NewsArticle } from '../api/types'
import { Empty, ErrorPanel, Loading, Pager } from '../components/AttackKit'
import { BookmarkButton, EntityChips, KIND_TEXT, RangeTabs, malwarePath, topicMeta } from '../components/NewsKit'
import { TONE } from '../lib/attack'
import { fmtNumber, relativeTime, vendorPath } from '../lib/format'
import { useOrigin } from '../lib/origin'

// NewsPage (/news) is laid out like a newspaper front page rather than a
// knowledge-base page: a masthead, an "exploited" ticker, a lead story and
// a front-page grid, a section rail on the left and "who's in the news" on
// the right. Every story is linked to what Pahredar tracks (CVEs, actors,
// malware, vendors, indicators). Filters live in the URL.

const PAGE_SIZE = 25
const RANGES: [number, string][] = [[1, '24 h'], [7, '7 days'], [30, '30 days'], [0, 'All']]

export function NewsPage() {
  const [params, setParams] = useSearchParams()
  useOrigin('Security news')
  const q = params.get('q') ?? ''
  const topic = params.get('topic') ?? ''
  const actor = params.get('actor') ?? ''
  const malware = params.get('malware') ?? ''
  const vendor = params.get('vendor') ?? ''
  const feed = params.get('feed') ?? ''
  const kind = params.get('kind') ?? ''
  const has = (params.get('has') ?? '') as '' | 'iocs' | 'cves' | 'kev'
  const days = params.has('days') ? Number(params.get('days')) : 7
  const saved = params.get('saved') === '1'
  const sort = params.get('sort') === 'newest' ? 'newest' : 'top'
  const page = Math.max(1, Number(params.get('page')) || 1)
  const deferredQ = useDeferredValue(q.trim())
  const filtered = !!(q || topic || actor || malware || vendor || feed || kind || has)

  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k)
    if (!('page' in changes)) next.delete('page')
    setParams(next, { replace: true })
  }
  const toggle = (k: string, v: string) => set({ [k]: params.get(k) === v ? '' : v })
  const view = (v: 'top' | 'newest' | 'saved') => setParams(v === 'saved' ? { saved: '1' } : v === 'newest' ? { sort: 'newest' } : {}, { replace: true })

  const facets = useQuery({ queryKey: ['news-facets', 'newsroom', days], queryFn: () => api.newsFacets('newsroom', days || 3650), staleTime: 5 * 60_000 })
  const trending = useQuery({ queryKey: ['trending', 7, 8], queryFn: () => api.trending(7, 8), staleTime: 5 * 60_000 })
  const ticker = useQuery({ queryKey: ['news-ticker'], queryFn: () => api.news({ kind: 'newsroom', has: 'kev', days: 7, sort: 'newest', limit: 8 }), staleTime: 5 * 60_000 })
  const news = useQuery({
    queryKey: ['news', 'newsroom', kind, feed, deferredQ, saved ? 0 : days, has, topic, actor, malware, vendor, saved, sort, page],
    queryFn: () => api.news({ kind: (kind || 'newsroom') as 'news', feed: feed || undefined, q: deferredQ, days: saved ? 0 : days, has, topic, actor, malware, vendor, bookmarked: saved, sort, page, limit: PAGE_SIZE }),
    placeholderData: keepPreviousData,
    refetchInterval: 10 * 60_000,
  })
  const f = facets.data
  const items = news.data?.items ?? []
  const badges = news.data?.cves ?? {}
  const front = page === 1 && !saved
  const lead = front ? items[0] : undefined
  const second = front ? items.slice(1, 5) : []
  const rest = front ? items.slice(5) : items
  const current = saved ? 'saved' : sort
  const today = new Date().toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })

  return (
    <div className="space-y-6">
      {/* Masthead */}
      <header className="border-b-2 border-zinc-200/80 pb-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-2 text-[11px] tracking-[0.2em] text-zinc-500 uppercase">
          <span>Pahredar · Security briefing</span>
          <span>{today}</span>
          <span className="inline-flex items-center gap-1.5"><span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />{f ? `${fmtNumber(f.total)} stories · ${f.feeds.length} outlets` : 'live'}</span>
        </div>
        <div className="mt-4 flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="font-serif text-4xl font-bold tracking-tight text-zinc-50 sm:text-5xl">The Daily Brief</h1>
            <p className="mt-1.5 max-w-2xl font-serif text-[15px] text-zinc-400 italic">Every cyber story from the newsrooms and research labs — and what each one means for what you run.</p>
          </div>
          <nav className="flex gap-5 text-sm" aria-label="News views">
            {([['top', 'Top stories'], ['newest', 'Latest'], ['saved', 'Saved']] as const).map(([k, label]) => (
              <button key={k} onClick={() => view(k)} className={`border-b-2 pb-1 transition-colors ${current === k ? 'border-blue-400 font-semibold text-white' : 'border-transparent text-zinc-400 hover:text-zinc-200'}`}>{label}</button>
            ))}
          </nav>
        </div>
      </header>

      {/* Exploited ticker */}
      {(ticker.data?.items.length ?? 0) > 0 && (
        <div className="flex items-stretch overflow-hidden rounded-md border border-red-500/30 bg-red-500/[0.04]">
          <span className="flex shrink-0 items-center gap-1.5 bg-red-500/90 px-3 text-[11px] font-bold tracking-widest text-white uppercase"><AlertTriangle className="h-3.5 w-3.5" />Exploited</span>
          <div className="no-scrollbar flex min-w-0 flex-1 gap-6 overflow-x-auto px-4 py-2">
            {ticker.data!.items.map((t) => (
              <Link key={t.id} to={`/news/${t.id}`} className="flex shrink-0 items-center gap-2 text-sm text-zinc-200 hover:text-white">
                <span className="text-[11px] text-red-300/80 tabular-nums">{relativeTime(t.published)}</span>
                <span className="max-w-[28rem] truncate">{t.title}</span>
              </Link>
            ))}
          </div>
        </div>
      )}

      <div className="grid gap-8 lg:grid-cols-[12rem_minmax(0,1fr)] 2xl:grid-cols-[12rem_minmax(0,1fr)_19rem]">
        {/* Section rail */}
        <aside className="lg:sticky lg:top-4 lg:self-start">
          <div className="mb-2 text-[11px] font-semibold tracking-[0.18em] text-zinc-500 uppercase">Sections</div>
          <ul className="flex gap-1 overflow-x-auto lg:flex-col lg:overflow-visible">
            <RailTopic active={!topic} onClick={() => set({ topic: '' })} icon={Layers} tone="blue" label="All stories" count={f?.total} />
            {(f?.topics ?? []).map((t) => {
              const m = topicMeta(t.name)
              return <RailTopic key={t.name} active={topic === t.name} onClick={() => toggle('topic', t.name)} icon={m.icon} tone={m.tone} label={m.label} count={t.count} />
            })}
          </ul>
        </aside>

        {/* Front page */}
        <main className="min-w-0 space-y-6">
          <div className="flex flex-wrap items-center gap-3 border-b border-zinc-800 pb-3">
            <label className="relative min-w-[14rem] flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-0 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input value={q} onChange={(e) => set({ q: e.target.value })} placeholder="Search the brief…" className="w-full border-0 bg-transparent py-1.5 pr-2 pl-6 font-serif text-base text-zinc-100 placeholder:text-zinc-600 focus:outline-none" />
            </label>
            {!saved && <RangeTabs value={days} options={RANGES} onChange={(v) => set({ days: v === 7 ? '' : String(v) })} />}
            <TextSelect label="Type" value={kind} onChange={(v) => set({ kind: v })} options={[['news', 'News'], ['research', 'Research']]} />
            <TextSelect label="Mentions" value={has} onChange={(v) => set({ has: v })} options={[['cves', 'CVEs'], ['kev', 'Exploited CVEs'], ['iocs', 'Indicators']]} />
            <TextSelect label="Source" value={feed} onChange={(v) => set({ feed: v })} options={(f?.feeds ?? []).map((x) => [x.id!, x.name])} />
          </div>
          {filtered && (
            <div className="flex flex-wrap items-center gap-2 text-sm">
              {actor && <Tag label="Actor" value={f?.actors.find((a) => a.id === actor)?.name ?? actor} onClear={() => set({ actor: '' })} />}
              {malware && <Tag label="Malware" value={malware} onClear={() => set({ malware: '' })} />}
              {vendor && <Tag label="Vendor" value={f?.vendors.find((v) => v.id === vendor)?.name ?? vendor} onClear={() => set({ vendor: '' })} />}
              <button onClick={() => view(current as 'top')} className="text-xs text-zinc-500 underline-offset-2 hover:text-zinc-200 hover:underline">clear all filters</button>
            </div>
          )}

          {news.isPending ? <Loading /> : news.isError ? <ErrorPanel error={news.error} /> : items.length === 0 ? (
            <Empty>{saved ? 'No saved stories yet — use the bookmark on any story.' : 'No stories match.'}</Empty>
          ) : (
            <div className={news.isPlaceholderData ? 'opacity-60' : ''}>
              {lead && <Lead a={lead} badges={badges} />}
              {second.length > 0 && (
                <div className="grid border-t border-zinc-800 md:grid-cols-2">
                  {second.map((a, i) => <Second key={a.id} a={a} badges={badges} edge={i % 2 === 0} />)}
                </div>
              )}
              {rest.length > 0 && (
                <section className="mt-2">
                  <h2 className="border-b border-zinc-800 pt-4 pb-2 text-[11px] font-semibold tracking-[0.18em] text-zinc-500 uppercase">{front ? 'More stories' : saved ? 'Saved stories' : 'Stories'}</h2>
                  <ol>{rest.map((a) => <Brief key={a.id} a={a} badges={badges} />)}</ol>
                </section>
              )}
              <div className="mt-4 overflow-hidden rounded-lg border border-zinc-800">
                <Pager page={page} pages={Math.max(1, Math.ceil(news.data!.total / PAGE_SIZE))} size={PAGE_SIZE} total={news.data!.total} noun="stories" setPage={(n) => { set({ page: n > 1 ? String(n) : '' }); window.scrollTo({ top: 0 }) }} setSize={() => {}} />
              </div>
            </div>
          )}
        </main>

        {/* Who's in the news */}
        <aside className="min-w-0 space-y-7 lg:col-span-2 2xl:col-span-1">
          <div className="grid grid-cols-4 gap-px overflow-hidden rounded-lg border border-zinc-800 bg-zinc-800 2xl:grid-cols-2">
            <Count label="stories" value={f?.total} />
            <Count label="name a CVE" value={f?.with_cves} onClick={() => toggle('has', 'cves')} active={has === 'cves'} />
            <Count label="exploited" value={f?.with_kev} onClick={() => toggle('has', 'kev')} active={has === 'kev'} tone="text-red-300" />
            <Count label="carry IOCs" value={f?.with_iocs} onClick={() => toggle('has', 'iocs')} active={has === 'iocs'} tone="text-emerald-300" />
          </div>
          <div className="grid gap-7 sm:grid-cols-2 2xl:grid-cols-1">
            <Ranked icon={Users} tone="violet" title="Threat actors" items={f?.actors ?? []} active={actor} keyOf={(x) => x.id!} onPick={(x) => toggle('actor', x.id!)} link={(x) => `/attack/groups/${x.id}`} />
            <Ranked icon={Bomb} tone="rose" title="Malware" items={f?.malware ?? []} active={malware} keyOf={(x) => x.name} onPick={(x) => toggle('malware', x.name)} link={(x) => malwarePath(x)} />
            <Ranked icon={Building2} tone="sky" title="Vendors" items={(f?.vendors ?? []).slice(0, 8)} active={vendor} keyOf={(x) => x.id!} onPick={(x) => toggle('vendor', x.id!)} link={(x) => vendorPath(x.id!)} />
            <section>
              <RailHead icon={Flame} tone="orange" title="Most covered CVEs" />
              <ol className="mt-1">
                {(trending.data?.items ?? []).map((t, i) => (
                  <li key={t.id} className="border-b border-zinc-800/70 last:border-0">
                    <Link to={`/cves/${t.id}`} className="flex gap-3 py-2.5 hover:text-white">
                      <span className="w-4 text-right font-serif text-xl leading-none font-bold text-zinc-700 tabular-nums">{i + 1}</span>
                      <span className="min-w-0">
                        <span className="flex items-center gap-2"><span className="font-mono text-xs font-semibold text-amber-300">{t.id}</span><span className="text-[11px] text-zinc-500">{t.sources} outlets</span></span>
                        <span className="mt-0.5 line-clamp-2 text-xs text-zinc-400">{t.headline}</span>
                      </span>
                    </Link>
                  </li>
                ))}
              </ol>
            </section>
            <section>
              <RailHead icon={Rss} tone="blue" title="Outlets" />
              <ul className="mt-1 max-h-72 overflow-y-auto">
                {(f?.feeds ?? []).map((x) => (
                  <li key={x.id}>
                    <button onClick={() => toggle('feed', x.id!)} className={`flex w-full items-center gap-2 border-b border-zinc-800/60 py-1.5 text-left text-xs ${feed === x.id ? 'text-white' : 'text-zinc-400 hover:text-zinc-200'}`}>
                      <span className="min-w-0 flex-1 truncate">{x.name}</span><span className="text-zinc-600 tabular-nums">{x.count}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          </div>
        </aside>
      </div>
    </div>
  )
}

function RailTopic({ active, onClick, icon: Icon, tone, label, count }: { active: boolean; onClick: () => void; icon: LucideIcon; tone: keyof typeof TONE; label: string; count?: number }) {
  return (
    <li className="shrink-0">
      <button onClick={onClick} className={`flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm transition-colors ${active ? 'bg-zinc-800/80 font-medium text-white' : 'text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200'}`}>
        <Icon className={`h-3.5 w-3.5 shrink-0 ${TONE[tone].text}`} />
        <span className="flex-1 truncate">{label}</span>
        {count !== undefined && <span className="text-[11px] text-zinc-600 tabular-nums">{count}</span>}
      </button>
    </li>
  )
}

function TextSelect({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <label className={`inline-flex items-center gap-1 text-xs ${value ? 'text-blue-300' : 'text-zinc-400'}`}>
      <span className="text-zinc-600">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className="max-w-[10rem] cursor-pointer border-0 bg-transparent py-1 pr-1 text-xs focus:outline-none">
        <option value="" className="bg-zinc-900">any</option>
        {options.map(([v, l]) => <option key={v} value={v} className="bg-zinc-900">{l}</option>)}
      </select>
    </label>
  )
}

function Tag({ label, value, onClear }: { label: string; value: string; onClear: () => void }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-blue-500/10 px-3 py-1 text-xs text-blue-200 ring-1 ring-blue-500/30">
      <span className="text-blue-300/60">{label}</span>{value}
      <button onClick={onClear} aria-label={`Clear ${label}`} className="text-blue-300/70 hover:text-white">×</button>
    </span>
  )
}

function Kicker({ a }: { a: NewsArticle }) {
  const t = a.entities?.topics?.[0]
  const m = t ? topicMeta(t) : null
  return (
    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] tracking-wide uppercase">
      {m && <span className={`font-bold ${TONE[m.tone].text}`}>{m.label}</span>}
      <span className="font-semibold text-zinc-400">{a.feed_name}</span>
      <span className="text-zinc-600">{KIND_TEXT[a.feed_kind] ?? ''}</span>
      <span className="text-zinc-600 normal-case tabular-nums">{relativeTime(a.published)}</span>
    </div>
  )
}

function Lead({ a, badges }: { a: NewsArticle; badges: Record<string, CveBadge> }) {
  return (
    <article className="pb-6">
      <Kicker a={a} />
      <Link to={`/news/${a.id}`} className="mt-2 block font-serif text-3xl leading-tight font-bold text-zinc-50 hover:text-blue-100 sm:text-[2.6rem]">{a.title}</Link>
      {a.summary && <p className="mt-3 max-w-3xl font-serif text-lg leading-relaxed text-zinc-300">{a.summary}</p>}
      <div className="mt-4"><EntityChips cveIds={a.cve_ids} badges={badges} entities={a.entities} max={10} /></div>
      <div className="mt-4 flex flex-wrap items-center gap-4 text-sm">
        <Link to={`/news/${a.id}`} className="inline-flex items-center gap-1.5 font-semibold text-blue-300 hover:text-blue-200">What it means for you <ArrowRight className="h-4 w-4" /></Link>
        <a href={a.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-zinc-400 hover:text-white">{a.feed_name} <ArrowUpRight className="h-3.5 w-3.5" /></a>
        <BookmarkButton url={a.url} on={a.bookmarked} />
      </div>
    </article>
  )
}

function Second({ a, badges, edge }: { a: NewsArticle; badges: Record<string, CveBadge>; edge: boolean }) {
  return (
    <article className={`border-b border-zinc-800 py-5 ${edge ? 'md:border-r md:pr-6' : 'md:pl-6'}`}>
      <Kicker a={a} />
      <Link to={`/news/${a.id}`} className="mt-1.5 block font-serif text-xl leading-snug font-bold text-zinc-100 hover:text-blue-100">{a.title}</Link>
      {a.summary && <p className="mt-2 line-clamp-3 text-sm leading-relaxed text-zinc-400">{a.summary}</p>}
      <div className="mt-3"><EntityChips cveIds={a.cve_ids} badges={badges} entities={a.entities} compact max={5} /></div>
    </article>
  )
}

function Brief({ a, badges }: { a: NewsArticle; badges: Record<string, CveBadge> }) {
  const d = new Date(a.published)
  return (
    <li className="grid grid-cols-[3.5rem_minmax(0,1fr)_auto] gap-4 border-b border-zinc-800/70 py-4">
      <div className="text-right">
        <div className="text-sm font-semibold text-zinc-300 tabular-nums">{d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false })}</div>
        <div className="text-[11px] text-zinc-600">{d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}</div>
      </div>
      <div className="min-w-0">
        <Kicker a={a} />
        <Link to={`/news/${a.id}`} className="mt-1 block text-[15px] leading-snug font-semibold text-zinc-100 hover:text-blue-200">{a.title}</Link>
        {a.summary && <p className="mt-1 line-clamp-2 text-sm text-zinc-500">{a.summary}</p>}
        <div className="mt-2"><EntityChips cveIds={a.cve_ids} badges={badges} entities={a.entities} compact /></div>
      </div>
      <div className="flex flex-col items-end gap-1">
        <BookmarkButton url={a.url} on={a.bookmarked} />
        <a href={a.url} target="_blank" rel="noreferrer" title={`Read at ${a.feed_name}`} className="rounded-md p-1.5 text-zinc-600 hover:bg-zinc-800 hover:text-zinc-200"><ExternalLink className="h-4 w-4" /></a>
      </div>
    </li>
  )
}

function Count({ label, value, onClick, active, tone = 'text-white' }: { label: string; value?: number; onClick?: () => void; active?: boolean; tone?: string }) {
  const body = <><div className={`font-serif text-2xl font-bold tabular-nums ${tone}`}>{value === undefined ? '—' : fmtNumber(value)}</div><div className="text-[11px] text-zinc-500">{label}</div></>
  const cls = `px-3 py-2.5 text-left ${active ? 'bg-zinc-900 ring-1 ring-inset ring-blue-500/50' : 'bg-zinc-950'}`
  return onClick ? <button onClick={onClick} className={`${cls} hover:bg-zinc-900`}>{body}</button> : <div className={cls}>{body}</div>
}

function RailHead({ icon: Icon, tone, title }: { icon: LucideIcon; tone: keyof typeof TONE; title: string }) {
  return <h3 className="flex items-center gap-2 border-b-2 border-zinc-700 pb-1.5 text-[11px] font-bold tracking-[0.18em] text-zinc-300 uppercase"><Icon className={`h-3.5 w-3.5 ${TONE[tone].text}`} />{title}</h3>
}

function Ranked({ icon, tone, title, items, active, keyOf, onPick, link }: { icon: LucideIcon; tone: keyof typeof TONE; title: string; items: FacetCount[]; active: string; keyOf: (x: FacetCount) => string; onPick: (x: FacetCount) => void; link: (x: FacetCount) => string }) {
  return (
    <section>
      <RailHead icon={icon} tone={tone} title={`${title} in the news`} />
      {items.length === 0 ? <p className="mt-2 text-xs text-zinc-600">None named in this window.</p> : (
        <ol className="mt-1">
          {items.map((x, i) => {
            const on = active === keyOf(x)
            return (
              <li key={keyOf(x)} className="group flex items-center gap-2.5 border-b border-zinc-800/60 py-1.5 last:border-0">
                <span className="w-4 text-right font-serif text-sm font-bold text-zinc-700 tabular-nums">{i + 1}</span>
                <button onClick={() => onPick(x)} className={`min-w-0 flex-1 truncate text-left text-sm ${on ? `font-semibold ${TONE[tone].text}` : 'text-zinc-300 hover:text-white'}`}>{x.name}</button>
                <span className="text-[11px] text-zinc-600 tabular-nums">{x.count}</span>
                <Link to={link(x)} title="Open in Pahredar" className="text-zinc-700 opacity-0 group-hover:opacity-100 hover:text-zinc-200"><ArrowRight className="h-3.5 w-3.5" /></Link>
              </li>
            )
          })}
        </ol>
      )}
    </section>
  )
}

// NewsShell frames the story reader under /news: a slim masthead strip.
export function NewsShell({ children, crumbs }: { children: ReactNode; crumbs?: { label: string; to?: string }[]; view?: string }) {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-baseline gap-3 border-b-2 border-zinc-200/80 pb-3">
        <Link to="/news" className="font-serif text-2xl font-bold tracking-tight text-zinc-50 hover:text-white">The Daily Brief</Link>
        <span className="text-[11px] tracking-[0.2em] text-zinc-500 uppercase">Pahredar · Security briefing</span>
        {crumbs?.map((c) => <span key={c.label} className="hidden min-w-0 truncate text-sm text-zinc-500 md:inline">/ {c.label}</span>)}
      </div>
      {children}
    </div>
  )
}
