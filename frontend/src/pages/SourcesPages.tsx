import { useQuery } from '@tanstack/react-query'
import { ExternalLink, Lock, Rss } from 'lucide-react'
import type { ReactNode } from 'react'
import { useState } from 'react'
import { api } from '../api/client'
import type { FeedInfo } from '../api/types'
import { ErrorPanel, Loading } from '../components/AttackKit'
import { CveShell, KbHubShell, StandardsShell } from '../components/KbShells'
import { SourceMark } from '../components/NewsKit'
import { SourcesPanel } from '../components/SourcesPanel'
import { SOURCES as IOC_FEEDS, ThreatShell } from '../components/ThreatKit'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { useAuth } from '../lib/auth'
import { fmtNumber, relativeTime } from '../lib/format'
import { AdvisoryShell } from './AdvisoriesPage'
import { NewsShell } from './NewsPage'

// SignedIn shows the sources only to signed-in users; visitors get a
// sign-in prompt (the tab itself is hidden from them).
function SignedIn({ children }: { children: ReactNode }) {
  const { isAuthenticated, openLogin } = useAuth()
  if (isAuthenticated) return <>{children}</>
  return (
    <section className="flex flex-col items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-6 py-14 text-center">
      <Lock className="h-7 w-7 text-sky-400" />
      <h2 className="text-lg font-semibold text-white">Sign in to see data sources</h2>
      <p className="max-w-md text-sm text-zinc-400">Source health, sync history and feed activity are available to signed-in users.</p>
      <button onClick={openLogin} className="mt-1 rounded-lg bg-sky-500/15 px-4 py-2 text-sm font-medium text-sky-100 ring-1 ring-sky-400/40 hover:bg-sky-500/25">Sign in</button>
    </section>
  )
}

// Per-section "Sources" pages: the sync health of the sources behind each
// section, plus, where a source is really many feeds (news/advisories,
// threat intel), each feed's own activity.

export function CveSourcesPage() {
  return (
    <CveShell title="Data sources" subtitle="Where CVE records, scores, exploitation status, exploits and detection rules come from — and how fresh each one is." crumbs={[{ label: 'Sources' }]}>
      <SignedIn>
      <SourcesPanel groups={['cve', 'exploits', 'detection', 'derived']} title="CVE data sources" />
      </SignedIn>
    </CveShell>
  )
}

export function KbSourcesPage() {
  return (
    <KbHubShell title="Library sources" subtitle="The knowledge bases behind the Library — ATT&CK, CWE, CAPEC, D3FEND, CAR — and the mappings between them." crumbs={[{ label: 'Sources' }]}>
      <SignedIn>
      <SourcesPanel groups={['kb', 'standards']} title="Library data sources" />
      </SignedIn>
    </KbHubShell>
  )
}

export function StandardsSourcesPage() {
  return (
    <StandardsShell title="Standards sources" subtitle="Where each framework, catalogue and cross-reference comes from." crumbs={[{ label: 'Sources' }]}>
      <SignedIn>
      <SourcesPanel groups={['standards']} title="Standards data sources" />
      </SignedIn>
    </StandardsShell>
  )
}

export function ThreatSourcesPage() {
  const { isAuthenticated } = useAuth()
  const facets = useQuery({ queryKey: ['threat-facets', ''], queryFn: () => api.threatFacets(''), staleTime: 60_000, enabled: isAuthenticated })
  return (
    <ThreatShell type="sources" title="Threat intel sources" subtitle="The abuse.ch feeds behind the indicators, the sync that pulls them, and how much each feed contributes." crumbs={[{ label: 'Sources' }]}>
      <SignedIn>
      <SourcesPanel groups={['threat']} title="Threat intelligence sync" />
      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
          <Rss className="h-[18px] w-[18px] text-rose-400" />
          <h2 className="text-[15px] font-semibold text-zinc-100">Feeds</h2>
          <span className="text-xs text-zinc-500">indicators held per feed</span>
        </div>
        <ul className="divide-y divide-zinc-800/70">
          {Object.entries(IOC_FEEDS).map(([key, f]) => {
            const n = facets.data?.sources.find((s) => s.name === key)?.count
            return (
              <li key={key} className="flex items-center gap-4 px-5 py-3">
                <span className={`h-2 w-2 shrink-0 rounded-full ${n ? 'bg-emerald-400' : 'bg-zinc-600'}`} />
                <div className="min-w-0 flex-1">
                  <a href={f.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-100 hover:text-rose-200">{f.name}<ExternalLink className="h-3 w-3 text-zinc-600" /></a>
                  <p className="text-xs text-zinc-500">{f.blurb}</p>
                </div>
                <span className="text-sm text-zinc-300 tabular-nums">{n != null ? fmtNumber(n) : isAuthenticated ? '0' : '—'}</span>
              </li>
            )
          })}
        </ul>
        {!isAuthenticated && <p className="border-t border-zinc-800/70 px-5 py-2.5 text-xs text-zinc-500">Sign in to see how many indicators each feed holds.</p>}
      </section>
      </SignedIn>
    </ThreatShell>
  )
}

export function NewsSourcesPage() {
  return (
    <NewsShell view="sources" crumbs={[{ label: 'Sources' }]}>
      <SignedIn>
      <SourcesPanel groups={['feeds']} title="Feed sync" intro="All news, research and advisory feeds are read in one sync, hourly; articles are tagged and mapped after each run." />
      <FeedTable kinds={['news', 'research']} title="News & research outlets" accent="blue" />
      </SignedIn>
    </NewsShell>
  )
}

export function AdvisorySourcesPage() {
  return (
    <AdvisoryShell view="sources" crumbs={[{ label: 'Sources' }]}>
      <SignedIn>
      <SourcesPanel groups={['feeds', 'cve']} title="Advisory sources" intro="Vendor and government bulletins come from the feed sync; open-source package advisories from the GitHub Advisory Database sync." />
      <FeedTable kinds={['vendor', 'government']} title="Vendor & government publishers" accent="teal" />
      </SignedIn>
    </AdvisoryShell>
  )
}

// FeedTable: every feed of some kinds with how active it is — a feed whose
// newest item is weeks old has probably moved or broken.
function FeedTable({ kinds, title, accent }: { kinds: string[]; title: string; accent: Tone }) {
  const q = useQuery({ queryKey: ['feeds'], queryFn: api.feeds, staleTime: 5 * 60_000 })
  const [sort, setSort] = useState<'name' | 'articles' | 'latest'>('latest')
  if (q.isPending) return <Loading />
  if (q.isError) return <ErrorPanel error={q.error} />
  const items = q.data.items.filter((f) => kinds.includes(f.kind)).sort((a, b) =>
    sort === 'name' ? a.name.localeCompare(b.name) : sort === 'articles' ? b.articles - a.articles : (b.latest ?? '').localeCompare(a.latest ?? ''))
  const state = (f: FeedInfo): [string, Tone] => {
    if (!f.latest) return ['no items', 'zinc']
    const days = (Date.now() - new Date(f.latest).getTime()) / 86_400_000
    return days < 3 ? ['active', 'emerald'] : days < 21 ? ['quiet', 'amber'] : ['silent', 'red']
  }
  const counts = items.reduce<Record<string, number>>((m, f) => { const s = state(f)[0]; m[s] = (m[s] ?? 0) + 1; return m }, {})
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex flex-wrap items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Rss className={`h-[18px] w-[18px] ${TONE[accent].text}`} />
        <h2 className="text-[15px] font-semibold text-zinc-100">{title}</h2>
        <span className="text-xs text-zinc-500">{items.length} feeds · {counts.active ?? 0} active · {counts.quiet ?? 0} quiet · {counts.silent ?? 0} silent</span>
        <div className="ml-auto inline-flex rounded-lg border border-zinc-800 p-0.5 text-xs">
          {(['latest', 'articles', 'name'] as const).map((k) => <button key={k} onClick={() => setSort(k)} className={`rounded-md px-2.5 py-1 ${sort === k ? `${TONE[accent].pill} ring-1` : 'text-zinc-400 hover:text-zinc-200'}`}>{k === 'latest' ? 'Newest item' : k === 'articles' ? 'Articles' : 'Name'}</button>)}
        </div>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-zinc-800 text-[11px] tracking-wider text-zinc-500 uppercase">
              <th className="px-5 py-2.5 font-medium">Feed</th>
              <th className="px-3 py-2.5 font-medium">Status</th>
              <th className="px-3 py-2.5 text-right font-medium">Articles</th>
              <th className="hidden px-3 py-2.5 text-right font-medium sm:table-cell">Name a CVE</th>
              <th className="px-3 py-2.5 font-medium">Newest item</th>
              <th className="px-5 py-2.5" />
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/60">
            {items.map((f) => {
              const [label, tone] = state(f)
              const pct = f.articles ? Math.round((f.with_cve / f.articles) * 100) : 0
              return (
                <tr key={f.key} className="hover:bg-zinc-800/20">
                  <td className="px-5 py-2.5"><div className="flex items-center gap-2.5"><SourceMark name={f.name} kind={f.kind} size="sm" /><span className="text-zinc-200">{f.name}</span></div></td>
                  <td className="px-3 py-2.5"><span className={`rounded-full px-2 py-px text-[11px] font-medium ring-1 ring-inset ${TONE[tone].pill}`}>{label}</span></td>
                  <td className="px-3 py-2.5 text-right text-zinc-200 tabular-nums">{fmtNumber(f.articles)}</td>
                  <td className="hidden px-3 py-2.5 text-right text-zinc-400 tabular-nums sm:table-cell">{fmtNumber(f.with_cve)} <span className="text-zinc-600">{pct}%</span></td>
                  <td className="px-3 py-2.5 text-xs text-zinc-400">{f.latest ? relativeTime(f.latest) : '—'}</td>
                  <td className="px-5 py-2.5 text-right"><a href={f.url} target="_blank" rel="noreferrer" title="Open the feed" className="text-zinc-600 hover:text-zinc-200"><ExternalLink className="inline h-3.5 w-3.5" /></a></td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </section>
  )
}
