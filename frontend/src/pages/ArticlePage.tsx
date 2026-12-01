import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, ArrowLeft, ArrowUpRight, Bomb, Boxes, Bug, CheckCircle2, Crosshair, Fingerprint, Layers, Server, Users } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link, useLocation, useParams } from 'react-router'
import { api, ApiError } from '../api/client'
import type { ArticleDetail } from '../api/types'
import { Empty, ErrorPanel, Loading } from '../components/AttackKit'
import { BookmarkButton, KIND_TEXT, malwarePath, topicMeta } from '../components/NewsKit'
import { CopyButton } from '../components/ThreatKit'
import { SeverityBadge } from '../components/ui'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { fmtDate, productPath, relativeTime, vendorPath } from '../lib/format'
import { AdvisoryShell } from './AdvisoriesPage'
import { NewsShell } from './NewsPage'

// ArticlePage (/news/:id, /advisories/:id) is a reader: the story on the
// left as a readable column (headline, standfirst, the opening of the
// article), and on the right a sticky "In Pahredar" sidebar with what it
// maps to — your affected assets, exploited CVEs, products, actors,
// malware, techniques and indicators.

export function ArticlePage() {
  const { id = '' } = useParams()
  const { pathname } = useLocation()
  const advisory = pathname.startsWith('/advisories')
  const q = useQuery({ queryKey: ['article', id], queryFn: () => api.article(id) })

  if (q.isPending) return <Shell advisory={advisory}><Loading /></Shell>
  if (q.isError) return <Shell advisory={advisory}>{q.error instanceof ApiError && q.error.status === 404 ? <Empty>This article has aged out of the feed window.</Empty> : <ErrorPanel error={q.error} />}</Shell>
  const a = q.data
  const accent: Tone = advisory ? 'teal' : 'blue'
  return (
    <Shell advisory={advisory} title={a.title}>
      <div className="grid gap-10 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <Reader a={a} advisory={advisory} accent={accent} />
        <aside className="xl:sticky xl:top-4 xl:max-h-[calc(100vh-2rem)] xl:self-start xl:overflow-y-auto">
          <InPahredar a={a} advisory={advisory} />
        </aside>
      </div>
    </Shell>
  )
}

function Shell({ advisory, title, children }: { advisory: boolean; title?: string; children: ReactNode }) {
  return advisory
    ? <AdvisoryShell crumbs={title ? [{ label: title }] : undefined}>{children}</AdvisoryShell>
    : <NewsShell crumbs={title ? [{ label: title }] : undefined}>{children}</NewsShell>
}

function Reader({ a, advisory, accent }: { a: ArticleDetail; advisory: boolean; accent: Tone }) {
  const topics = a.entities?.topics ?? []
  const blocks = a.excerpt ? a.excerpt.split('\n\n') : []
  const serif = advisory ? '' : 'font-serif'
  return (
    <article className="mx-auto w-full max-w-3xl min-w-0">
      <Link to={advisory ? '/advisories' : '/news'} className="inline-flex items-center gap-1.5 text-sm text-zinc-500 hover:text-zinc-200"><ArrowLeft className="h-4 w-4" />{advisory ? 'All advisories' : 'The Daily Brief'}</Link>
      <div className="mt-5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] tracking-wide uppercase">
        {topics.slice(0, 3).map((t) => { const m = topicMeta(t); return <span key={t} className={`font-bold ${TONE[m.tone].text}`}>{m.label}</span> })}
      </div>
      <h1 className={`mt-2 ${serif} text-3xl leading-tight font-bold tracking-tight text-zinc-50 sm:text-4xl`}>{a.title}</h1>
      <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1 border-y border-zinc-800 py-3 text-sm">
        <span className="font-semibold text-zinc-200">{a.feed_name}</span>
        <span className="text-zinc-500">{KIND_TEXT[a.feed_kind] ?? ''}</span>
        <span className="text-zinc-500">{fmtDate(a.published)} · {relativeTime(a.published)}</span>
        <span className="ml-auto flex items-center gap-2">
          <BookmarkButton url={a.url} on={a.bookmarked} invalidate={['article', 'news']} />
          <a href={a.url} target="_blank" rel="noreferrer" className={`inline-flex items-center gap-1 text-sm font-medium ${TONE[accent].text} hover:brightness-125`}>Original <ArrowUpRight className="h-4 w-4" /></a>
        </span>
      </div>
      {a.summary && !repeats(a.summary, a.excerpt) && <p className={`mt-6 ${serif} text-xl leading-relaxed text-zinc-200`}>{a.summary}</p>}
      {blocks.length > 0 ? (
        <div className={`mt-6 space-y-5 ${serif} text-[17px] leading-8 text-zinc-300`}>
          {blocks.map((b, i) => b.startsWith('## ')
            ? <h2 key={i} className="pt-3 font-sans text-lg font-semibold text-zinc-100">{b.slice(3)}</h2>
            : b.startsWith('• ')
              ? <p key={i} className="flex gap-3"><span className={`mt-3.5 h-1.5 w-1.5 shrink-0 rounded-full ${TONE[accent].bar}`} /><span>{b.slice(2)}</span></p>
              : <p key={i}>{b}</p>)}
        </div>
      ) : (
        <p className="mt-6 rounded-lg border border-dashed border-zinc-800 px-4 py-3 text-sm text-zinc-500">The opening of this article appears here once Pahredar reads its page on a coming feed sync.</p>
      )}
      <div className="mt-8 rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-4">
        <div className="text-xs text-zinc-500">{blocks.length ? 'That was the opening of the article.' : 'Read the article at its source.'}</div>
        <a href={a.url} target="_blank" rel="noreferrer" className={`mt-1 inline-flex items-center gap-1.5 text-base font-semibold ${TONE[accent].text} hover:brightness-125`}>Continue reading at {a.feed_name} <ArrowUpRight className="h-4 w-4" /></a>
      </div>

      {a.related.length > 0 && (
        <section className="mt-10">
          <h2 className="border-b-2 border-zinc-700 pb-1.5 text-[11px] font-bold tracking-[0.18em] text-zinc-300 uppercase">Related coverage</h2>
          <ul>
            {a.related.map((r) => (
              <li key={r.id} className="border-b border-zinc-800/70">
                <Link to={`${r.feed_kind === 'vendor' || r.feed_kind === 'government' ? '/advisories' : '/news'}/${r.id}`} className="block py-3 hover:text-white">
                  <div className="text-[11px] tracking-wide text-zinc-500 uppercase">{r.feed_name} · <span className="normal-case">{relativeTime(r.published)}</span></div>
                  <div className={`mt-0.5 ${serif} text-[15px] font-semibold text-zinc-200`}>{r.title}</div>
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}
    </article>
  )
}

// repeats: the feed summary is just the opening of the article preview.
function repeats(summary: string, excerpt: string) {
  const norm = (t: string) => t.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()
  const head = norm(summary).slice(0, 80)
  return !!excerpt && head.length > 20 && norm(excerpt).includes(head)
}

function InPahredar({ a, advisory }: { a: ArticleDetail; advisory: boolean }) {
  const e = a.entities ?? {}
  const iocs = [...(e.ips ?? []).map((v) => ['ip', v]), ...(e.domains ?? []).map((v) => ['domain', v]), ...(e.urls ?? []).map((v) => ['url', v]), ...(e.hashes ?? []).map((v) => ['hash', v])] as [string, string][]
  const known = new Map(a.known_iocs.map((k) => [k.value, k]))
  const kev = a.cves.filter((c) => c.kev).length
  const nothing = !a.cves.length && !iocs.length && !(e.actors?.length) && !(e.malware?.length) && !(e.techniques?.length) && !(e.vendors?.length)
  return (
    <div className="space-y-5 rounded-2xl border border-zinc-800 bg-zinc-900/30 p-5">
      <div className="text-[11px] font-bold tracking-[0.18em] text-zinc-400 uppercase">In Pahredar</div>

      <div className={`flex gap-3 rounded-xl p-3.5 ring-1 ${a.assets_hit ? 'bg-red-500/[0.07] ring-red-500/30' : 'bg-zinc-950/50 ring-zinc-800'}`}>
        {a.assets_hit ? <Server className="mt-0.5 h-5 w-5 shrink-0 text-red-400" /> : <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />}
        <div className="text-sm">
          <div className={`font-semibold ${a.assets_hit ? 'text-red-200' : 'text-zinc-100'}`}>{a.cves.length === 0 ? 'Nothing to match' : a.assets_hit ? `${a.assets_hit} of your assets affected` : 'Your assets are clear'}</div>
          <div className="text-xs text-zinc-500">{a.cves.length === 0 ? `This ${advisory ? 'advisory' : 'story'} names no CVE.` : a.assets_hit ? <Link to="/incidents" className="text-red-300 hover:underline">Review incidents →</Link> : 'No monitored asset has these CVEs.'}</div>
        </div>
      </div>
      {kev > 0 && <div className="flex items-center gap-2 text-sm text-red-200"><AlertTriangle className="h-4 w-4 text-red-400" />{kev} CVE{kev === 1 ? ' is' : 's are'} exploited in the wild (CISA KEV)</div>}

      {nothing && <p className="text-sm text-zinc-500">No CVEs, products, actors or indicators were found in this {advisory ? 'advisory' : 'story'}.</p>}

      {a.cves.length > 0 && (
        <Group icon={Bug} tone="amber" title="CVEs" n={a.cves.length}>
          <ul className="space-y-1">
            {a.cves.slice(0, 12).map((c) => (
              <li key={c.id}>
                <Link to={`/cves/${c.id}`} className="flex items-center gap-2 rounded-md px-1.5 py-1 hover:bg-zinc-800/50">
                  <span className="font-mono text-xs font-semibold text-amber-300">{c.id}</span>
                  {c.kev && <span className="rounded bg-red-500/15 px-1 text-[10px] font-bold text-red-300">KEV</span>}
                  <span className="ml-auto"><SeverityBadge severity={c.severity} score={c.score ?? undefined} /></span>
                </Link>
              </li>
            ))}
            {a.cves.length > 12 && <li className="px-1.5 text-xs text-zinc-500">+{a.cves.length - 12} more</li>}
          </ul>
        </Group>
      )}

      {a.products.length > 0 && (
        <Group icon={Boxes} tone="sky" title="Affected products" n={a.products.length}>
          <div className="flex flex-wrap gap-1.5">
            {a.products.slice(0, 12).map((p) => (
              <Link key={p.vendor + p.product} to={productPath(p.vendor, p.product)} title={p.vendor_label} className="rounded-md bg-sky-500/10 px-2 py-0.5 text-xs text-sky-200 ring-1 ring-sky-500/25 hover:bg-sky-500/20">{p.product_label || p.product}</Link>
            ))}
          </div>
        </Group>
      )}

      <EntityGroup icon={Users} tone="violet" title="Threat actors" items={(e.actors ?? []).map((x) => ({ k: x.id!, label: x.name, to: `/attack/groups/${x.id}` }))} />
      <EntityGroup icon={Bomb} tone="rose" title="Malware & tools" items={(e.malware ?? []).map((x) => ({ k: x.name, label: x.name, to: malwarePath(x) }))} />
      <EntityGroup icon={Crosshair} tone="red" title="ATT&CK techniques" items={(e.techniques ?? []).map((x) => ({ k: x.id!, label: `${x.id} ${x.name}`, to: `/attack/techniques/${x.id}` }))} />
      <EntityGroup icon={Layers} tone="sky" title="Vendors named" items={(e.vendors ?? []).map((x) => ({ k: x.id!, label: x.name, to: vendorPath(x.id!) }))} />

      {iocs.length > 0 && (
        <Group icon={Fingerprint} tone="emerald" title="Indicators" n={iocs.length} note={a.known_iocs.length ? `${a.known_iocs.length} known` : undefined}>
          <ul className="max-h-72 space-y-1 overflow-y-auto">
            {iocs.slice(0, 100).map(([type, v]) => {
              const k = known.get(v)
              return (
                <li key={type + v} className="flex items-center gap-2 text-xs">
                  <span className="w-11 shrink-0 text-[10px] text-zinc-600 uppercase">{type}</span>
                  {k ? <Link to={`/threats/${k.id}`} className="min-w-0 flex-1 truncate font-mono text-rose-200 hover:text-white" title={`In threat intel${k.malware ? ` · ${k.malware}` : ''}`}>{v}</Link> : <span className="min-w-0 flex-1 truncate font-mono text-zinc-300" title={v}>{v}</span>}
                  <CopyButton value={v} />
                </li>
              )
            })}
          </ul>
        </Group>
      )}
    </div>
  )
}

function Group({ icon: Icon, tone, title, n, note, children }: { icon: LucideIcon; tone: Tone; title: string; n?: number; note?: string; children: ReactNode }) {
  return (
    <section className="border-t border-zinc-800 pt-4">
      <h3 className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-300"><Icon className={`h-3.5 w-3.5 ${TONE[tone].text}`} />{title}{n !== undefined && <span className="text-zinc-600 tabular-nums">{n}</span>}{note && <span className="ml-auto text-[11px] font-normal text-zinc-500">{note}</span>}</h3>
      {children}
    </section>
  )
}

function EntityGroup({ icon, tone, title, items }: { icon: LucideIcon; tone: Tone; title: string; items: { k: string; label: string; to: string }[] }) {
  if (items.length === 0) return null
  return (
    <Group icon={icon} tone={tone} title={title} n={items.length}>
      <div className="flex flex-wrap gap-1.5">
        {items.map((x) => <Link key={x.k} to={x.to} className={`rounded-md px-2 py-0.5 text-xs ring-1 ring-inset hover:brightness-125 ${TONE[tone].pill}`}>{x.label}</Link>)}
      </div>
    </Group>
  )
}
