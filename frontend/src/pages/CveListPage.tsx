import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AlertTriangle, FileText, Shield } from 'lucide-react'
import { useSearchParams } from 'react-router'
import { api } from '../api/client'
import { CveTable, type SortKey } from '../components/CveTable'
import { QueryBar } from '../components/QueryBar'
import { ErrorBox, PageHeader, Spinner } from '../components/ui'
import { fmtNumber } from '../lib/format'
import { severityFill } from '../lib/severity'
import { useOrigin } from '../lib/origin'
import { parseQuery } from '../lib/query'

const PAGE_SIZES = [50, 100, 250]
const DEFAULT_PAGE_SIZE = 50

export const VIEWS = [
  { key: 'all', label: 'All CVEs', sub: 'Full database', query: '', sort: null, hint: 'Every CVE in the CVE List, newest first.' },
  { key: 'kev', label: 'Known exploited', sub: 'CISA KEV', query: 'is:kev', sort: 'kev_added', hint: 'In the CISA Known Exploited Vulnerabilities catalog: attackers are using these now.' },
  { key: 'likely', label: 'Likely exploited', sub: 'EPSS > 10%', query: 'epss:>10 -is:kev', sort: 'epss', hint: 'Not yet in KEV but EPSS above 10%: likely to see exploitation in the next 30 days.' },
  { key: 'ransomware', label: 'Ransomware', sub: 'Campaigns', query: 'is:kev has:ransomware', sort: 'kev_added', hint: 'KEV entries CISA links to ransomware campaigns.' },
  { key: 'critical', label: 'Critical · 7d', sub: 'Recent high-risk', query: 'severity:critical age:<7', sort: null, hint: 'Critical CVEs published in the last week.' },
] as const

export function CveListPage() {
  const [params, setParams] = useSearchParams()
  useOrigin('CVE explorer')
  const query = params.get('query') ?? ''
  const parsed = parseQuery(query)
  const view = VIEWS.find((v) => v.query === query)

  const pickView = (v: (typeof VIEWS)[number]) => {
    const next = new URLSearchParams()
    if (v.query) next.set('query', v.query)
    if (v.sort) next.set('sort', v.sort)
    const size = params.get('page_size')
    if (size) next.set('page_size', size)
    setParams(next)
  }

  const submit = (q: string) => {
    const next = new URLSearchParams(params)
    if (q) next.set('query', q)
    else next.delete('query')
    next.delete('page')
    setParams(next)
  }

  return (
    <>
      <PageHeader title="CVE explorer" subtitle="Search every CVE in the CVE List, enriched with NVD, CISA KEV, EPSS, and public exploits." />

      <div className="mb-5 flex flex-wrap gap-1.5">
        {VIEWS.map((v) => (
          <button
            key={v.key}
            role="tab"
            aria-selected={view?.key === v.key}
            onClick={() => pickView(v)}
            className={`rounded-lg px-3.5 py-2 text-left transition-colors ${view?.key === v.key ? 'bg-cyan-500/10 ring-1 ring-cyan-400/30' : 'hover:bg-zinc-800/80'}`}
          >
            <span className={`block text-sm font-medium ${view?.key === v.key ? 'text-cyan-200' : 'text-zinc-300'}`}>{v.label}</span>
            <span className="block text-[11px] text-zinc-500">{v.sub}</span>
          </button>
        ))}
        {!view && (
          <span className="rounded-lg bg-cyan-500/10 px-3.5 py-2 text-left ring-1 ring-cyan-400/30">
            <span className="block text-sm font-medium text-cyan-200">Custom search</span>
            <span className="block text-[11px] text-zinc-500">Filtered results</span>
          </span>
        )}
      </div>

      {view && <p className="-mt-3 mb-4 text-xs text-zinc-500">{view.hint}</p>}

      <div className="space-y-4">
        <QueryBar value={query} onSubmit={submit} errors={parsed.errors} />
        <CveFacetBar filters={parsed.api} />
        <CveResults filters={parsed.api} view={params} onView={setParams} defaultSort={parsed.text ? 'relevance' : 'published'} />
      </div>
    </>
  )
}

export function CveResults({ filters, view, onView, defaultSort = 'published', title }: {
  filters: URLSearchParams
  view: URLSearchParams
  onView: (next: URLSearchParams) => void
  defaultSort?: string
  title?: string
}) {
  const page = Math.max(1, Number(view.get('page') ?? '1') || 1)
  const pageSize = PAGE_SIZES.includes(Number(view.get('page_size'))) ? Number(view.get('page_size')) : DEFAULT_PAGE_SIZE
  const sort = view.get('sort') ?? defaultSort
  const desc = view.get('order') !== 'asc'

  const apiParams = new URLSearchParams(filters)
  apiParams.set('sort', sort)
  if (!desc) apiParams.set('order', 'asc')
  apiParams.set('page', String(page))
  apiParams.set('page_size', String(pageSize))

  const result = useQuery({
    queryKey: ['cves', apiParams.toString()],
    queryFn: () => api.listCves(apiParams),
    placeholderData: keepPreviousData,
  })

  const update = (changes: Record<string, string | null>, resetPage = true) => {
    const next = new URLSearchParams(view)
    for (const [k, v] of Object.entries(changes)) {
      if (v == null) next.delete(k)
      else next.set(k, v)
    }
    if (resetPage) next.delete('page')
    onView(next)
  }
  const onSort = (k: SortKey) =>
    k === sort ? update({ order: desc ? 'asc' : null }) : update({ sort: k, order: null })
  const goto = (p: number) => {
    update({ page: p > 1 ? String(p) : null }, false)
    window.scrollTo({ top: 0 })
  }

  const total = result.data?.total ?? 0
  const lastPage = Math.max(1, Math.min(Math.ceil(total / pageSize), Math.floor(10000 / pageSize) + 1))

  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 px-4 py-3">
        <div className="flex items-center gap-3 text-sm">
          <FileText className="h-4 w-4 text-zinc-500" />
          {title && <span className="font-medium text-zinc-200">{title}</span>}
          {result.data && (
            <span className="text-zinc-400">
              <span className="font-semibold text-zinc-200 tabular-nums">{fmtNumber(total)}</span> CVE{total === 1 ? '' : 's'}
              <span className="mx-1.5 text-zinc-700">·</span>
              page <span className="tabular-nums">{fmtNumber(page)}</span> of <span className="tabular-nums">{fmtNumber(lastPage)}</span>
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[11px] font-medium tracking-wider text-zinc-600 uppercase">Rows</span>
          <div className="flex rounded-lg border border-zinc-800 p-0.5">
            {PAGE_SIZES.map((n) => (
              <button
                key={n}
                onClick={() => update({ page_size: n === DEFAULT_PAGE_SIZE ? null : String(n) })}
                className={`rounded-md px-2.5 py-1 text-xs tabular-nums transition-colors ${n === pageSize ? 'bg-cyan-500/10 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:text-zinc-200'}`}
              >
                {n}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="px-4 py-3">
        {result.isPending ? (
          <Spinner />
        ) : result.isError ? (
          <ErrorBox error={result.error} />
        ) : (
          <div className={result.isPlaceholderData ? 'opacity-60 transition-opacity' : 'transition-opacity'}>
            <CveTable items={result.data.items} sort={{ sort, desc, onSort }} />
            {lastPage > 1 && <Pager page={page} lastPage={lastPage} onPage={goto} />}
          </div>
        )}
      </div>
    </div>
  )
}

function pageWindow(page: number, last: number): (number | '...')[] {
  const pages = new Set([1, last, page - 2, page - 1, page, page + 1, page + 2])
  const sorted = [...pages].filter((p) => p >= 1 && p <= last).sort((a, b) => a - b)
  const out: (number | '...')[] = []
  sorted.forEach((p, i) => {
    if (i > 0 && p - sorted[i - 1] > 1) out.push('...')
    out.push(p)
  })
  return out
}

function Pager({ page, lastPage, onPage }: { page: number; lastPage: number; onPage: (p: number) => void }) {
  return (
    <nav className="mt-4 flex flex-wrap items-center justify-center gap-1" aria-label="Pagination">
      <button
        className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400 transition-colors hover:bg-zinc-800 hover:text-zinc-200 disabled:opacity-30 disabled:hover:bg-transparent"
        disabled={page <= 1}
        onClick={() => onPage(page - 1)}
      >
        Previous
      </button>
      {pageWindow(page, lastPage).map((p, i) =>
        p === '...' ? (
          <span key={`gap-${i}`} className="px-1.5 text-xs text-zinc-600">...</span>
        ) : (
          <button
            key={p}
            onClick={() => onPage(p)}
            aria-current={p === page ? 'page' : undefined}
            className={`min-w-[2rem] rounded-lg px-2.5 py-1.5 text-xs tabular-nums transition-colors ${p === page ? 'bg-cyan-500/10 text-cyan-200 ring-1 ring-cyan-400/30' : 'border border-zinc-800 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200'}`}
          >
            {p.toLocaleString()}
          </button>
        ),
      )}
      <button
        className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400 transition-colors hover:bg-zinc-800 hover:text-zinc-200 disabled:opacity-30 disabled:hover:bg-transparent"
        disabled={page >= lastPage}
        onClick={() => onPage(page + 1)}
      >
        Next
      </button>
    </nav>
  )
}


const SEVERITY_SEGMENTS: { key: string; label: string; fill: string }[] = [
  { key: 'CRITICAL', label: 'Critical', fill: severityFill.CRITICAL },
  { key: 'HIGH', label: 'High', fill: severityFill.HIGH },
  { key: 'MEDIUM', label: 'Medium', fill: severityFill.MEDIUM },
  { key: 'LOW', label: 'Low', fill: severityFill.LOW },
  { key: 'OTHER', label: 'Unscored', fill: 'var(--sev-other)' },
]

function CveFacetBar({ filters }: { filters: URLSearchParams }) {
  const key = filters.toString()
  const q = useQuery({
    queryKey: ['cve-facets', key],
    queryFn: () => api.cveFacets(filters),
    placeholderData: keepPreviousData,
    staleTime: 60_000,
  })
  const f = q.data
  if (q.isError) return null
  const total = f?.total ?? 0
  const segments = f ? SEVERITY_SEGMENTS.map((s) => ({ ...s, n: f.severity[s.key] ?? 0 })).filter((s) => s.n > 0) : []
  const kevCount = f?.kev ?? 0
  const kevPct = total ? Math.round((kevCount / total) * 100) : 0

  return (
    <div className={`grid gap-3 sm:grid-cols-[1fr_auto] ${q.isPlaceholderData ? 'opacity-60' : ''}`}>
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="flex items-start gap-4">
          <div className="shrink-0">
            <div className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-cyan-400/60" />
              <div className="font-mono text-3xl font-bold tracking-tight text-white tabular-nums">{fmtNumber(total)}</div>
            </div>
            <div className="mt-0.5 text-[11px] font-medium tracking-wider text-zinc-500 uppercase">matching CVEs</div>
          </div>
        </div>

        {total > 0 && (
          <div className="mt-4">
            <div className="flex h-3 overflow-hidden rounded-full bg-zinc-800/60">
              {segments.map((s) => (
                <div
                  key={s.key}
                  className="h-full transition-all duration-300"
                  style={{ width: `${(s.n / total) * 100}%`, background: s.fill, marginRight: 2 }}
                  title={`${s.label}: ${fmtNumber(s.n)}`}
                />
              ))}
            </div>
            <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1.5">
              {segments.map((s) => (
                <div key={s.key} className="flex items-center gap-2 text-xs">
                  <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: s.fill }} />
                  <span className="text-zinc-500">{s.label}</span>
                  <span className="font-semibold text-zinc-200 tabular-nums">{fmtNumber(s.n)}</span>
                </div>
              ))}
            </div>
          </div>
        )}
        {total === 0 && !q.isPending && (
          <p className="mt-3 text-sm text-zinc-500">No CVEs match this query.</p>
        )}
        {total === 0 && q.isPending && (
          <p className="mt-3 text-sm text-zinc-500">Summarising...</p>
        )}
      </div>

      <div className="flex gap-3 sm:flex-col sm:justify-center">
        <div className="flex-1 rounded-xl border border-red-500/20 bg-red-500/[0.06] px-4 py-3 sm:min-w-[140px]">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-red-400/70" />
            <span className="text-[10px] font-semibold tracking-wider text-red-300/60 uppercase">CISA KEV</span>
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-red-300 tabular-nums">{fmtNumber(kevCount)}</div>
          {total > 0 && kevCount > 0 && (
            <div className="mt-0.5 text-[11px] text-red-300/50 tabular-nums">{kevPct}% of results</div>
          )}
        </div>
      </div>
    </div>
  )
}
