import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { Advisory, NewsArticle } from '../api/types'
import { Card, ErrorBox, PageHeader, Pagination, SeverityBadge, Spinner, Tag } from '../components/ui'
import { relativeTime } from '../lib/format'
import type { Severity } from '../api/types'

// AdvisoriesPage is the security-advisory feed, in two tabs: GitHub Security
// Advisories (package/ecosystem, GHSA) and Vendor & CERT advisories (PSIRTs and
// national CERTs, from the feed pipeline) — so advisories are not just GitHub.

const PAGE = 50
const SEVS = ['', 'critical', 'high', 'medium', 'low'] as const

export function AdvisoriesPage() {
  const [tab, setTab] = useState<'ghsa' | 'vendor'>('ghsa')

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security advisories"
        subtitle="Security advisories from two sources: GitHub Security Advisories for open-source packages (GHSA), and vendor PSIRT and national-CERT advisories from the feed pipeline."
      />
      <div className="flex gap-1 border-b border-zinc-800 pb-2">
        <button onClick={() => setTab('ghsa')} className={`rounded-lg px-3 py-1.5 text-sm ${tab === 'ghsa' ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>GitHub (GHSA)</button>
        <button onClick={() => setTab('vendor')} className={`rounded-lg px-3 py-1.5 text-sm ${tab === 'vendor' ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>Vendor & CERT</button>
      </div>
      {tab === 'ghsa' ? <GhsaTab /> : <VendorTab />}
    </div>
  )
}

function GhsaTab() {
  const [severity, setSeverity] = useState('')
  const [ecosystem, setEcosystem] = useState('')
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)
  const list = useQuery({
    queryKey: ['advisories', severity, ecosystem, query, page],
    queryFn: () => api.advisories({ severity, ecosystem, q: query, limit: PAGE, offset: page * PAGE }),
  })
  const reset = (fn: () => void) => { fn(); setPage(0) }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex gap-1">
          {SEVS.map((sv) => (
            <button key={sv || 'all'} onClick={() => reset(() => setSeverity(sv))}
              className={`rounded-lg px-3 py-1.5 text-sm ${severity === sv ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>
              {sv ? sv[0].toUpperCase() + sv.slice(1) : 'All'}
            </button>
          ))}
        </div>
        <input value={ecosystem} onChange={(e) => reset(() => setEcosystem(e.target.value))} placeholder="ecosystem (npm, pip, Go…)"
          className="w-44 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600" />
        <form onSubmit={(e) => { e.preventDefault(); reset(() => setQuery(q)) }} className="flex-1">
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search summary, GHSA/CVE id or package…"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600" />
        </form>
      </div>
      <Card title={list.data ? `GitHub advisories (${list.data.total.toLocaleString()})` : 'GitHub advisories'}>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : (list.data?.items.length ?? 0) === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">No advisories{severity || ecosystem || query ? ' match these filters' : ' ingested yet — the GHSA feed syncs when a GitHub token is configured'}.</p>
        ) : (
          <>
            <ul className="divide-y divide-zinc-800">{list.data!.items.map((a) => <GhsaRow key={a.ghsa_id} a={a} />)}</ul>
            <div className="mt-4"><Pagination page={page + 1} pageSize={PAGE} total={list.data!.total} onPage={(p) => setPage(p - 1)} /></div>
          </>
        )}
      </Card>
    </div>
  )
}

function VendorTab() {
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)
  const list = useQuery({
    queryKey: ['vendor-advisories', query, page],
    queryFn: () => api.news({ kind: 'advisories', q: query || undefined, days: 0, cves: false, sort: 'newest', page, limit: 50 }),
  })

  return (
    <div className="space-y-4">
      <form onSubmit={(e) => { e.preventDefault(); setPage(1); setQuery(q) }}>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search vendor & CERT advisories…"
          className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600" />
      </form>
      <Card title={list.data ? `Vendor & CERT advisories (${list.data.total.toLocaleString()})` : 'Vendor & CERT advisories'}>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : (list.data?.items.length ?? 0) === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">No vendor or CERT advisories{query ? ' match' : ' yet'}.</p>
        ) : (
          <>
            <ul className="divide-y divide-zinc-800">{list.data!.items.map((a) => <VendorRow key={a.url} a={a} />)}</ul>
            <div className="mt-4"><Pagination page={page} pageSize={50} total={list.data!.total} onPage={setPage} /></div>
          </>
        )}
      </Card>
    </div>
  )
}

function GhsaRow({ a }: { a: Advisory }) {
  return (
    <li className="py-3">
      <div className="flex items-start gap-3">
        <SeverityBadge severity={(a.severity || 'none').toUpperCase() as Severity} />
        <div className="min-w-0 flex-1">
          <p className="text-sm text-zinc-200">{a.summary}</p>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-zinc-500">
            {a.url ? <a href={a.url} target="_blank" rel="noreferrer" className="font-mono hover:text-cyan-300">{a.ghsa_id}</a> : <span className="font-mono">{a.ghsa_id}</span>}
            {a.cve_id && <Link to={`/cves/${a.cve_id}`} className="font-mono text-cyan-300 hover:text-cyan-200">{a.cve_id}</Link>}
            {a.published && <span>{relativeTime(a.published)}</span>}
            {a.packages.slice(0, 4).map((p) => <Tag key={p} tone="zinc">{p}</Tag>)}
            {a.packages.length > 4 && <span>+{a.packages.length - 4} more</span>}
          </div>
        </div>
      </div>
    </li>
  )
}

function VendorRow({ a }: { a: NewsArticle }) {
  return (
    <li className="py-3">
      <a href={a.url} target="_blank" rel="noreferrer" className="text-sm font-medium text-zinc-100 hover:text-cyan-200">{a.title}</a>
      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-zinc-500">
        <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-zinc-300">{a.feed_name}</span>
        {a.feed_kind && <Tag tone={a.feed_kind === 'government' ? 'cyan' : 'violet'}>{a.feed_kind === 'government' ? 'CERT' : 'vendor'}</Tag>}
        {a.published && <span>{relativeTime(a.published)}</span>}
        {a.cve_ids.slice(0, 6).map((c) => <Link key={c} to={`/cves/${c}`} className="font-mono text-cyan-300 hover:text-cyan-200">{c}</Link>)}
        {a.cve_ids.length > 6 && <span>+{a.cve_ids.length - 6}</span>}
      </div>
    </li>
  )
}
