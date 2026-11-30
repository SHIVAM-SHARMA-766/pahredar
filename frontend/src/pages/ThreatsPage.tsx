import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../api/client'
import type { IOC } from '../api/types'
import { Card, ErrorBox, PageHeader, Pagination, Spinner, Stat, Tag } from '../components/ui'
import { relativeTime } from '../lib/format'

// ThreatsPage is the Module 2 IOC feed: malicious IPs, domains, URLs and file
// hashes ingested from public threat-intel feeds (abuse.ch Feodo / ThreatFox),
// with source attribution, malware/threat context and freshness.

const PAGE = 50
const TYPES = ['', 'ip', 'domain', 'url', 'hash'] as const
const typeTone: Record<string, 'red' | 'amber' | 'cyan' | 'violet' | 'zinc'> = { ip: 'red', domain: 'amber', url: 'violet', hash: 'cyan' }

export function ThreatsPage() {
  const [type, setType] = useState('')
  const [source, setSource] = useState('')
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)

  const stats = useQuery({ queryKey: ['threat-stats'], queryFn: () => api.threatStats() })
  const list = useQuery({
    queryKey: ['threats', type, source, query, page],
    queryFn: () => api.threats({ type, source, q: query, limit: PAGE, offset: page * PAGE }),
  })

  const reset = (fn: () => void) => { fn(); setPage(0) }
  const sources = Object.keys(stats.data?.by_source ?? {}).sort()

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat intelligence"
        subtitle="Indicators of compromise from public feeds (abuse.ch Feodo Tracker, ThreatFox). Each indicator keeps its source, malware/threat context and freshness — a single report does not make a value malicious; weigh confidence and recency."
      />

      {/* Stats */}
      {stats.data && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          <Stat label="Total indicators" value={stats.data.total.toLocaleString()} />
          {(['ip', 'domain', 'url', 'hash'] as const).map((t) => (
            <Stat key={t} label={t.toUpperCase()} value={(stats.data!.by_type[t] ?? 0).toLocaleString()} swatch={swatch[t]} />
          ))}
        </div>
      )}

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex gap-1">
          {TYPES.map((t) => (
            <button
              key={t || 'all'}
              onClick={() => reset(() => setType(t))}
              className={`rounded-lg px-3 py-1.5 text-sm ${type === t ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}
            >
              {t ? t.toUpperCase() : 'All'}
            </button>
          ))}
        </div>
        <select value={source} onChange={(e) => reset(() => setSource(e.target.value))} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-300">
          <option value="">All sources</option>
          {sources.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <form onSubmit={(e) => { e.preventDefault(); reset(() => setQuery(q)) }} className="flex-1">
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search value or malware…"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600"
          />
        </form>
      </div>

      <Card title={list.data ? `Indicators (${list.data.total.toLocaleString()})` : 'Indicators'}>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : (list.data?.items.length ?? 0) === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">
            No indicators{type || source || query ? ' match these filters' : ' ingested yet — the feed syncs hourly when an abuse.ch Auth-Key is configured'}.
          </p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-zinc-800 text-left text-xs text-zinc-500">
                    <th className="py-2 pr-3 font-medium">Type</th>
                    <th className="py-2 pr-3 font-medium">Indicator</th>
                    <th className="py-2 pr-3 font-medium">Malware</th>
                    <th className="py-2 pr-3 font-medium">Threat</th>
                    <th className="py-2 pr-3 font-medium">Source</th>
                    <th className="py-2 pr-3 font-medium">Conf.</th>
                    <th className="py-2 font-medium">Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {list.data!.items.map((i) => <Row key={i.id} ioc={i} />)}
                </tbody>
              </table>
            </div>
            <div className="mt-4">
              <Pagination page={page + 1} pageSize={PAGE} total={list.data!.total} onPage={(p) => setPage(p - 1)} />
            </div>
          </>
        )}
      </Card>
    </div>
  )
}

function Row({ ioc }: { ioc: IOC }) {
  return (
    <tr className="border-b border-zinc-900 hover:bg-zinc-900/40">
      <td className="py-2 pr-3"><Tag tone={typeTone[ioc.type] ?? 'zinc'}>{ioc.type}</Tag></td>
      <td className="max-w-[22rem] truncate py-2 pr-3 font-mono text-xs text-zinc-200" title={ioc.value}>
        {ioc.reference ? <a href={ioc.reference} target="_blank" rel="noreferrer" className="hover:text-cyan-300">{ioc.value}</a> : ioc.value}
      </td>
      <td className="py-2 pr-3 text-zinc-300">{ioc.malware || <span className="text-zinc-600">—</span>}</td>
      <td className="py-2 pr-3 text-xs text-zinc-500">{ioc.threat_type || '—'}</td>
      <td className="py-2 pr-3"><span className="text-xs text-zinc-400">{ioc.source}</span></td>
      <td className="py-2 pr-3 text-xs text-zinc-400">{ioc.confidence ? `${ioc.confidence}%` : '—'}</td>
      <td className="py-2 text-xs text-zinc-500">{ioc.last_seen ? relativeTime(ioc.last_seen) : '—'}</td>
    </tr>
  )
}

const swatch: Record<string, string> = { ip: 'bg-red-400', domain: 'bg-amber-400', url: 'bg-violet-400', hash: 'bg-cyan-400' }
