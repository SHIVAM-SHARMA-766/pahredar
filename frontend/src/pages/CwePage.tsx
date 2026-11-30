import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { explorerLink } from '../lib/query'
import { Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

// CwePage is the Module 5 CWE explorer: the MITRE Common Weakness Enumeration
// (research view), searchable, ordered by how many tracked CVEs reference each
// weakness, with a deep-link into the CVE explorer per weakness.

export function CwePage() {
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const list = useQuery({ queryKey: ['cwes', query], queryFn: () => api.cwes(query) })

  return (
    <div className="space-y-6">
      <PageHeader
        title="CWE explorer"
        subtitle="MITRE Common Weakness Enumeration — the software/hardware weakness types CVEs are classified under. Ordered by how many tracked CVEs reference each; click a weakness to see its CVEs."
      />
      <form onSubmit={(e) => { e.preventDefault(); setQuery(q) }}>
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search by CWE id or name (e.g. 79, injection, authentication)…"
          className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600"
        />
      </form>

      <Card title={list.data ? `Weaknesses (${list.data.items.length})` : 'Weaknesses'}>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : list.data!.items.length === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">No weaknesses match “{query}”.</p>
        ) : (
          <ul className="divide-y divide-zinc-800">
            {list.data!.items.map((c) => (
              <li key={c.id} className="py-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm text-cyan-300">{c.id}</span>
                      <span className="text-sm font-medium text-zinc-100">{c.name}</span>
                    </div>
                    {c.description && <p className="mt-1 line-clamp-2 text-xs text-zinc-500">{c.description}</p>}
                  </div>
                  <Link
                    to={explorerLink(`cwe:${c.id}`)}
                    className="shrink-0 rounded-md border border-zinc-700 px-2 py-1 text-xs text-zinc-300 hover:bg-zinc-800 hover:text-cyan-200"
                    title={`See CVEs classified ${c.id}`}
                  >
                    {c.cve_count.toLocaleString()} CVE{c.cve_count === 1 ? '' : 's'} →
                  </Link>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  )
}
