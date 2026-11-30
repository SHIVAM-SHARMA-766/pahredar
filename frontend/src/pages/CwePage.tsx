import { useQuery } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// CwePage is the Module 5 CWE explorer: the MITRE Common Weakness Enumeration
// (research view), searchable and ordered by matching-CVE count. Each weakness
// links to its own detail page.

export function CwePage() {
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const list = useQuery({ queryKey: ['cwes', query], queryFn: () => api.cwes(query) })

  return (
    <div className="space-y-6">
      <PageHeader
        title="CWE explorer"
        subtitle="MITRE Common Weakness Enumeration — the root weakness types that CVEs are classified under. Ordered by how many tracked CVEs reference each; open a weakness for its full description, consequences, mitigations and real-world examples."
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
              <li key={c.id}>
                <Link to={`/cwe/${c.id}`} className="group flex items-center gap-2 py-3">
                  <ChevronRight className="h-4 w-4 shrink-0 text-zinc-600 group-hover:text-zinc-400" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm text-cyan-300">{c.id}</span>
                      <span className="text-sm font-medium text-zinc-100 group-hover:text-cyan-200">{c.name}</span>
                      <Tag tone="zinc">{c.cve_count.toLocaleString()} CVEs</Tag>
                    </div>
                    {c.description && <p className="mt-1 line-clamp-1 text-xs text-zinc-500">{c.description}</p>}
                  </div>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  )
}
