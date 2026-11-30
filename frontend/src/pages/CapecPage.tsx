import { useQuery } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'
import { capecSeverityTone } from '../lib/capec'

// CapecPage is the CAPEC explorer: MITRE's Common Attack Pattern Enumeration and
// Classification — the "how" that sits between a weakness (CWE) and an adversary
// technique (ATT&CK). Searchable, ordered by severity; each pattern links to its
// own detail page.

export function CapecPage() {
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const list = useQuery({ queryKey: ['capec', query], queryFn: () => api.capec(query) })

  return (
    <div className="space-y-6">
      <PageHeader
        title="CAPEC attack patterns"
        subtitle="MITRE Common Attack Pattern Enumeration and Classification — the methods adversaries use to exploit weaknesses. Each pattern links the weaknesses it abuses (CWE) to the techniques it maps to (ATT&CK). Ordered by severity; open one for its prerequisites, execution flow, indicators and mitigations."
      />
      <form onSubmit={(e) => { e.preventDefault(); setQuery(q) }}>
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search by CAPEC id or name (e.g. 66, SQL injection, buffer overflow)…"
          className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600"
        />
      </form>

      <Card title={list.data ? `Attack patterns (${list.data.items.length})` : 'Attack patterns'}>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : list.data!.items.length === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">No patterns match “{query}”.</p>
        ) : (
          <ul className="divide-y divide-zinc-800">
            {list.data!.items.map((c) => (
              <li key={c.id}>
                <Link to={`/capec/${c.id}`} className="group flex items-center gap-2 py-3">
                  <ChevronRight className="h-4 w-4 shrink-0 text-zinc-600 group-hover:text-zinc-400" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm text-cyan-300">{c.id}</span>
                      <span className="text-sm font-medium text-zinc-100 group-hover:text-cyan-200">{c.name}</span>
                      {c.severity && <Tag tone={capecSeverityTone(c.severity)}>{c.severity}</Tag>}
                      {c.abstraction && <span className="text-xs text-zinc-500">{c.abstraction}</span>}
                      {c.cwe_count > 0 && <Tag tone="zinc">{c.cwe_count} CWE</Tag>}
                      {c.attack_count > 0 && <Tag tone="violet">{c.attack_count} ATT&CK</Tag>}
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
