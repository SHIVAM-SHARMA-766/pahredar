import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import type { MASVSControl } from '../api/types'
import { Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

// MasvsPage browses the OWASP MASVS (Mobile Application Security Verification
// Standard) — control groups, each with verification controls.

export function MasvsPage() {
  const q = useQuery({ queryKey: ['masvs'], queryFn: () => api.masvs() })
  const [query, setQuery] = useState('')

  const groups = useMemo(() => {
    const ql = query.trim().toLowerCase()
    const items = (q.data?.items ?? []).filter((c) => !ql || c.id.toLowerCase().includes(ql) || c.statement.toLowerCase().includes(ql) || (c.description ?? '').toLowerCase().includes(ql))
    const out: { id: string; title: string; controls: MASVSControl[] }[] = []
    for (const c of items) {
      let g = out[out.length - 1]
      if (!g || g.id !== c.group_id) { g = { id: c.group_id, title: c.group_title, controls: [] }; out.push(g) }
      g.controls.push(c)
    }
    return out
  }, [q.data, query])

  return (
    <div className="space-y-6">
      <PageHeader
        title="OWASP MASVS"
        subtitle="The OWASP Mobile Application Security Verification Standard (v2) — the mobile counterpart to ASVS, organised into control groups (Storage, Crypto, Auth, Network, Platform, Code, Resilience, Privacy). Reference content, not findings."
      />
      <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search controls…" className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600" />

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : groups.length === 0 ? (
        <Card><p className="py-8 text-center text-sm text-zinc-500">No controls match.</p></Card>
      ) : (
        groups.map((g) => (
          <Card key={g.id} title={`${g.id} · ${g.title}`}>
            <ul className="space-y-3">
              {g.controls.map((c) => (
                <li key={c.id}>
                  <div className="flex flex-wrap items-baseline gap-2">
                    <span className="font-mono text-xs text-cyan-300">{c.id}</span>
                    <span className="text-sm font-medium text-zinc-100">{c.statement}</span>
                  </div>
                  {c.description && <p className="mt-0.5 text-xs text-zinc-500">{c.description}</p>}
                </li>
              ))}
            </ul>
          </Card>
        ))
      )}
    </div>
  )
}
