import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import type { CSFElement } from '../api/types'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// CsfPage browses the NIST Cybersecurity Framework (CSF) 2.0 Core: six functions
// (Govern, Identify, Protect, Detect, Respond, Recover), each a tree of
// categories and subcategories. A compliance reference in the knowledge base.

const FUNC_TONE: Record<string, 'violet' | 'cyan' | 'amber' | 'red' | 'zinc'> = {
  GV: 'violet', ID: 'cyan', PR: 'amber', DE: 'zinc', RS: 'red', RC: 'cyan',
}

export function CsfPage() {
  const q = useQuery({ queryKey: ['csf'], queryFn: () => api.csf() })
  const [func, setFunc] = useState('')
  const [query, setQuery] = useState('')

  const functions = useMemo(() => (q.data?.items ?? []).filter((e) => e.kind === 'function'), [q.data])

  // Build function → categories → subcategories from the flat ordered list.
  const tree = useMemo(() => {
    const items = q.data?.items ?? []
    const byId = new Map(items.map((e) => [e.id, e]))
    const cats = new Map<string, CSFElement[]>() // function id → categories
    const subs = new Map<string, CSFElement[]>() // category id → subcategories
    for (const e of items) {
      if (e.kind === 'category') { if (!cats.has(e.func)) cats.set(e.func, []); cats.get(e.func)!.push(e) }
      if (e.kind === 'subcategory') { if (!subs.has(e.parent ?? '')) subs.set(e.parent ?? '', []); subs.get(e.parent ?? '')!.push(e) }
    }
    return { byId, cats, subs }
  }, [q.data])

  const ql = query.trim().toLowerCase()
  const match = (e: CSFElement) => !ql || e.id.toLowerCase().includes(ql) || e.title.toLowerCase().includes(ql) || (e.body ?? '').toLowerCase().includes(ql)

  return (
    <div className="space-y-6">
      <PageHeader
        title="NIST CSF 2.0"
        subtitle="The NIST Cybersecurity Framework 2.0 Core — six functions (Govern, Identify, Protect, Detect, Respond, Recover), each organised into categories and subcategories of outcomes. A compliance reference, not findings."
      />

      <div className="flex flex-wrap items-center gap-1.5">
        <button onClick={() => setFunc('')} className={`rounded-lg px-2.5 py-1 text-xs ${func === '' ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>All functions</button>
        {functions.map((f) => (
          <button key={f.id} onClick={() => setFunc(f.id)} title={f.title} className={`rounded-lg px-2.5 py-1 text-xs ${func === f.id ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>{f.id} {f.title}</button>
        ))}
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search…" className="ml-auto w-full max-w-xs rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600" />
      </div>

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : (
        functions.filter((f) => !func || f.id === func).map((f) => {
          const cats = (tree.cats.get(f.id) ?? [])
          const shownCats = cats.map((c) => ({ cat: c, subs: (tree.subs.get(c.id) ?? []).filter(match) }))
            .filter((x) => match(x.cat) || x.subs.length > 0)
          if (shownCats.length === 0) return null
          return (
            <Card key={f.id} title={`${f.id} · ${f.title}`}>
              <p className="mb-3 text-sm text-zinc-400">{f.body}</p>
              <div className="space-y-4">
                {shownCats.map(({ cat, subs }) => (
                  <div key={cat.id}>
                    <div className="flex flex-wrap items-baseline gap-2">
                      <span className="font-mono text-xs text-cyan-300">{cat.id}</span>
                      <span className="text-sm font-semibold text-zinc-200">{cat.title}</span>
                      <Tag tone={FUNC_TONE[f.id] ?? 'zinc'}>{f.id}</Tag>
                    </div>
                    {cat.body && <p className="mt-0.5 text-xs text-zinc-500">{cat.body}</p>}
                    <ul className="mt-2 space-y-1.5">
                      {subs.map((s) => (
                        <li key={s.id} className="flex gap-2 text-sm">
                          <span className="w-20 shrink-0 font-mono text-xs text-zinc-500">{s.id}</span>
                          <span className="text-zinc-300">{s.body || s.title}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </Card>
          )
        })
      )}
    </div>
  )
}
