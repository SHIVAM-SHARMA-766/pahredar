import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import type { CSFElement } from '../api/types'
import { ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

const FUNC_TONE: Record<string, 'violet' | 'cyan' | 'amber' | 'red' | 'zinc'> = {
  GV: 'violet', ID: 'cyan', PR: 'amber', DE: 'zinc', RS: 'red', RC: 'cyan',
}
const FUNC_COLOR: Record<string, string> = {
  GV: 'border-l-violet-400', ID: 'border-l-cyan-400', PR: 'border-l-amber-400',
  DE: 'border-l-zinc-400', RS: 'border-l-rose-400', RC: 'border-l-emerald-400',
}

export function CsfContent() {
  const q = useQuery({ queryKey: ['csf'], queryFn: () => api.csf() })
  const [func, setFunc] = useState('')
  const [query, setQuery] = useState('')

  const functions = useMemo(() => (q.data?.items ?? []).filter((e) => e.kind === 'function'), [q.data])

  const stats = useMemo(() => {
    const items = q.data?.items ?? []
    return { cats: items.filter((e) => e.kind === 'category').length, subs: items.filter((e) => e.kind === 'subcategory').length }
  }, [q.data])

  const tree = useMemo(() => {
    const items = q.data?.items ?? []
    const cats = new Map<string, CSFElement[]>()
    const subs = new Map<string, CSFElement[]>()
    for (const e of items) {
      if (e.kind === 'category') { if (!cats.has(e.func)) cats.set(e.func, []); cats.get(e.func)!.push(e) }
      if (e.kind === 'subcategory') { if (!subs.has(e.parent ?? '')) subs.set(e.parent ?? '', []); subs.get(e.parent ?? '')!.push(e) }
    }
    return { cats, subs }
  }, [q.data])

  const ql = query.trim().toLowerCase()
  const match = (e: CSFElement) => !ql || e.id.toLowerCase().includes(ql) || e.title.toLowerCase().includes(ql) || (e.body ?? '').toLowerCase().includes(ql)

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/60 px-4 py-3">
        <p className="text-sm text-zinc-300">NIST Cybersecurity Framework 2.0 — organizes security outcomes into six functions that form a lifecycle: <strong className="text-violet-300">Govern</strong> your program, <strong className="text-cyan-300">Identify</strong> your risks, <strong className="text-amber-300">Protect</strong> your assets, <strong className="text-zinc-300">Detect</strong> threats, <strong className="text-rose-300">Respond</strong> to incidents and <strong className="text-emerald-300">Recover</strong> operations. Use it to assess your security posture at the outcome level, not individual findings.</p>
        {stats.cats > 0 && (
          <div className="mt-2.5 flex flex-wrap gap-3 text-xs">
            <span><span className="font-semibold text-zinc-200">6</span> <span className="text-zinc-500">functions</span></span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-200">{stats.cats}</span> <span className="text-zinc-500">categories</span></span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-200">{stats.subs}</span> <span className="text-zinc-500">subcategories</span></span>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <button onClick={() => setFunc('')} className={`rounded-lg px-2.5 py-1 text-xs transition-colors ${func === '' ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>All</button>
        {functions.map((f) => (
          <button key={f.id} onClick={() => setFunc(f.id)} title={f.title}
            className={`rounded-lg px-2.5 py-1 text-xs transition-colors ${func === f.id ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>
            {f.id} · {f.title}
          </button>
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
            <div key={f.id} className={`rounded-lg border border-zinc-800 border-l-[3px] bg-zinc-900/30 overflow-hidden ${FUNC_COLOR[f.id] ?? ''}`}>
              <div className="border-b border-zinc-800 bg-zinc-900/80 px-4 py-3">
                <div className="flex items-center gap-2">
                  <Tag tone={FUNC_TONE[f.id] ?? 'zinc'}>{f.id}</Tag>
                  <span className="text-sm font-semibold text-zinc-100">{f.title}</span>
                </div>
                {f.body && <p className="mt-1 text-sm leading-relaxed text-zinc-500">{f.body}</p>}
              </div>
              <div className="divide-y divide-zinc-800/50 px-4">
                {shownCats.map(({ cat, subs }) => (
                  <div key={cat.id} className="py-3">
                    <div className="flex flex-wrap items-baseline gap-2">
                      <span className="font-mono text-xs text-cyan-300">{cat.id}</span>
                      <span className="text-sm font-semibold text-zinc-200">{cat.title}</span>
                    </div>
                    {cat.body && <p className="mt-0.5 text-xs text-zinc-500">{cat.body}</p>}
                    {subs.length > 0 && (
                      <ul className="mt-2 space-y-1.5">
                        {subs.map((s) => (
                          <li key={s.id} className="flex gap-3 rounded-md px-2 py-1 hover:bg-zinc-800/30 text-sm">
                            <span className="w-20 shrink-0 font-mono text-xs text-zinc-600">{s.id}</span>
                            <span className="text-zinc-300">{s.body || s.title}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )
        })
      )}
    </div>
  )
}

export function CsfPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="NIST CSF 2.0"
        subtitle="Cybersecurity Framework 2.0 — six functions, categories and subcategories of security outcomes."
      />
      <CsfContent />
    </div>
  )
}
