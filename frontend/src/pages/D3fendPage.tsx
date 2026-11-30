import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { D3fendTechnique } from '../api/types'
import { ErrorBox, PageHeader, Spinner } from '../components/ui'

const TACTICS = ['Model', 'Harden', 'Detect', 'Isolate', 'Deceive', 'Evict', 'Restore']

const TACTIC_META: Record<string, { blurb: string; color: string; bg: string }> = {
  Model:   { blurb: 'Inventory and map your systems and their risks', color: 'text-sky-300', bg: 'bg-sky-500/10' },
  Harden:  { blurb: 'Raise the cost of attack before it happens', color: 'text-emerald-300', bg: 'bg-emerald-500/10' },
  Detect:  { blurb: 'Identify adversary activity in your environment', color: 'text-amber-300', bg: 'bg-amber-500/10' },
  Isolate: { blurb: 'Create barriers between resources', color: 'text-violet-300', bg: 'bg-violet-500/10' },
  Deceive: { blurb: 'Lure, entice and expose adversaries', color: 'text-rose-300', bg: 'bg-rose-500/10' },
  Evict:   { blurb: 'Remove an adversary from the environment', color: 'text-orange-300', bg: 'bg-orange-500/10' },
  Restore: { blurb: 'Return systems to a known-good state', color: 'text-cyan-300', bg: 'bg-cyan-500/10' },
}

export function D3fendPage() {
  const q = useQuery({ queryKey: ['d3fend'], queryFn: () => api.d3fend() })
  const [query, setQuery] = useState('')
  const [expanded, setExpanded] = useState<Set<string>>(new Set(TACTICS))

  const byTactic = useMemo(() => {
    const items = q.data?.items ?? []
    const map: Record<string, { branches: D3fendTechnique[]; children: Record<string, D3fendTechnique[]> }> = {}
    for (const t of TACTICS) map[t] = { branches: [], children: {} }
    for (const it of items) {
      const bucket = map[it.tactic]
      if (!bucket) continue
      if (it.is_branch) bucket.branches.push(it)
      else (bucket.children[it.parent ?? ''] ??= []).push(it)
    }
    return map
  }, [q.data])

  const ql = query.trim().toLowerCase()
  const match = (t: D3fendTechnique) => !ql || t.name.toLowerCase().includes(ql) || t.id.toLowerCase().includes(ql)

  const toggle = (tactic: string) => setExpanded((prev) => {
    const next = new Set(prev)
    if (next.has(tactic)) next.delete(tactic); else next.add(tactic)
    return next
  })

  const totalTechniques = q.data?.items.filter((t) => !t.is_branch).length ?? 0

  return (
    <div className="space-y-6">
      <PageHeader
        title="MITRE D3FEND"
        subtitle="A knowledge base of cybersecurity countermeasures — the defensive counterpart to ATT&CK."
      />

      <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-4 py-3">
        <p className="text-sm text-zinc-300">D3FEND catalogs <strong className="text-emerald-300">what defenders do</strong>, organised into 7 defensive tactics. Where ATT&CK describes adversary behaviour, D3FEND describes the countermeasures — from modelling to hardening to detection to recovery. Open a technique to see its definition and the ATT&CK techniques it counters.</p>
        {totalTechniques > 0 && (
          <div className="mt-2.5 flex flex-wrap gap-3 text-xs">
            <span><span className="font-semibold text-zinc-200">7</span> <span className="text-zinc-500">tactics</span></span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-200">{totalTechniques}</span> <span className="text-zinc-500">techniques</span></span>
          </div>
        )}
      </div>

      <input
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        placeholder="Filter techniques by name or id (e.g. encryption, D3-NTA)…"
        className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600"
      />

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : (
        <div className="space-y-3">
          {TACTICS.map((tactic) => {
            const b = byTactic[tactic]
            const meta = TACTIC_META[tactic]
            const isOpen = expanded.has(tactic)
            const matchedBranches = b.branches.filter((br) => {
              const kids = (b.children[br.id] ?? []).filter(match)
              return match(br) || kids.length > 0
            })
            if (ql && matchedBranches.length === 0) return null

            return (
              <div key={tactic} className="rounded-lg border border-zinc-800 bg-zinc-900/30 overflow-hidden">
                <button onClick={() => toggle(tactic)} className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-zinc-800/30">
                  <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${meta.bg}`}>
                    <span className={`text-sm font-bold ${meta.color}`}>{tactic[0]}</span>
                  </span>
                  <div className="flex-1">
                    <div className="flex items-center gap-2">
                      <span className={`text-sm font-semibold ${meta.color}`}>{tactic}</span>
                      <span className="text-xs text-zinc-600">{b.branches.reduce((n, br) => n + (b.children[br.id]?.length ?? 0), 0)} techniques</span>
                    </div>
                    <p className="text-xs text-zinc-500">{meta.blurb}</p>
                  </div>
                  <svg className={`h-4 w-4 shrink-0 text-zinc-600 transition-transform ${isOpen ? 'rotate-90' : ''}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="m9 18 6-6-6-6" /></svg>
                </button>

                {isOpen && (
                  <div className="border-t border-zinc-800/50 px-4 pb-3 pt-1">
                    {(ql ? matchedBranches : b.branches).map((branch) => {
                      const kids = (b.children[branch.id] ?? []).filter(match)
                      if (ql && !match(branch) && kids.length === 0) return null
                      return (
                        <div key={branch.id} className="mt-2">
                          <Link to={`/d3fend/${branch.id}`} className={`text-xs font-semibold uppercase tracking-wide hover:text-emerald-200 ${meta.color}`}>{branch.name}</Link>
                          {kids.length > 0 && (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {kids.map((k) => (
                                <Link key={k.id} to={`/d3fend/${k.id}`}
                                  className="rounded bg-zinc-800/60 px-2 py-1 text-xs text-zinc-300 transition-colors hover:bg-zinc-700 hover:text-emerald-200">
                                  {k.name}
                                </Link>
                              ))}
                            </div>
                          )}
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
