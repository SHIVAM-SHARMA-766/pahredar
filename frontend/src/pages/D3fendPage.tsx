import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { D3fendTechnique } from '../api/types'
import { Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

// D3fendPage is the MITRE D3FEND knowledge base: the defensive counterpart to
// ATT&CK. Seven defensive tactics (Model → Restore), each a tree of techniques.
// Laid out as the D3FEND matrix; every technique links to its detail page.

const TACTICS = ['Model', 'Harden', 'Detect', 'Isolate', 'Deceive', 'Evict', 'Restore']

const TACTIC_BLURB: Record<string, string> = {
  Model: 'Inventory and map the system and its risks.',
  Harden: 'Raise the cost of attack before it happens.',
  Detect: 'Identify adversary activity.',
  Isolate: 'Create barriers between resources.',
  Deceive: 'Advertise, entice and expose adversaries.',
  Evict: 'Remove an adversary from the environment.',
  Restore: 'Return the system to a known-good state.',
}

export function D3fendPage() {
  const q = useQuery({ queryKey: ['d3fend'], queryFn: () => api.d3fend() })
  const [query, setQuery] = useState('')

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

  return (
    <div className="space-y-6">
      <PageHeader
        title="MITRE D3FEND"
        subtitle="The defensive counterpart to ATT&CK — a knowledge base of cybersecurity countermeasures. Seven defensive tactics, each a tree of techniques with definitions. Open a technique for its definition and sub-techniques."
      />
      <input
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        placeholder="Filter techniques by name or id (e.g. encryption, D3-NTA)…"
        className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600"
      />

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7">
          {TACTICS.map((tactic) => {
            const b = byTactic[tactic]
            return (
              <div key={tactic} className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-2">
                <div className="mb-2 px-1">
                  <h2 className="text-sm font-semibold text-emerald-300">{tactic}</h2>
                  <p className="mt-0.5 text-[11px] leading-tight text-zinc-500">{TACTIC_BLURB[tactic]}</p>
                </div>
                <div className="space-y-2">
                  {b.branches.map((branch) => {
                    const kids = (b.children[branch.id] ?? []).filter(match)
                    const branchHit = match(branch)
                    if (!branchHit && kids.length === 0) return null
                    return (
                      <div key={branch.id} className="rounded-md bg-zinc-900 p-1.5">
                        <Link to={`/d3fend/${branch.id}`} className="block px-1 text-xs font-medium text-zinc-200 hover:text-emerald-200">{branch.name}</Link>
                        {kids.length > 0 && (
                          <ul className="mt-1 space-y-0.5">
                            {kids.map((k) => (
                              <li key={k.id}>
                                <Link to={`/d3fend/${k.id}`} className="block rounded px-1 py-0.5 text-[11px] text-zinc-400 hover:bg-zinc-800 hover:text-emerald-200">{k.name}</Link>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )
                  })}
                </div>
              </div>
            )
          })}
        </div>
      )}

      <Card title="About D3FEND">
        <p className="text-sm text-zinc-400">
          D3FEND is a knowledge graph of defensive techniques maintained by MITRE, funded by the NSA. It complements ATT&CK: where ATT&CK catalogues what adversaries do, D3FEND catalogues the countermeasures that model, harden, detect, isolate, deceive against, evict and restore from them.{' '}
          <a href="https://d3fend.mitre.org/" target="_blank" rel="noreferrer" className="text-cyan-300 hover:text-cyan-200">d3fend.mitre.org →</a>
        </p>
      </Card>
    </div>
  )
}
