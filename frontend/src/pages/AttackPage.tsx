import { useQuery } from '@tanstack/react-query'
import { useMemo } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { AttackTechnique } from '../api/types'
import { AttackTabs } from '../components/AttackTabs'
import { Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

// AttackPage is the Module 5 MITRE ATT&CK Enterprise matrix explorer: tactics as
// columns (each its own page), their techniques listed (each its own page).

export function AttackPage() {
  const matrix = useQuery({ queryKey: ['attack-matrix'], queryFn: () => api.attackMatrix() })

  const byTactic = useMemo(() => {
    const m = new Map<string, AttackTechnique[]>()
    for (const t of matrix.data?.techniques ?? []) {
      if (t.is_sub) continue
      for (const tac of t.tactics) {
        if (!m.has(tac)) m.set(tac, [])
        m.get(tac)!.push(t)
      }
    }
    for (const list of m.values()) list.sort((a, b) => a.name.localeCompare(b.name))
    return m
  }, [matrix.data])

  if (matrix.isPending) return <div className="space-y-6"><PageHeader title="MITRE ATT&CK" /><Spinner /></div>
  if (matrix.isError) return <div className="space-y-6"><PageHeader title="MITRE ATT&CK" /><ErrorBox error={matrix.error} /></div>

  const tactics = matrix.data!.tactics
  if (tactics.length === 0) {
    return (
      <div className="space-y-6">
        <PageHeader title="MITRE ATT&CK" />
        <Card><p className="py-8 text-center text-sm text-zinc-500">The ATT&CK matrix has not been ingested yet — it syncs with the other knowledge-base sources.</p></Card>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="MITRE ATT&CK — Enterprise"
        subtitle="Adversary tactics (columns) and the techniques used to achieve them. Open a tactic or technique for its details, mitigations and the tracked CVEs mapped to it. ATT&CK describes adversary behaviour in general, not attacks against any specific system."
      />
      <AttackTabs />
      <div className="overflow-x-auto pb-2">
        <div className="flex gap-2" style={{ minWidth: 'max-content' }}>
          {tactics.map((tac) => {
            const techs = byTactic.get(tac.shortname) ?? []
            return (
              <div key={tac.id} className="w-56 shrink-0">
                <Link to={`/attack/tactics/${tac.id}`} className="block rounded-t-lg border border-zinc-800 bg-zinc-900 px-2 py-2 hover:bg-zinc-800">
                  <div className="truncate text-sm font-semibold text-zinc-100" title={tac.name}>{tac.name}</div>
                  <div className="text-[11px] text-zinc-500">{techs.length} techniques · {tac.id}</div>
                </Link>
                <div className="space-y-1 rounded-b-lg border border-t-0 border-zinc-800 p-1">
                  {techs.map((t) => (
                    <Link
                      key={t.id}
                      to={`/attack/techniques/${t.id}`}
                      className="block truncate rounded px-2 py-1 text-xs text-zinc-300 hover:bg-zinc-800 hover:text-cyan-200"
                      title={t.name}
                    >
                      {t.name}
                    </Link>
                  ))}
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
