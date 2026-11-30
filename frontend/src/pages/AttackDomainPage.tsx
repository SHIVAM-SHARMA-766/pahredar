import { useQuery } from '@tanstack/react-query'
import { useMemo } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { AttackDomainTechnique } from '../api/types'
import { AttackTabs } from '../components/AttackTabs'
import { Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

// AttackDomainPage renders a non-Enterprise ATT&CK matrix (ICS or Mobile):
// tactics as columns, their techniques listed, each linking to its detail page.

const META: Record<string, { title: string; subtitle: string }> = {
  ics: {
    title: 'MITRE ATT&CK — ICS',
    subtitle: 'Adversary tactics and techniques against Industrial Control Systems (SCADA, PLCs, field devices). Describes behaviour in general, not attacks on any specific plant.',
  },
  mobile: {
    title: 'MITRE ATT&CK — Mobile',
    subtitle: 'Adversary tactics and techniques against mobile devices (Android and iOS) — device access, data collection and network effects.',
  },
}

export function AttackDomainPage({ domain }: { domain: 'ics' | 'mobile' }) {
  const matrix = useQuery({ queryKey: ['attack-domain', domain], queryFn: () => api.attackDomainMatrix(domain) })
  const meta = META[domain]

  const byTactic = useMemo(() => {
    const m = new Map<string, AttackDomainTechnique[]>()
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

  if (matrix.isPending) return <div className="space-y-6"><PageHeader title={meta.title} /><AttackTabs /><Spinner /></div>
  if (matrix.isError) return <div className="space-y-6"><PageHeader title={meta.title} /><AttackTabs /><ErrorBox error={matrix.error} /></div>

  const tactics = matrix.data!.tactics
  if (tactics.length === 0) {
    return (
      <div className="space-y-6">
        <PageHeader title={meta.title} />
        <AttackTabs />
        <Card><p className="py-8 text-center text-sm text-zinc-500">This matrix has not been ingested yet — it syncs with the other knowledge-base sources.</p></Card>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <PageHeader title={meta.title} subtitle={meta.subtitle} />
      <AttackTabs />
      <div className="overflow-x-auto pb-2">
        <div className="flex gap-2" style={{ minWidth: 'max-content' }}>
          {tactics.map((tac) => {
            const techs = byTactic.get(tac.shortname) ?? []
            return (
              <div key={tac.id} className="w-56 shrink-0">
                <div className="rounded-t-lg border border-zinc-800 bg-zinc-900 px-2 py-2">
                  <div className="truncate text-sm font-semibold text-zinc-100" title={tac.name}>{tac.name}</div>
                  <div className="text-[11px] text-zinc-500">{techs.length} techniques · {tac.id}</div>
                </div>
                <div className="space-y-1 rounded-b-lg border border-t-0 border-zinc-800 p-1">
                  {techs.map((t) => (
                    <Link
                      key={t.id}
                      to={`/attack/${domain}/techniques/${t.id}`}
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
