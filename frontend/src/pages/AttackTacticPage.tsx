import { useQuery } from '@tanstack/react-query'
import { useMemo } from 'react'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

// AttackTacticPage is the dedicated page for one ATT&CK tactic
// (/attack/tactics/:id): the adversary goal and the techniques that achieve it.

export function AttackTacticPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-matrix'], queryFn: () => api.attackMatrix() })

  const tactic = q.data?.tactics.find((t) => t.id === id)
  const techniques = useMemo(() => {
    if (!q.data || !tactic) return []
    return q.data.techniques
      .filter((t) => !t.is_sub && t.tactics.includes(tactic.shortname))
      .sort((a, b) => a.name.localeCompare(b.name))
  }, [q.data, tactic])

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return (
    <div className="space-y-4"><Breadcrumbs items={[{ label: 'ATT&CK', to: '/attack' }, { label: id }]} /><ErrorBox error={q.error} /></div>
  )
  if (!tactic) return (
    <div className="space-y-4"><Breadcrumbs items={[{ label: 'ATT&CK', to: '/attack' }, { label: id }]} /><Card><p className="py-8 text-center text-sm text-zinc-500">Unknown tactic.</p></Card></div>
  )

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'MITRE ATT&CK', to: '/attack' }, { label: tactic.id }]} />
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{tactic.id}</span>
          <h1 className="text-2xl font-bold text-white">{tactic.name}</h1>
        </div>
        {tactic.description && <p className="mt-2 text-sm text-zinc-300">{tactic.description}</p>}
        {tactic.url && <a href={tactic.url} target="_blank" rel="noreferrer" className="mt-1 inline-block text-xs text-cyan-300 hover:text-cyan-200">attack.mitre.org →</a>}
      </div>

      <Card title={`Techniques (${techniques.length})`}>
        <ul className="grid gap-1 sm:grid-cols-2">
          {techniques.map((t) => (
            <li key={t.id}>
              <Link to={`/attack/techniques/${t.id}`} className="flex items-center gap-2 rounded px-2 py-1.5 text-sm hover:bg-zinc-800 hover:text-cyan-200">
                <span className="font-mono text-xs text-zinc-500">{t.id}</span>
                <span className="truncate text-zinc-200">{t.name}</span>
              </Link>
            </li>
          ))}
        </ul>
      </Card>
    </div>
  )
}
