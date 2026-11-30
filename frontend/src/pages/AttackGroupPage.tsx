import { useQuery } from '@tanstack/react-query'
import { useParams } from 'react-router'
import { api } from '../api/client'
import { useAttackNames } from '../lib/attack'
import { RefList } from '../components/AttackRefs'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// AttackGroupPage: one ATT&CK threat-actor group (/attack/groups/:id) — its
// aliases, the techniques it uses and the software it employs.

export function AttackGroupPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-group', id], queryFn: () => api.attackGroup(id) })
  const names = useAttackNames()

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return <div className="space-y-4"><Breadcrumbs items={[{ label: 'Groups', to: '/attack/groups' }, { label: id }]} /><ErrorBox error={q.error} /></div>
  const g = q.data!

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'ATT&CK Groups', to: '/attack/groups' }, { label: g.id }]} />
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{g.id}</span>
          <h1 className="text-2xl font-bold text-white">{g.name}</h1>
          {g.url && <a href={g.url} target="_blank" rel="noreferrer" className="text-xs text-cyan-300 hover:text-cyan-200">attack.mitre.org →</a>}
        </div>
        {g.aliases.length > 1 && (
          <div className="mt-2 flex flex-wrap gap-1">
            {g.aliases.filter((a) => a !== g.name).map((a) => <Tag key={a} tone="zinc">{a}</Tag>)}
          </div>
        )}
      </div>
      {g.description && <Card title="Description"><p className="text-sm whitespace-pre-line text-zinc-300">{g.description}</p></Card>}
      <AttackHeatmap highlight={g.techniques} caption={`Techniques used by ${g.name}`} />
      <RefList title="Techniques used" ids={g.techniques} names={names.technique} to="/attack/techniques" />
      <RefList title="Software used" ids={g.software} names={names.sw} to="/attack/software" />
    </div>
  )
}
