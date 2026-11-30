import { useQuery } from '@tanstack/react-query'
import { useParams } from 'react-router'
import { api } from '../api/client'
import { useAttackNames } from '../lib/attack'
import { RefList } from '../components/AttackRefs'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

// AttackMitigationPage: one ATT&CK mitigation (/attack/mitigations/:id) — a
// defensive measure and the techniques it counters.

export function AttackMitigationPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-mitigation', id], queryFn: () => api.attackMitigation(id) })
  const names = useAttackNames()

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return <div className="space-y-4"><Breadcrumbs items={[{ label: 'Mitigations', to: '/attack/mitigations' }, { label: id }]} /><ErrorBox error={q.error} /></div>
  const m = q.data!

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'ATT&CK Mitigations', to: '/attack/mitigations' }, { label: m.id }]} />
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{m.id}</span>
          <h1 className="text-2xl font-bold text-white">{m.name}</h1>
          {m.url && <a href={m.url} target="_blank" rel="noreferrer" className="text-xs text-cyan-300 hover:text-cyan-200">attack.mitre.org →</a>}
        </div>
      </div>
      {m.description && <Card title="Description"><p className="text-sm whitespace-pre-line text-zinc-300">{m.description}</p></Card>}
      <AttackHeatmap highlight={m.techniques} caption={`Techniques addressed by ${m.name}`} />
      <RefList title="Techniques addressed" ids={m.techniques} names={names.technique} to="/attack/techniques" />
    </div>
  )
}
