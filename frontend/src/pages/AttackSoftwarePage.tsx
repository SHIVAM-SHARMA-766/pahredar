import { useQuery } from '@tanstack/react-query'
import { useParams } from 'react-router'
import { api } from '../api/client'
import { useAttackNames } from '../lib/attack'
import { RefList } from '../components/AttackRefs'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// AttackSoftwarePage: one ATT&CK software entry (/attack/software/:id) — malware
// or tool, its platforms, the techniques it implements and groups that use it.

export function AttackSoftwarePage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-software', id], queryFn: () => api.attackSoftware(id) })
  const names = useAttackNames()

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return <div className="space-y-4"><Breadcrumbs items={[{ label: 'Software', to: '/attack/software' }, { label: id }]} /><ErrorBox error={q.error} /></div>
  const s = q.data!

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'ATT&CK Software', to: '/attack/software' }, { label: s.id }]} />
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{s.id}</span>
          <h1 className="text-2xl font-bold text-white">{s.name}</h1>
          {s.type && <Tag tone={s.type === 'malware' ? 'red' : 'violet'}>{s.type}</Tag>}
          {s.url && <a href={s.url} target="_blank" rel="noreferrer" className="text-xs text-cyan-300 hover:text-cyan-200">attack.mitre.org →</a>}
        </div>
        <div className="mt-2 flex flex-wrap gap-1">
          {s.platforms?.map((p) => <Tag key={p} tone="zinc">{p}</Tag>)}
          {s.aliases?.filter((a) => a !== s.name).map((a) => <Tag key={a} tone="zinc">{a}</Tag>)}
        </div>
      </div>
      {s.description && <Card title="Description"><p className="text-sm whitespace-pre-line text-zinc-300">{s.description}</p></Card>}
      <AttackHeatmap highlight={s.techniques} caption={`Techniques implemented by ${s.name}`} />
      <RefList title="Techniques used" ids={s.techniques} names={names.technique} to="/attack/techniques" />
      <RefList title="Used by groups" ids={s.groups} names={names.group} to="/attack/groups" />
    </div>
  )
}
