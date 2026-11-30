import { useQuery } from '@tanstack/react-query'
import { useParams } from 'react-router'
import { api } from '../api/client'
import { useAttackNames } from '../lib/attack'
import { RefList } from '../components/AttackRefs'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// AttackCampaignPage: one ATT&CK campaign (/attack/campaigns/:id) — grouped
// intrusion activity, its dates, techniques, attributed groups and software.

export function AttackCampaignPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-campaign', id], queryFn: () => api.attackCampaign(id) })
  const names = useAttackNames()

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return <div className="space-y-4"><Breadcrumbs items={[{ label: 'Campaigns', to: '/attack/campaigns' }, { label: id }]} /><ErrorBox error={q.error} /></div>
  const c = q.data!

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'ATT&CK Campaigns', to: '/attack/campaigns' }, { label: c.id }]} />
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{c.id}</span>
          <h1 className="text-2xl font-bold text-white">{c.name}</h1>
          {c.url && <a href={c.url} target="_blank" rel="noreferrer" className="text-xs text-cyan-300 hover:text-cyan-200">attack.mitre.org →</a>}
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-zinc-500">
          {(c.first_seen || c.last_seen) && <span>{c.first_seen?.slice(0, 10)} → {c.last_seen?.slice(0, 10) || 'ongoing'}</span>}
          {c.aliases?.filter((a) => a !== c.name).map((a) => <Tag key={a} tone="zinc">{a}</Tag>)}
        </div>
      </div>
      {c.description && <Card title="Description"><p className="text-sm whitespace-pre-line text-zinc-300">{c.description}</p></Card>}
      <AttackHeatmap highlight={c.techniques} caption={`Techniques used in ${c.name}`} />
      <RefList title="Attributed groups" ids={c.groups} names={names.group} to="/attack/groups" />
      <RefList title="Software used" ids={c.software} names={names.sw} to="/attack/software" />
      <RefList title="Techniques used" ids={c.techniques} names={names.technique} to="/attack/techniques" />
    </div>
  )
}
