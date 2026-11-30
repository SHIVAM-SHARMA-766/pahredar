import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { AttackRef } from '../api/types'
import { AttackTabs } from '../components/AttackTabs'
import { Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

type Kind = 'groups' | 'software' | 'mitigations' | 'campaigns'

const META: Record<Kind, { title: string; subtitle: string; fn: () => Promise<{ items: AttackRef[] }> }> = {
  groups: { title: 'Threat-actor groups', subtitle: 'Adversary groups ATT&CK tracks — their aliases, the techniques they use and the software they employ.', fn: () => api.attackGroups() },
  software: { title: 'Software', subtitle: 'Malware and tools used by adversaries, and the techniques they implement.', fn: () => api.attackSoftwareList() },
  mitigations: { title: 'Mitigations', subtitle: 'Defensive measures that counter ATT&CK techniques.', fn: () => api.attackMitigations() },
  campaigns: { title: 'Campaigns', subtitle: 'Intrusion campaigns — grouped activity with their techniques, groups and software.', fn: () => api.attackCampaigns() },
}

export function AttackListPage({ kind }: { kind: Kind }) {
  const [q, setQ] = useState('')
  const meta = META[kind]
  const list = useQuery({ queryKey: ['attack-list', kind], queryFn: meta.fn })
  const items = (list.data?.items ?? []).filter((i) => {
    const s = q.toLowerCase()
    return !s || i.name.toLowerCase().includes(s) || i.id.toLowerCase().includes(s)
  })

  return (
    <div className="space-y-6">
      <PageHeader title={`MITRE ATT&CK — ${meta.title}`} subtitle={meta.subtitle} />
      <AttackTabs />
      <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Search ${meta.title.toLowerCase()}…`}
        className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600" />
      <Card title={list.data ? `${meta.title} (${items.length})` : meta.title}>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : items.length === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">{list.data ? 'No matches.' : 'Not ingested yet.'}</p>
        ) : (
          <ul className="grid gap-1 sm:grid-cols-2 lg:grid-cols-3">
            {items.map((i) => (
              <li key={i.id}>
                <Link to={`/attack/${kind}/${i.id}`} className="flex items-center gap-2 rounded px-2 py-1.5 text-sm hover:bg-zinc-800 hover:text-cyan-200">
                  <span className="font-mono text-xs text-zinc-500">{i.id}</span>
                  <span className="truncate text-zinc-200">{i.name}</span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  )
}
