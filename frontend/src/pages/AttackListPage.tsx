import { useQuery } from '@tanstack/react-query'
import { Search } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { AttackRef } from '../api/types'
import { AttackTabs } from '../components/AttackTabs'
import { ErrorBox, PageHeader, Spinner } from '../components/ui'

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

      <div className="relative">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Search ${meta.title.toLowerCase()}...`}
          className="w-full rounded-xl border border-zinc-800 bg-zinc-900/80 py-2.5 pl-9 pr-3 text-sm text-zinc-200 placeholder-zinc-600 focus:border-cyan-400/40 focus:ring-1 focus:ring-cyan-400/20 focus:outline-none" />
      </div>

      <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-zinc-200">{meta.title}</h2>
          {list.data && <span className="text-xs text-zinc-500">{items.length} of {list.data.items.length}</span>}
        </div>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : items.length === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">{list.data ? 'No matches.' : 'Not ingested yet.'}</p>
        ) : (
          <ul className="grid gap-1 sm:grid-cols-2 lg:grid-cols-3">
            {items.map((i) => (
              <li key={i.id}>
                <Link to={`/attack/${kind}/${i.id}`} className="group flex items-center gap-2 rounded-lg px-3 py-2 text-sm transition-colors hover:bg-zinc-800/60">
                  <span className="font-mono text-xs text-zinc-500 group-hover:text-cyan-400">{i.id}</span>
                  <span className="truncate text-zinc-200 group-hover:text-cyan-200">{i.name}</span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
