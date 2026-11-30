import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../api/client'
import { AttackTabs } from '../components/AttackTabs'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// AttackDataSourcesPage lists the ATT&CK data sources — the telemetry used to
// detect techniques. (ATT&CK models detection via data components; these are the
// canonical data-source categories.)

export function AttackDataSourcesPage() {
  const [q, setQ] = useState('')
  const list = useQuery({ queryKey: ['attack-datasources'], queryFn: () => api.attackDataSources() })
  const items = (list.data?.items ?? []).filter((d) => {
    const s = q.toLowerCase()
    return !s || d.name.toLowerCase().includes(s) || d.id.toLowerCase().includes(s)
  })

  return (
    <div className="space-y-6">
      <PageHeader title="MITRE ATT&CK — Data sources" subtitle="The telemetry and data an organisation can collect to detect ATT&CK techniques." />
      <AttackTabs />
      <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search data sources…"
        className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600" />
      {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : items.length === 0 ? (
        <Card><p className="py-8 text-center text-sm text-zinc-500">No data sources.</p></Card>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {items.map((d) => (
            <Card key={d.id}>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs text-cyan-300">{d.id}</span>
                <span className="text-sm font-semibold text-zinc-100">{d.name}</span>
                {d.url && <a href={d.url} target="_blank" rel="noreferrer" className="text-xs text-zinc-500 hover:text-cyan-200">↗</a>}
              </div>
              {d.description && <p className="mt-1 line-clamp-3 text-xs text-zinc-400">{d.description}</p>}
              {d.platforms?.length > 0 && <div className="mt-2 flex flex-wrap gap-1">{d.platforms.map((p) => <Tag key={p} tone="zinc">{p}</Tag>)}</div>}
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}
