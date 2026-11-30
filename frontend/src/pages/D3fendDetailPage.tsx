import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// D3fendDetailPage is the dedicated page for one D3FEND defensive technique
// (/d3fend/:id): its definition, tactic, parent and sub-techniques.

export function D3fendDetailPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['d3fend-detail', id], queryFn: () => api.d3fendDetail(id) })
  const attack = useQuery({ queryKey: ['d3fend-attack', id], queryFn: () => api.d3fendAttack(id) })

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return (
    <div className="space-y-4">
      <Breadcrumbs items={[{ label: 'D3FEND', to: '/d3fend' }, { label: id }]} />
      <ErrorBox error={q.error} />
    </div>
  )
  const { technique: t, parent, children } = q.data!

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[
        { label: 'MITRE D3FEND', to: '/d3fend' },
        ...(parent ? [{ label: parent.name, to: `/d3fend/${parent.id}` }] : []),
        { label: t.id },
      ]} />

      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-emerald-300">{t.id}</span>
          <h1 className="text-2xl font-bold text-white">{t.name}</h1>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <Tag tone="cyan">{t.tactic}</Tag>
          {t.is_branch && <Tag tone="zinc">category</Tag>}
          <a href={`https://d3fend.mitre.org/technique/d3f:${encodeURIComponent(t.name.replace(/\s+/g, ''))}/`} target="_blank" rel="noreferrer" className="text-xs text-cyan-300 hover:text-cyan-200">D3FEND page →</a>
        </div>
      </div>

      {t.definition && (
        <Card title="Definition">
          <p className="text-sm text-zinc-300">{t.definition}</p>
        </Card>
      )}

      {attack.data && attack.data.items.length > 0 && (
        <Card title={`Counters ATT&CK techniques (${attack.data.items.length})`}>
          <ul className="space-y-1.5 text-sm">
            {attack.data.items.map((a) => (
              <li key={a.id} className="flex flex-wrap items-baseline gap-2">
                <Link to={`/attack/techniques/${a.id}`} className="font-mono text-xs text-cyan-300 hover:text-cyan-200">{a.id}</Link>
                <span className="text-zinc-300">{a.name}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {children.length > 0 && (
        <Card title={`${t.is_branch ? 'Techniques' : 'Sub-techniques'} (${children.length})`}>
          <ul className="divide-y divide-zinc-800">
            {children.map((c) => (
              <li key={c.id}>
                <Link to={`/d3fend/${c.id}`} className="group flex items-baseline gap-2 py-2">
                  <span className="font-mono text-xs text-zinc-500">{c.id}</span>
                  <span className="text-sm text-zinc-200 group-hover:text-emerald-200">{c.name}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  )
}
