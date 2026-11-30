import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// AttackDomainTechniquePage is the detail page for one ICS/Mobile ATT&CK
// (sub-)technique: description, platforms and sub-techniques.

const DOMAIN_LABEL: Record<string, string> = { ics: 'ICS', mobile: 'Mobile' }

export function AttackDomainTechniquePage({ domain }: { domain: 'ics' | 'mobile' }) {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-domain-technique', domain, id], queryFn: () => api.attackDomainTechnique(domain, id) })
  const base = `/attack/${domain}`
  const label = DOMAIN_LABEL[domain]

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return (
    <div className="space-y-4">
      <Breadcrumbs items={[{ label: `ATT&CK ${label}`, to: base }, { label: id }]} />
      <ErrorBox error={q.error} />
    </div>
  )
  const t = q.data!.technique
  const subs = q.data!.sub_techniques

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[
        { label: `MITRE ATT&CK — ${label}`, to: base },
        ...(t.parent ? [{ label: t.parent, to: `${base}/techniques/${t.parent}` }] : []),
        { label: t.id },
      ]} />

      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{t.id}</span>
          <h1 className="text-2xl font-bold text-white">{t.name}</h1>
          {t.is_sub && <Tag tone="zinc">sub-technique</Tag>}
        </div>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {t.platforms?.map((p) => <Tag key={p} tone="violet">{p}</Tag>)}
          {t.url && <a href={t.url} target="_blank" rel="noreferrer" className="rounded-md border border-zinc-700 px-2 py-0.5 text-xs text-cyan-300 hover:bg-zinc-800">attack.mitre.org →</a>}
        </div>
      </div>

      {t.description && <Card title="Description"><p className="text-sm whitespace-pre-line text-zinc-300">{t.description}</p></Card>}

      {subs.length > 0 && (
        <Card title={`Sub-techniques (${subs.length})`}>
          <ul className="divide-y divide-zinc-800">
            {subs.map((s) => (
              <li key={s.id}>
                <Link to={`${base}/techniques/${s.id}`} className="flex items-center gap-2 py-2 text-sm hover:text-cyan-200">
                  <span className="font-mono text-xs text-zinc-500">{s.id}</span>
                  <span className="text-zinc-200">{s.name}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  )
}
