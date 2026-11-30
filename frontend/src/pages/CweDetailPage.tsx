import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import { explorerLink } from '../lib/query'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// CweDetailPage is the dedicated page for one CWE weakness (/cwe/:id): its full
// description, consequences, mitigations, observed-example CVEs and related
// weaknesses.

export function CweDetailPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['cwe-detail', id], queryFn: () => api.cweDetail(id) })

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return (
    <div className="space-y-4">
      <Breadcrumbs items={[{ label: 'CWE', to: '/cwe' }, { label: id }]} />
      <ErrorBox error={q.error} />
    </div>
  )
  const d = q.data!
  const det = d.detail ?? {}
  const num = d.id.replace('CWE-', '')

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'CWE explorer', to: '/cwe' }, { label: d.id }]} />

      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{d.id}</span>
          <h1 className="text-2xl font-bold text-white">{d.name}</h1>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          {det.abstraction && <Tag tone="violet">{det.abstraction}</Tag>}
          {det.likelihood && <Tag tone="amber">Likelihood: {det.likelihood}</Tag>}
          <Link to={explorerLink(`cwe:${d.id}`)} className="rounded-md border border-zinc-700 px-2 py-0.5 text-xs text-zinc-300 hover:bg-zinc-800 hover:text-cyan-200">View {d.cve_count.toLocaleString()} matching CVEs →</Link>
          <a href={`https://cwe.mitre.org/data/definitions/${num}.html`} target="_blank" rel="noreferrer" className="text-xs text-cyan-300 hover:text-cyan-200">MITRE page →</a>
        </div>
      </div>

      {(d.description || det.extended) && (
        <Card title="Description">
          {d.description && <p className="text-sm text-zinc-300">{d.description}</p>}
          {det.extended && <p className="mt-2 text-sm text-zinc-400">{det.extended}</p>}
        </Card>
      )}

      {det.consequences && det.consequences.length > 0 && (
        <Card title="Common consequences">
          <ul className="space-y-2">
            {det.consequences.map((c, i) => (
              <li key={i}>
                <span className="flex flex-wrap items-center gap-1">
                  {c.scopes?.map((s) => <Tag key={s} tone="red">{s}</Tag>)}
                  {c.impacts?.map((im) => <span key={im} className="text-sm text-zinc-300">{im}</span>)}
                </span>
                {c.note && <p className="mt-0.5 text-xs text-zinc-500">{c.note}</p>}
              </li>
            ))}
          </ul>
        </Card>
      )}

      {det.mitigations && det.mitigations.length > 0 && (
        <Card title={`Potential mitigations (${det.mitigations.length})`}>
          <ul className="space-y-2 text-sm text-zinc-300">
            {det.mitigations.map((m, i) => (
              <li key={i} className="flex gap-2">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-emerald-400" />
                <span>{m.phase && <span className="mr-1 text-xs text-zinc-500">[{m.phase}]</span>}{m.description}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {det.observed && det.observed.length > 0 && (
        <Card title={`Observed examples (${det.observed.length})`}>
          <ul className="space-y-1.5 text-sm">
            {det.observed.map((o) => (
              <li key={o.reference} className="flex flex-wrap items-baseline gap-2">
                {o.reference.startsWith('CVE-') ? <Link to={`/cves/${o.reference}`} className="font-mono text-xs text-cyan-300 hover:text-cyan-200">{o.reference}</Link> : <span className="font-mono text-xs text-zinc-400">{o.reference}</span>}
                <span className="text-zinc-400">{o.description}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {det.related && det.related.length > 0 && (
        <Card title="Related weaknesses">
          <div className="flex flex-wrap gap-1.5">
            {det.related.map((r, i) => (
              <Link key={i} to={`/cwe/${r.cwe}`} className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-300 hover:bg-zinc-700">
                <span className="text-zinc-500">{r.nature}</span> <span className="font-mono text-cyan-300">{r.cwe}</span>
              </Link>
            ))}
          </div>
        </Card>
      )}
    </div>
  )
}
