import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'
import { capecSeverityTone } from '../lib/capec'

// CapecDetailPage is the dedicated page for one CAPEC attack pattern
// (/capec/:id): its description, prerequisites, execution flow, indicators and
// mitigations, cross-linked to the weaknesses it abuses (CWE) and the adversary
// techniques it maps to (ATT&CK).

export function CapecDetailPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['capec-detail', id], queryFn: () => api.capecDetail(id) })

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return (
    <div className="space-y-4">
      <Breadcrumbs items={[{ label: 'CAPEC', to: '/capec' }, { label: id }]} />
      <ErrorBox error={q.error} />
    </div>
  )
  const c = q.data!
  const num = c.id.replace('CAPEC-', '')

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'CAPEC attack patterns', to: '/capec' }, { label: c.id }]} />

      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{c.id}</span>
          <h1 className="text-2xl font-bold text-white">{c.name}</h1>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          {c.severity && <Tag tone={capecSeverityTone(c.severity)}>Severity: {c.severity}</Tag>}
          {c.abstraction && <Tag tone="violet">{c.abstraction}</Tag>}
          {c.likelihood && <Tag tone="amber">Likelihood: {c.likelihood}</Tag>}
          <a href={`https://capec.mitre.org/data/definitions/${num}.html`} target="_blank" rel="noreferrer" className="text-xs text-cyan-300 hover:text-cyan-200">MITRE page →</a>
        </div>
      </div>

      {c.description && (
        <Card title="Description">
          <p className="text-sm text-zinc-300">{c.description}</p>
        </Card>
      )}

      {c.execution_flow.length > 0 && (
        <Card title="Execution flow">
          <ol className="space-y-2">
            {c.execution_flow.map((step, i) => (
              <li key={i} className="flex gap-3 text-sm text-zinc-300">
                <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-zinc-800 text-xs font-medium text-cyan-300">{i + 1}</span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
        </Card>
      )}

      {c.prerequisites.length > 0 && (
        <Card title={`Prerequisites (${c.prerequisites.length})`}>
          <ul className="space-y-1.5 text-sm text-zinc-300">
            {c.prerequisites.map((p, i) => (
              <li key={i} className="flex gap-2">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-zinc-500" />
                <span>{p}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {c.indicators.length > 0 && (
        <Card title={`Indicators (${c.indicators.length})`}>
          <ul className="space-y-1.5 text-sm text-zinc-300">
            {c.indicators.map((p, i) => (
              <li key={i} className="flex gap-2">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-amber-400" />
                <span>{p}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {c.mitigations.length > 0 && (
        <Card title={`Mitigations (${c.mitigations.length})`}>
          <ul className="space-y-1.5 text-sm text-zinc-300">
            {c.mitigations.map((m, i) => (
              <li key={i} className="flex gap-2">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-emerald-400" />
                <span>{m}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {c.cwes.length > 0 && (
        <Card title="Related weaknesses (CWE)">
          <div className="flex flex-wrap gap-1.5">
            {c.cwes.map((w) => (
              <Link key={w} to={`/cwe/${w}`} className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-xs text-cyan-300 hover:bg-zinc-700 hover:text-cyan-200">{w}</Link>
            ))}
          </div>
        </Card>
      )}

      {c.attack.length > 0 && (
        <Card title="Mapped ATT&CK techniques">
          <ul className="space-y-1.5 text-sm">
            {c.attack.map((t) => (
              <li key={t.id} className="flex flex-wrap items-baseline gap-2">
                <Link to={`/attack/techniques/${t.id}`} className="font-mono text-xs text-violet-300 hover:text-violet-200">{t.id}</Link>
                <span className="text-zinc-400">{t.name}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  )
}
