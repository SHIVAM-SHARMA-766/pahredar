import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import { explorerLink } from '../lib/query'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'
import { capecSeverityTone } from '../lib/capec'

// CweDetailPage is the dedicated page for one CWE weakness (/cwe/:id): its full
// description, illustration diagram, consequences, detection methods, code
// examples, mitigations, observed-example CVEs, related weaknesses and the
// attack patterns (CAPEC) that exploit it.

export function CweDetailPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['cwe-detail', id], queryFn: () => api.cweDetail(id) })
  const capec = useQuery({ queryKey: ['cwe-capec', id], queryFn: () => api.cweCapec(id) })
  const standards = useQuery({ queryKey: ['cwe-standards', id], queryFn: () => api.cweStandards(id) })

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
  const deprecated = (det.status ?? '').toLowerCase() === 'deprecated' || (det.status ?? '').toLowerCase() === 'obsolete'

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'CWE explorer', to: '/cwe' }, { label: d.id }]} />

      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{d.id}</span>
          <h1 className="text-2xl font-bold text-white">{d.name}</h1>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          {det.status && <Tag tone={deprecated ? 'red' : 'zinc'}>{det.status}</Tag>}
          {det.abstraction && <Tag tone="violet">{det.abstraction}</Tag>}
          {det.likelihood && <Tag tone="amber">Likelihood: {det.likelihood}</Tag>}
          <Link to={explorerLink(`cwe:${d.id}`)} className="rounded-md border border-zinc-700 px-2 py-0.5 text-xs text-zinc-300 hover:bg-zinc-800 hover:text-cyan-200">View {d.cve_count.toLocaleString()} matching CVEs →</Link>
          <a href={`https://cwe.mitre.org/data/definitions/${num}.html`} target="_blank" rel="noreferrer" className="text-xs text-cyan-300 hover:text-cyan-200">MITRE page →</a>
        </div>
        {det.alternates && det.alternates.length > 0 && (
          <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs text-zinc-400">
            <span className="text-zinc-500">Also known as</span>
            {det.alternates.map((a) => (
              <span key={a.term} title={a.description} className="rounded bg-zinc-800 px-1.5 py-0.5 text-zinc-300">{a.term}</span>
            ))}
          </div>
        )}
      </div>

      {deprecated && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">
          This weakness has been <strong>{det.status?.toLowerCase()}</strong> in the CWE dictionary. It is kept for reference and mapping continuity.
        </div>
      )}

      {(d.description || det.extended) && (
        <Card title="Description">
          {d.description && <p className="text-sm text-zinc-300">{d.description}</p>}
          {det.extended && <p className="mt-2 text-sm text-zinc-400">{det.extended}</p>}
        </Card>
      )}

      {det.has_diagram && (
        <Card title="Diagram">
          <img
            src={`/api/v1/cwes/${encodeURIComponent(d.id)}/diagram`}
            alt={`Diagram illustrating ${d.name}`}
            loading="lazy"
            className="mx-auto max-h-[28rem] w-auto rounded-lg bg-white p-3"
          />
          <p className="mt-2 text-center text-xs text-zinc-500">Illustration from the CWE knowledge base</p>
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

      {det.demos && det.demos.length > 0 && (
        <Card title={`Demonstrative examples (${det.demos.length})`}>
          <div className="space-y-5">
            {det.demos.map((demo, i) => (
              <div key={i} className="space-y-2">
                {demo.blocks.map((b, j) =>
                  b.kind === 'code' ? (
                    <div key={j} className="overflow-hidden rounded-lg border border-zinc-800">
                      {(b.language || b.nature) && (
                        <div className="flex items-center gap-2 border-b border-zinc-800 bg-zinc-900/60 px-3 py-1 text-xs">
                          {b.nature && <span className={natureClass(b.nature)}>{b.nature}</span>}
                          {b.language && <span className="font-mono text-zinc-500">{b.language}</span>}
                        </div>
                      )}
                      <pre className="overflow-x-auto px-3 py-2 text-xs leading-relaxed text-zinc-200"><code>{b.text}</code></pre>
                    </div>
                  ) : (
                    <p key={j} className="text-sm text-zinc-300">{b.text}</p>
                  ),
                )}
                {i < det.demos!.length - 1 && <div className="border-b border-zinc-800/60 pt-3" />}
              </div>
            ))}
          </div>
        </Card>
      )}

      {det.detection && det.detection.length > 0 && (
        <Card title={`Detection methods (${det.detection.length})`}>
          <ul className="space-y-2 text-sm">
            {det.detection.map((m, i) => (
              <li key={i}>
                <span className="font-medium text-zinc-200">{m.method}</span>
                {m.description && <p className="mt-0.5 text-xs text-zinc-400">{m.description}</p>}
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

      {standards.data && standards.data.items.length > 0 && (
        <Card title="Covered across standards (OpenCRE)">
          <p className="mb-3 text-xs text-zinc-500">Security requirements that map to this weakness, cross-referenced by OpenCRE to where each is covered across other standards.</p>
          <ul className="space-y-3">
            {standards.data.items.map((t) => (
              <li key={t.id}>
                <div className="text-sm font-medium text-zinc-200">{t.name}</div>
                <div className="mt-1 flex flex-wrap gap-1">
                  {t.standards.filter((s) => s.name !== 'CWE').map((s, i) => {
                    const label = s.section ? `${s.name} · ${s.section.length > 60 ? s.section.slice(0, 60) + '…' : s.section}` : s.name
                    const cls = 'rounded bg-zinc-800 px-1.5 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-700 hover:text-cyan-200'
                    const to = s.name.toLowerCase().startsWith('asvs') ? '/asvs' : null
                    return to ? (
                      <Link key={i} to={to} className={cls} title={s.section}>{label}</Link>
                    ) : s.hyperlink ? (
                      <a key={i} href={s.hyperlink} target="_blank" rel="noreferrer" className={cls} title={s.section}>{label}</a>
                    ) : (
                      <span key={i} className={cls} title={s.section}>{label}</span>
                    )
                  })}
                </div>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {capec.data && capec.data.items.length > 0 && (
        <Card title={`Attack patterns that exploit this (${capec.data.items.length})`}>
          <ul className="space-y-1.5 text-sm">
            {capec.data.items.map((p) => (
              <li key={p.id} className="flex flex-wrap items-baseline gap-2">
                <Link to={`/capec/${p.id}`} className="font-mono text-xs text-cyan-300 hover:text-cyan-200">{p.id}</Link>
                <span className="text-zinc-300">{p.name}</span>
                {p.severity && <Tag tone={capecSeverityTone(p.severity)}>{p.severity}</Tag>}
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

// natureClass colors an example-code label by its role (Bad = insecure code,
// Good = the fixed version, …).
function natureClass(nature: string): string {
  const n = nature.toLowerCase()
  if (n === 'bad' || n === 'attack') return 'font-medium text-red-300'
  if (n === 'good') return 'font-medium text-emerald-300'
  return 'font-medium text-zinc-300'
}
