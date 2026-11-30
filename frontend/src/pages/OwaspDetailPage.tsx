import { Link, useParams } from 'react-router'
import { owaspRisk } from '../lib/owasp'
import { explorerLink } from '../lib/query'
import { Breadcrumbs, Card } from '../components/ui'

// OwaspDetailPage is the dedicated page for one OWASP risk (/owasp/:list/:slug):
// its full explanation, a concrete attack example, impact, prevention and the
// CWE weaknesses it maps to.

export function OwaspDetailPage() {
  const { list = '', slug = '' } = useParams()
  const found = owaspRisk(list, slug)
  if (!found) {
    return (
      <div className="space-y-4">
        <Breadcrumbs items={[{ label: 'OWASP', to: '/owasp' }, { label: 'Not found' }]} />
        <Card><p className="py-8 text-center text-sm text-zinc-500">Unknown OWASP risk.</p></Card>
      </div>
    )
  }
  const { list: l, risk: r } = found
  const idx = l.risks.findIndex((x) => x.slug === r.slug)

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'OWASP', to: '/owasp' }, { label: `${l.name} ${l.year}`.trim(), to: '/owasp' }, { label: r.code }]} />

      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-zinc-400">{r.code}</span>
          <h1 className="text-2xl font-bold text-white">{r.name}</h1>
        </div>
        <p className="mt-2 text-zinc-300">{r.detail}</p>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Example attack"><p className="text-sm text-zinc-300">{r.example}</p></Card>
        <Card title="Impact"><p className="text-sm text-zinc-300">{r.impact}</p></Card>
      </div>

      <Card title="How to prevent">
        <ul className="space-y-1.5 text-sm text-zinc-300">
          {r.prevent.map((p) => <li key={p} className="flex gap-2"><span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-emerald-400" />{p}</li>)}
        </ul>
      </Card>

      {r.cwes.length > 0 && (
        <Card title="Mapped weaknesses (CWE)">
          <div className="flex flex-wrap gap-2">
            {r.cwes.map((c) => (
              <span key={c} className="inline-flex items-center gap-2 rounded-lg border border-zinc-800 px-2 py-1 text-xs">
                <Link to={`/cwe/${c}`} className="font-mono text-cyan-300 hover:text-cyan-200">CWE-{c}</Link>
                <Link to={explorerLink(`cwe:CWE-${c}`)} className="text-zinc-500 hover:text-zinc-300" title="See matching CVEs">CVEs →</Link>
              </span>
            ))}
          </div>
        </Card>
      )}

      <div className="flex items-center justify-between text-sm">
        {idx > 0 ? <Link to={`/owasp/${l.id}/${l.risks[idx - 1].slug}`} className="text-cyan-300 hover:text-cyan-200">← {l.risks[idx - 1].name}</Link> : <span />}
        {idx < l.risks.length - 1 ? <Link to={`/owasp/${l.id}/${l.risks[idx + 1].slug}`} className="text-cyan-300 hover:text-cyan-200">{l.risks[idx + 1].name} →</Link> : <span />}
      </div>

      <p className="text-xs text-zinc-600"><a href={l.url} target="_blank" rel="noreferrer" className="hover:text-zinc-400">Source: OWASP {l.name} Top 10 {l.year}</a></p>
    </div>
  )
}
