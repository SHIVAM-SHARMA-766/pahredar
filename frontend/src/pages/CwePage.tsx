import { useQuery } from '@tanstack/react-query'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { CWEItem } from '../api/types'
import { explorerLink } from '../lib/query'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// CwePage is the Module 5 CWE explorer: the MITRE Common Weakness Enumeration
// (research view), searchable and ordered by matching-CVE count. Each weakness
// expands to a full page — extended description, likelihood, consequences,
// mitigations, observed-example CVEs and related weaknesses.

export function CwePage() {
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState<string | null>(null)
  const list = useQuery({ queryKey: ['cwes', query], queryFn: () => api.cwes(query) })

  return (
    <div className="space-y-6">
      <PageHeader
        title="CWE explorer"
        subtitle="MITRE Common Weakness Enumeration — the root weakness types that CVEs are classified under. Ordered by how many tracked CVEs reference each; expand a weakness for its full description, consequences, mitigations and real-world examples."
      />
      <form onSubmit={(e) => { e.preventDefault(); setQuery(q); setOpen(null) }}>
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search by CWE id or name (e.g. 79, injection, authentication)…"
          className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600"
        />
      </form>

      <Card title={list.data ? `Weaknesses (${list.data.items.length})` : 'Weaknesses'}>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : list.data!.items.length === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">No weaknesses match “{query}”.</p>
        ) : (
          <ul className="divide-y divide-zinc-800">
            {list.data!.items.map((c) => (
              <Row key={c.id} c={c} open={open === c.id} onToggle={() => setOpen(open === c.id ? null : c.id)} />
            ))}
          </ul>
        )}
      </Card>
    </div>
  )
}

function Row({ c, open, onToggle }: { c: CWEItem; open: boolean; onToggle: () => void }) {
  return (
    <li className="py-3">
      <button onClick={onToggle} className="flex w-full items-start gap-2 text-left">
        {open ? <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-zinc-500" /> : <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-zinc-500" />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm text-cyan-300">{c.id}</span>
            <span className="text-sm font-medium text-zinc-100">{c.name}</span>
            <Tag tone="zinc">{c.cve_count.toLocaleString()} CVEs</Tag>
          </div>
          {!open && c.description && <p className="mt-1 line-clamp-1 text-xs text-zinc-500">{c.description}</p>}
        </div>
      </button>
      {open && <Detail id={c.id} />}
    </li>
  )
}

function Detail({ id }: { id: string }) {
  const q = useQuery({ queryKey: ['cwe-detail', id], queryFn: () => api.cweDetail(id) })
  if (q.isPending) return <div className="mt-2 pl-6"><Spinner /></div>
  if (q.isError) return <div className="mt-2 pl-6"><ErrorBox error={q.error} /></div>
  const d = q.data!
  const det = d.detail ?? {}
  return (
    <div className="mt-3 space-y-4 border-l-2 border-zinc-800 pl-5 text-sm">
      <div className="flex flex-wrap gap-2">
        {det.abstraction && <Tag tone="violet">{det.abstraction}</Tag>}
        {det.likelihood && <Tag tone="amber">Likelihood: {det.likelihood}</Tag>}
        <Link to={explorerLink(`cwe:${d.id}`)} className="rounded-md border border-zinc-700 px-2 py-0.5 text-xs text-zinc-300 hover:bg-zinc-800 hover:text-cyan-200">View {d.cve_count.toLocaleString()} matching CVEs →</Link>
        <a href={`https://cwe.mitre.org/data/definitions/${d.id.replace('CWE-', '')}.html`} target="_blank" rel="noreferrer" className="text-xs text-cyan-300 hover:text-cyan-200">MITRE page →</a>
      </div>

      {(d.description || det.extended) && (
        <Sec title="Description">
          {d.description && <p className="text-zinc-300">{d.description}</p>}
          {det.extended && <p className="mt-1 text-zinc-400">{det.extended}</p>}
        </Sec>
      )}

      {det.consequences && det.consequences.length > 0 && (
        <Sec title="Common consequences">
          <ul className="space-y-1.5">
            {det.consequences.map((cq, i) => (
              <li key={i} className="text-zinc-300">
                <span className="flex flex-wrap gap-1">
                  {cq.scopes?.map((s) => <Tag key={s} tone="red">{s}</Tag>)}
                  {cq.impacts?.map((im) => <span key={im} className="text-zinc-400">{im}</span>)}
                </span>
                {cq.note && <p className="mt-0.5 text-xs text-zinc-500">{cq.note}</p>}
              </li>
            ))}
          </ul>
        </Sec>
      )}

      {det.mitigations && det.mitigations.length > 0 && (
        <Sec title="Potential mitigations">
          <ul className="space-y-1.5">
            {det.mitigations.map((m, i) => (
              <li key={i} className="flex gap-2 text-zinc-300">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-emerald-400" />
                <span>{m.phase && <span className="mr-1 text-xs text-zinc-500">[{m.phase}]</span>}{m.description}</span>
              </li>
            ))}
          </ul>
        </Sec>
      )}

      {det.observed && det.observed.length > 0 && (
        <Sec title="Observed examples">
          <ul className="space-y-1">
            {det.observed.map((o) => (
              <li key={o.reference} className="flex flex-wrap items-baseline gap-2">
                {o.reference.startsWith('CVE-') ? <Link to={`/cves/${o.reference}`} className="font-mono text-xs text-cyan-300 hover:text-cyan-200">{o.reference}</Link> : <span className="font-mono text-xs text-zinc-400">{o.reference}</span>}
                <span className="text-xs text-zinc-400">{o.description}</span>
              </li>
            ))}
          </ul>
        </Sec>
      )}

      {det.related && det.related.length > 0 && (
        <Sec title="Related weaknesses">
          <div className="flex flex-wrap gap-1.5">
            {det.related.map((r, i) => (
              <span key={i} className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-300"><span className="text-zinc-500">{r.nature}</span> <span className="font-mono text-cyan-300">{r.cwe}</span></span>
            ))}
          </div>
        </Sec>
      )}
    </div>
  )
}

function Sec({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="mb-1 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{title}</div>
      {children}
    </div>
  )
}
