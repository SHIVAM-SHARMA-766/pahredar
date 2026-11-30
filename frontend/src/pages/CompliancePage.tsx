import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'
import { CsfContent } from './CsfPage'
import { OpenCreContent } from './OpenCrePage'

type Tab = '800-53' | 'csf' | 'opencre'
const TABS: { id: Tab; label: string }[] = [
  { id: '800-53', label: 'NIST 800-53' },
  { id: 'csf', label: 'CSF 2.0' },
  { id: 'opencre', label: 'OpenCRE' },
]

const FAMILIES: Record<string, string> = {
  AC: 'Access Control', AU: 'Audit and Accountability', CA: 'Assessment, Authorization, and Monitoring',
  CM: 'Configuration Management', CP: 'Contingency Planning', IA: 'Identification and Authentication',
  IR: 'Incident Response', MA: 'Maintenance', MP: 'Media Protection', PE: 'Physical and Environmental',
  PL: 'Planning', PS: 'Personnel Security', RA: 'Risk Assessment', SA: 'System and Services Acquisition',
  SC: 'System and Communications Protection', SI: 'System and Information Integrity', SR: 'Supply Chain Risk Management',
}

export function CompliancePage() {
  const [params, setParams] = useSearchParams()
  const tab = (TABS.find((t) => t.id === params.get('tab'))?.id ?? '800-53') as Tab

  const setTab = (t: Tab) => {
    if (t === '800-53') setParams({})
    else setParams({ tab: t })
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Standards & compliance"
        subtitle="Security controls, frameworks and cross-standard references — NIST 800-53 mapped to ATT&CK, the Cybersecurity Framework 2.0, and OpenCRE topic cross-links."
      />

      <div className="flex gap-1 border-b border-zinc-800 pb-2">
        {TABS.map((t) => (
          <button key={t.id} onClick={() => setTab(t.id)}
            className={`rounded-lg px-3 py-1.5 text-sm ${tab === t.id ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>
            {t.label}
          </button>
        ))}
      </div>

      {tab === '800-53' && <ControlsContent />}
      {tab === 'csf' && <CsfContent />}
      {tab === 'opencre' && <OpenCreContent />}
    </div>
  )
}

function ControlsContent() {
  const q = useQuery({ queryKey: ['compliance'], queryFn: () => api.compliance() })
  const [params] = useSearchParams()
  const [family, setFamily] = useState('')
  const [query, setQuery] = useState(params.get('q') ?? '')

  const families = useMemo(() => Array.from(new Set((q.data?.items ?? []).map((c) => c.family))).sort(), [q.data])

  const shown = useMemo(() => {
    const ql = query.trim().toLowerCase()
    return (q.data?.items ?? []).filter((c) => {
      if (family && c.family !== family) return false
      if (ql && !c.control_id.toLowerCase().includes(ql) && !c.control_name.toLowerCase().includes(ql) && !c.techniques.some((t) => t.name.toLowerCase().includes(ql) || t.id.toLowerCase().includes(ql))) return false
      return true
    })
  }, [q.data, family, query])

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-1.5">
        <button onClick={() => setFamily('')} className={`rounded-lg px-2.5 py-1 text-xs ${family === '' ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>All families</button>
        {families.map((f) => (
          <button key={f} onClick={() => setFamily(f)} title={FAMILIES[f]} className={`rounded-lg px-2.5 py-1 text-xs ${family === f ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>{f}</button>
        ))}
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search controls or techniques…" className="ml-auto w-full max-w-xs rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600" />
      </div>

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : (
        <>
          <p className="text-xs text-zinc-500">{shown.length} controls{family ? ` · ${FAMILIES[family] ?? family}` : ''}</p>
          <div className="space-y-3">
            {shown.map((c) => (
              <Card key={c.control_id}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-xs text-cyan-300">{c.control_id}</span>
                  <span className="text-sm font-semibold text-zinc-100">{c.control_name}</span>
                  <span className="text-xs text-zinc-500" title={FAMILIES[c.family]}>{c.family}</span>
                  <Tag tone="zinc">{c.techniques.length} techniques</Tag>
                </div>
                <div className="mt-2 flex flex-wrap gap-1">
                  {c.techniques.map((t) => (
                    <Link key={t.id} to={`/attack/techniques/${t.id}`} title={t.name} className="rounded bg-zinc-800/70 px-1.5 py-0.5 font-mono text-[11px] text-zinc-300 hover:bg-zinc-700 hover:text-cyan-200">{t.id}</Link>
                  ))}
                </div>
              </Card>
            ))}
          </div>
        </>
      )}
    </div>
  )
}
