import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { ErrorBox, PageHeader, Spinner } from '../components/ui'
import { CsfContent } from './CsfPage'
import { OpenCreContent } from './OpenCrePage'

type Tab = '800-53' | 'csf' | 'opencre'
const TABS: { id: Tab; label: string; sub: string }[] = [
  { id: '800-53', label: 'NIST 800-53', sub: 'Controls → ATT&CK' },
  { id: 'csf', label: 'CSF 2.0', sub: 'Security framework' },
  { id: 'opencre', label: 'OpenCRE', sub: 'Cross-references' },
]

const FAMILIES: Record<string, string> = {
  AC: 'Access Control', AU: 'Audit and Accountability', CA: 'Assessment & Monitoring',
  CM: 'Configuration Mgmt', CP: 'Contingency Planning', IA: 'Identification & Auth',
  IR: 'Incident Response', MA: 'Maintenance', MP: 'Media Protection', PE: 'Physical & Environmental',
  PL: 'Planning', PS: 'Personnel Security', RA: 'Risk Assessment', SA: 'System & Services Acq.',
  SC: 'System & Comms Protection', SI: 'System & Info Integrity', SR: 'Supply Chain Risk',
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
        subtitle="Security frameworks and control mappings — reference material for compliance, risk assessment and security program design."
      />

      <div className="flex gap-1.5 border-b border-zinc-800 pb-3">
        {TABS.map((t) => (
          <button key={t.id} onClick={() => setTab(t.id)}
            className={`rounded-lg px-3.5 py-2 text-left transition-colors ${tab === t.id ? 'bg-cyan-500/10 ring-1 ring-cyan-400/30' : 'hover:bg-zinc-800/80'}`}>
            <span className={`block text-sm font-medium ${tab === t.id ? 'text-cyan-200' : 'text-zinc-300'}`}>{t.label}</span>
            <span className="block text-[11px] text-zinc-500">{t.sub}</span>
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

  const totalTechs = useMemo(() => {
    const ids = new Set<string>()
    for (const c of q.data?.items ?? []) for (const t of c.techniques) ids.add(t.id)
    return ids.size
  }, [q.data])

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/60 px-4 py-3">
        <p className="text-sm text-zinc-300">NIST SP 800-53 Rev 5 security controls mapped to the MITRE ATT&CK techniques each one mitigates (Center for Threat-Informed Defense). This is how a CVE connects to compliance: CVE → ATT&CK technique → these controls.</p>
        {q.data && (
          <div className="mt-2.5 flex flex-wrap gap-3 text-xs">
            <span><span className="font-semibold text-zinc-200">{q.data.items.length}</span> <span className="text-zinc-500">controls</span></span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-200">{families.length}</span> <span className="text-zinc-500">families</span></span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-200">{totalTechs}</span> <span className="text-zinc-500">ATT&CK techniques covered</span></span>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <button onClick={() => setFamily('')} className={`rounded-lg px-2.5 py-1 text-xs transition-colors ${family === '' ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>All</button>
        {families.map((f) => (
          <button key={f} onClick={() => setFamily(f)} title={FAMILIES[f]} className={`rounded-lg px-2.5 py-1 text-xs transition-colors ${family === f ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>{f} <span className="text-zinc-600 hidden sm:inline">· {FAMILIES[f]}</span></button>
        ))}
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search controls or techniques…" className="ml-auto w-full max-w-xs rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600" />
      </div>

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : (
        <>
          <p className="text-xs text-zinc-500">{shown.length} controls{family ? ` · ${FAMILIES[family] ?? family}` : ''}</p>
          <div className="space-y-2">
            {shown.map((c) => (
              <div key={c.control_id} className="rounded-lg border border-zinc-800 bg-zinc-900/30 px-4 py-3 hover:border-zinc-700">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-emerald-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-300">{c.control_id}</span>
                  <span className="text-sm font-semibold text-zinc-100">{c.control_name}</span>
                  <span className="text-xs text-zinc-600">{FAMILIES[c.family]}</span>
                </div>
                {c.techniques.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1">
                    <span className="mr-1 self-center text-[11px] text-zinc-600">mitigates:</span>
                    {c.techniques.slice(0, 12).map((t) => (
                      <Link key={t.id} to={`/attack/techniques/${t.id}`} title={t.name} className="rounded bg-zinc-800/70 px-1.5 py-0.5 font-mono text-[11px] text-zinc-300 hover:bg-zinc-700 hover:text-cyan-200">{t.id}</Link>
                    ))}
                    {c.techniques.length > 12 && <span className="self-center text-[11px] text-zinc-600">+{c.techniques.length - 12} more</span>}
                  </div>
                )}
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  )
}
