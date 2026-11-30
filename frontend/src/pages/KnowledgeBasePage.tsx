import { useQuery } from '@tanstack/react-query'
import { Activity, BookOpen, Grid3x3, ListTree, Network, Search, ShieldCheck, ShieldPlus, Swords, BadgeCheck } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { KBHit, KBStats } from '../api/types'
import { Card, PageHeader, Tag } from '../components/ui'

type Resource = { to: string; name: string; icon: LucideIcon; stat?: keyof KBStats; desc: string }

const PRIMARY: Resource[] = [
  { to: '/cwe', name: 'CWE', icon: ListTree, stat: 'cwe', desc: 'Weakness dictionary — root-cause flaw types behind CVEs' },
  { to: '/attack', name: 'MITRE ATT&CK', icon: Grid3x3, stat: 'attack', desc: 'Adversary tactics & techniques across Enterprise, ICS, Mobile' },
  { to: '/owasp', name: 'OWASP', icon: BookOpen, desc: 'Top 10 risk lists, ASVS, MASVS & WSTG standards' },
  { to: '/compliance', name: 'Standards', icon: ShieldPlus, stat: 'controls', desc: 'NIST 800-53 controls, CSF 2.0 framework & OpenCRE cross-links' },
]

const SUPPORTING: Resource[] = [
  { to: '/capec', name: 'CAPEC', icon: Swords, stat: 'capec', desc: 'Attack patterns — how weaknesses are exploited' },
  { to: '/d3fend', name: 'D3FEND', icon: ShieldCheck, stat: 'd3fend', desc: 'Defensive techniques countering ATT&CK' },
  { to: '/car', name: 'CAR', icon: Activity, stat: 'car', desc: 'Detection analytics mapped to ATT&CK' },
  { to: '/csf', name: 'CSF 2.0', icon: BadgeCheck, stat: 'csf', desc: 'Cybersecurity Framework outcomes' },
  { to: '/opencre', name: 'OpenCRE', icon: Network, stat: 'opencre', desc: 'Cross-standard topic references' },
]

function hitLink(h: KBHit): string {
  switch (h.kind) {
    case 'cwe': return `/cwe/${h.id}`
    case 'capec': return `/capec/${h.id}`
    case 'attack': return `/attack/techniques/${h.id}`
    case 'd3fend': return `/d3fend/${h.id}`
    case 'car': return '/car'
    case 'csf': return '/csf'
    case 'asvs': return '/owasp?tab=asvs'
    case 'control': return `/compliance?q=${encodeURIComponent(h.id)}`
    default: return '/kb'
  }
}

const KIND_LABEL: Record<string, string> = {
  cwe: 'CWE', capec: 'CAPEC', attack: 'ATT&CK', d3fend: 'D3FEND', car: 'CAR', csf: 'CSF', asvs: 'ASVS', control: '800-53',
}

export function KnowledgeBasePage() {
  const stats = useQuery({ queryKey: ['kb-stats'], queryFn: () => api.kbStats() })
  const [query, setQuery] = useState('')
  const q = query.trim()
  const search = useQuery({ queryKey: ['kb-search', q], queryFn: () => api.kbSearch(q), enabled: q.length >= 2 })

  const total = stats.data ? Object.values(stats.data).reduce((a, b) => a + b, 0) : 0

  return (
    <div className="space-y-6">
      <PageHeader
        title="Knowledge base"
        subtitle="The reference layer behind every CVE — weaknesses, attack patterns, techniques, defenses and compliance controls, all interlinked."
      />

      {/* Aggregate stat */}
      {stats.data && (
        <div className="flex items-baseline gap-3">
          <span className="text-2xl font-bold text-zinc-100">{total.toLocaleString()}</span>
          <span className="text-sm text-zinc-500">total entries across {Object.keys(stats.data).length} sources</span>
        </div>
      )}

      {/* Search */}
      <div className="relative">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search across all sources — CWE, technique, control, requirement…"
          className="w-full rounded-lg border border-zinc-800 bg-zinc-900 py-2 pl-9 pr-3 text-sm text-zinc-200 placeholder-zinc-600"
        />
      </div>

      {q.length >= 2 && (
        <Card title={search.data ? `Results (${search.data.items.length})` : 'Searching…'}>
          {search.isPending ? (
            <p className="text-sm text-zinc-500">Searching…</p>
          ) : (search.data?.items.length ?? 0) === 0 ? (
            <p className="py-2 text-sm text-zinc-500">No matches.</p>
          ) : (
            <ul className="divide-y divide-zinc-800">
              {search.data!.items.map((h, i) => (
                <li key={`${h.kind}-${h.id}-${i}`}>
                  <Link to={hitLink(h)} className="flex items-baseline gap-2 py-2 text-sm hover:text-cyan-200">
                    <span className="w-14 shrink-0 text-[11px] font-semibold uppercase text-zinc-500">{KIND_LABEL[h.kind] ?? h.kind}</span>
                    <span className="font-mono text-xs text-cyan-300">{h.id}</span>
                    <span className="truncate text-zinc-300">{h.title}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}

      {/* Primary resources */}
      <div className="grid gap-3 sm:grid-cols-2">
        {PRIMARY.map((r) => <ResourceTile key={r.to} r={r} stats={stats.data} primary />)}
      </div>

      {/* Supporting references */}
      <section className="space-y-2">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-500">Supporting references</h2>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {SUPPORTING.map((r) => <ResourceTile key={r.to} r={r} stats={stats.data} />)}
        </div>
      </section>

      {/* How they connect */}
      <Card>
        <p className="text-sm text-zinc-400">
          <span className="font-medium text-zinc-300">How they connect:</span>{' '}
          A CVE is classified under a <Link to="/cwe" className="text-cyan-300 hover:text-cyan-200">CWE</Link> weakness, exploited by <Link to="/capec" className="text-cyan-300 hover:text-cyan-200">CAPEC</Link> patterns that map to <Link to="/attack" className="text-cyan-300 hover:text-cyan-200">ATT&CK</Link> techniques. Each technique is countered by <Link to="/d3fend" className="text-cyan-300 hover:text-cyan-200">D3FEND</Link> defenses, detected by <Link to="/car" className="text-cyan-300 hover:text-cyan-200">CAR</Link> analytics and mitigated by <Link to="/compliance" className="text-cyan-300 hover:text-cyan-200">NIST 800-53</Link> controls.
        </p>
      </Card>
    </div>
  )
}

function ResourceTile({ r, stats, primary }: { r: Resource; stats?: KBStats; primary?: boolean }) {
  const Icon = r.icon
  const count = r.stat && stats ? stats[r.stat] : undefined
  return (
    <Link to={r.to} className="group">
      <div className={`flex items-center gap-3 rounded-lg border border-zinc-800 bg-zinc-900/40 px-4 transition-colors group-hover:border-cyan-400/40 ${primary ? 'py-4' : 'py-3'}`}>
        <span className={`flex shrink-0 items-center justify-center rounded-lg bg-zinc-800 text-cyan-300 ${primary ? 'h-10 w-10' : 'h-8 w-8'}`}>
          <Icon className={primary ? 'h-5 w-5' : 'h-4 w-4'} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className={`font-semibold text-zinc-100 group-hover:text-cyan-200 ${primary ? 'text-sm' : 'text-xs'}`}>{r.name}</span>
            {count !== undefined && (
              <Tag tone="zinc">{count.toLocaleString()}</Tag>
            )}
          </div>
          <p className={`mt-0.5 text-zinc-500 ${primary ? 'text-sm' : 'text-xs'}`}>{r.desc}</p>
        </div>
      </div>
    </Link>
  )
}
