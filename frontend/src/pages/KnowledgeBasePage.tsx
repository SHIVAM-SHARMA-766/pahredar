import { useQuery } from '@tanstack/react-query'
import { Activity, ArrowRight, BookOpen, ChevronRight, Grid3x3, ListTree, Network, Search, ShieldCheck, ShieldPlus, Swords, BadgeCheck } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { KBHit, KBStats } from '../api/types'
import { PageHeader } from '../components/ui'

type Resource = { to: string; name: string; icon: LucideIcon; stat?: keyof KBStats; desc: string; color: string; bg: string }

const PRIMARY: Resource[] = [
  { to: '/cwe', name: 'CWE', icon: ListTree, stat: 'cwe', desc: 'Weakness dictionary — root-cause flaw types behind CVEs', color: 'text-rose-300', bg: 'bg-rose-500/10' },
  { to: '/attack', name: 'MITRE ATT&CK', icon: Grid3x3, stat: 'attack', desc: 'Adversary tactics & techniques across Enterprise, ICS, Mobile', color: 'text-violet-300', bg: 'bg-violet-500/10' },
  { to: '/owasp', name: 'OWASP', icon: BookOpen, desc: 'Top 10 risk lists, ASVS, MASVS & WSTG standards', color: 'text-cyan-300', bg: 'bg-cyan-500/10' },
  { to: '/compliance', name: 'Standards', icon: ShieldPlus, stat: 'controls', desc: 'NIST 800-53 controls, CSF 2.0 framework & OpenCRE cross-links', color: 'text-emerald-300', bg: 'bg-emerald-500/10' },
]

const SUPPORTING: Resource[] = [
  { to: '/capec', name: 'CAPEC', icon: Swords, stat: 'capec', desc: 'Attack patterns — how weaknesses are exploited', color: 'text-amber-300', bg: 'bg-amber-500/10' },
  { to: '/d3fend', name: 'D3FEND', icon: ShieldCheck, stat: 'd3fend', desc: 'Defensive techniques countering ATT&CK', color: 'text-emerald-300', bg: 'bg-emerald-500/10' },
  { to: '/car', name: 'CAR', icon: Activity, stat: 'car', desc: 'Detection analytics mapped to ATT&CK', color: 'text-amber-300', bg: 'bg-amber-500/10' },
  { to: '/compliance/csf', name: 'CSF 2.0', icon: BadgeCheck, stat: 'csf', desc: 'Cybersecurity Framework outcomes', color: 'text-violet-300', bg: 'bg-violet-500/10' },
  { to: '/compliance/opencre', name: 'OpenCRE', icon: Network, stat: 'opencre', desc: 'Cross-standard topic references', color: 'text-sky-300', bg: 'bg-sky-500/10' },
]

const CHAIN: { label: string; to: string; verb: string }[] = [
  { label: 'CVE', to: '/cves', verb: 'is classified under' },
  { label: 'CWE', to: '/cwe', verb: 'exploited by' },
  { label: 'CAPEC', to: '/capec', verb: 'maps to' },
  { label: 'ATT&CK', to: '/attack', verb: 'countered by' },
  { label: 'D3FEND', to: '/d3fend', verb: 'detected by' },
  { label: 'CAR', to: '/car', verb: 'mitigated by' },
  { label: '800-53', to: '/compliance/frameworks/nist-800-53', verb: '' },
]

function hitLink(h: KBHit): string {
  switch (h.kind) {
    case 'cwe': return `/cwe/${h.id}`
    case 'capec': return `/capec/${h.id}`
    case 'attack': return `/attack/techniques/${h.id}`
    case 'd3fend': return `/d3fend/${h.id}`
    case 'car': return '/car'
    case 'csf': return `/compliance/csf?q=${encodeURIComponent(h.id)}`
    case 'asvs': return '/owasp/asvs'
    case 'control': return `/compliance/frameworks/nist-800-53/${encodeURIComponent(h.id)}`
    default: return '/kb'
  }
}

const KIND_LABEL: Record<string, string> = {
  cwe: 'CWE', capec: 'CAPEC', attack: 'ATT&CK', d3fend: 'D3FEND', car: 'CAR', csf: 'CSF', asvs: 'ASVS', control: '800-53',
}

const KIND_COLOR: Record<string, string> = {
  cwe: 'text-rose-300', capec: 'text-amber-300', attack: 'text-violet-300', d3fend: 'text-emerald-300',
  car: 'text-amber-300', csf: 'text-violet-300', asvs: 'text-cyan-300', control: 'text-emerald-300',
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

      {/* Stats strip + search */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
          {stats.data && (
            <>
              <div>
                <div className="font-mono text-2xl font-bold tracking-tight text-white tabular-nums">{total.toLocaleString()}</div>
                <div className="text-[11px] font-medium tracking-wider text-zinc-500 uppercase">total entries</div>
              </div>
              <div className="hidden h-8 w-px bg-zinc-800 sm:block" />
              <div className="flex flex-wrap gap-x-4 gap-y-1">
                {([...PRIMARY, ...SUPPORTING] as Resource[]).map((r) => {
                  const count = r.stat && stats.data ? stats.data[r.stat] : undefined
                  if (count === undefined) return null
                  return (
                    <Link key={r.to} to={r.to} className="group flex items-center gap-1.5 text-xs">
                      <span className={`${r.color} transition-colors group-hover:brightness-125`}>{r.name}</span>
                      <span className="font-semibold text-zinc-300 tabular-nums">{count.toLocaleString()}</span>
                    </Link>
                  )
                })}
              </div>
            </>
          )}
        </div>

        <div className="relative mt-4">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search across all sources — CWE, technique, control, requirement..."
            className="w-full rounded-lg border border-zinc-700/50 bg-zinc-800/50 py-2.5 pl-9 pr-3 text-sm text-zinc-200 placeholder-zinc-600 focus:border-cyan-400/40 focus:ring-1 focus:ring-cyan-400/20 focus:outline-none"
          />
        </div>

        {q.length >= 2 && (
          <div className="mt-3">
            {search.isPending ? (
              <p className="py-2 text-sm text-zinc-500">Searching...</p>
            ) : (search.data?.items.length ?? 0) === 0 ? (
              <p className="py-2 text-sm text-zinc-500">No matches.</p>
            ) : (
              <>
                <div className="mb-2 text-xs text-zinc-500">{search.data!.items.length} results</div>
                <ul className="divide-y divide-zinc-800/50">
                  {search.data!.items.map((h, i) => (
                    <li key={`${h.kind}-${h.id}-${i}`}>
                      <Link to={hitLink(h)} className="group flex items-center gap-3 rounded-md py-2 px-1 transition-colors hover:bg-zinc-800/40">
                        <span className={`w-14 shrink-0 text-[11px] font-semibold uppercase ${KIND_COLOR[h.kind] ?? 'text-zinc-500'}`}>{KIND_LABEL[h.kind] ?? h.kind}</span>
                        <span className="font-mono text-xs text-zinc-400">{h.id}</span>
                        <span className="min-w-0 flex-1 truncate text-sm text-zinc-300 group-hover:text-cyan-200">{h.title}</span>
                        <ChevronRight className="h-3.5 w-3.5 shrink-0 text-zinc-700 group-hover:text-zinc-400" />
                      </Link>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        )}
      </div>

      {/* Primary resources */}
      <div className="grid gap-3 sm:grid-cols-2">
        {PRIMARY.map((r) => <PrimaryTile key={r.to} r={r} stats={stats.data} />)}
      </div>

      {/* Supporting references */}
      <section className="space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-500">Supporting references</h2>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {SUPPORTING.map((r) => <SupportingTile key={r.to} r={r} stats={stats.data} />)}
        </div>
      </section>

      {/* How they connect — visual chain */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-4">
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-zinc-500">How they connect</h3>
        <div className="flex flex-wrap items-center gap-y-2">
          {CHAIN.map((step) => (
            <div key={step.label} className="flex items-center">
              <Link to={step.to} className="rounded-md bg-zinc-800/80 px-2.5 py-1 text-xs font-semibold text-cyan-300 transition-colors hover:bg-zinc-700 hover:text-cyan-200">{step.label}</Link>
              {step.verb && (
                <>
                  <span className="mx-2 text-[11px] text-zinc-600">{step.verb}</span>
                  <ArrowRight className="mr-2 h-3 w-3 text-zinc-700" />
                </>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

function PrimaryTile({ r, stats }: { r: Resource; stats?: KBStats }) {
  const Icon = r.icon
  const count = r.stat && stats ? stats[r.stat] : undefined
  return (
    <Link to={r.to} className="group">
      <div className="flex items-start gap-4 rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-4 transition-colors hover:border-zinc-700">
        <span className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-lg ${r.bg}`}>
          <Icon className={`h-5 w-5 ${r.color}`} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="text-sm font-semibold text-zinc-100 group-hover:text-cyan-200">{r.name}</span>
            {count !== undefined && (
              <span className="rounded-md bg-zinc-800/80 px-2 py-0.5 text-[11px] font-semibold text-zinc-400 tabular-nums">{count.toLocaleString()}</span>
            )}
            <ChevronRight className="ml-auto h-4 w-4 text-zinc-700 transition-transform group-hover:translate-x-0.5 group-hover:text-zinc-500" />
          </div>
          <p className="mt-1 text-sm leading-relaxed text-zinc-500">{r.desc}</p>
        </div>
      </div>
    </Link>
  )
}

function SupportingTile({ r, stats }: { r: Resource; stats?: KBStats }) {
  const Icon = r.icon
  const count = r.stat && stats ? stats[r.stat] : undefined
  return (
    <Link to={r.to} className="group">
      <div className="flex items-center gap-3 rounded-lg border border-zinc-800 bg-zinc-900/40 px-4 py-3 transition-colors hover:border-zinc-700">
        <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-md ${r.bg}`}>
          <Icon className={`h-4 w-4 ${r.color}`} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-zinc-100 group-hover:text-cyan-200">{r.name}</span>
            {count !== undefined && (
              <span className="rounded bg-zinc-800/80 px-1.5 py-0.5 text-[10px] font-semibold text-zinc-400 tabular-nums">{count.toLocaleString()}</span>
            )}
          </div>
          <p className="mt-0.5 text-xs text-zinc-500">{r.desc}</p>
        </div>
      </div>
    </Link>
  )
}
