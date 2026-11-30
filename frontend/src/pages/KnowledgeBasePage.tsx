import { useQuery } from '@tanstack/react-query'
import { Activity, BadgeCheck, BookOpen, ClipboardCheck, FlaskConical, Grid3x3, ListTree, Network, Search, ShieldCheck, ShieldPlus, Smartphone, Swords } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { KBHit, KBStats } from '../api/types'
import { Card, PageHeader } from '../components/ui'

// KnowledgeBasePage is the hub for the knowledge base: one cohesive entry point
// with live counts, a cross-resource search, and how each reference interlocks.

type Resource = {
  to: string
  name: string
  icon: LucideIcon
  stat?: keyof KBStats
  what: string
  when: string
}

const WEAKNESS: Resource[] = [
  { to: '/cwe', name: 'CWE', icon: ListTree, stat: 'cwe', what: 'MITRE Common Weakness Enumeration — the full dictionary of root weakness types (incl. deprecated), with consequences, mitigations, code examples and illustration diagrams.', when: 'Understand the flaw class a CVE is classified under.' },
  { to: '/capec', name: 'CAPEC', icon: Swords, stat: 'capec', what: 'MITRE Common Attack Pattern Enumeration — how adversaries exploit weaknesses: prerequisites, execution flow, indicators and mitigations.', when: 'See the "how" that bridges a weakness (CWE) to a technique (ATT&CK).' },
  { to: '/attack', name: 'MITRE ATT&CK', icon: Grid3x3, stat: 'attack', what: 'Adversary tactics and techniques across the Enterprise, ICS and Mobile matrices, with groups, software, campaigns, mitigations and data sources.', when: 'Place behaviour on the kill chain and pivot to actors and tooling.' },
]

const DEFENSE: Resource[] = [
  { to: '/d3fend', name: 'MITRE D3FEND', icon: ShieldCheck, stat: 'd3fend', what: 'The defensive counterpart to ATT&CK — a taxonomy of countermeasures across seven tactics (Model → Restore).', when: 'Find the defensive techniques that answer an offensive one.' },
  { to: '/car', name: 'MITRE CAR', icon: Activity, stat: 'car', what: 'The Cyber Analytics Repository — detection analytics mapped to the ATT&CK techniques they help detect.', when: 'Turn an adversary technique into a concrete detection idea.' },
  { to: '/compliance', name: 'Compliance (NIST 800-53)', icon: ShieldPlus, stat: 'controls', what: 'NIST SP 800-53 Rev 5 controls mapped to the ATT&CK techniques they mitigate (Center for Threat-Informed Defense).', when: 'Roll a CVE’s techniques up to the controls that counter them.' },
  { to: '/csf', name: 'NIST CSF 2.0', icon: BadgeCheck, stat: 'csf', what: 'The NIST Cybersecurity Framework 2.0 Core — six functions (Govern, Identify, Protect, Detect, Respond, Recover) organised into categories and subcategories.', when: 'Frame a security programme at the outcome level.' },
  { to: '/owasp', name: 'OWASP Top 10', icon: BookOpen, what: 'OWASP’s Top 10 risk lists across web, API, mobile, LLM/GenAI, CI/CD and Kubernetes, each risk with examples, impact, prevention and mapped CWEs.', when: 'Frame application risk for developers and reviews.' },
  { to: '/asvs', name: 'OWASP ASVS', icon: ClipboardCheck, stat: 'asvs', what: 'The Application Security Verification Standard v5 — requirements by chapter, tagged L1/L2/L3.', when: 'Build a verification checklist to design and test against.' },
  { to: '/masvs', name: 'OWASP MASVS', icon: Smartphone, what: 'The Mobile Application Security Verification Standard v2 — control groups for mobile apps (storage, crypto, auth, network, platform, code, resilience, privacy).', when: 'Verify a mobile app against a mobile-specific standard.' },
  { to: '/wstg', name: 'OWASP WSTG', icon: FlaskConical, what: 'The Web Security Testing Guide checklist — test categories and individual tests with objectives.', when: 'Drive a web application penetration test.' },
  { to: '/opencre', name: 'OpenCRE', icon: Network, stat: 'opencre', what: 'OWASP Common Requirement Enumeration — security topics cross-referenced to where they are covered across standards (ASVS, CWE, NIST, Cheat Sheets, WSTG, ISO 27001 …).', when: 'Jump from one topic to the matching section of every standard.' },
]

function ResourceCard({ r, stats }: { r: Resource; stats?: KBStats }) {
  const Icon = r.icon
  const count = r.stat && stats ? stats[r.stat] : undefined
  return (
    <Link to={r.to} className="group">
      <Card className="h-full transition-colors group-hover:border-cyan-400/40">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-zinc-800 text-cyan-300"><Icon className="h-5 w-5" /></span>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-zinc-100 group-hover:text-cyan-200">{r.name}</span>
              {count !== undefined && <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[11px] text-zinc-400">{count.toLocaleString()}</span>}
            </div>
            <p className="mt-1 text-sm text-zinc-400">{r.what}</p>
            <p className="mt-1.5 text-xs text-zinc-500"><span className="text-zinc-400">When:</span> {r.when}</p>
          </div>
        </div>
      </Card>
    </Link>
  )
}

// hitLink maps a search hit to its resource page.
function hitLink(h: KBHit): string {
  switch (h.kind) {
    case 'cwe': return `/cwe/${h.id}`
    case 'capec': return `/capec/${h.id}`
    case 'attack': return `/attack/techniques/${h.id}`
    case 'd3fend': return `/d3fend/${h.id}`
    case 'car': return '/car'
    case 'csf': return '/csf'
    case 'asvs': return '/asvs'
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

  return (
    <div className="space-y-6">
      <PageHeader
        title="Knowledge base"
        subtitle="The reference layer behind every CVE: the weakness it stems from, the attack patterns and techniques that exploit it, and the defenses and controls that counter it. These resources interlock — follow the links from a CVE through CWE → CAPEC → ATT&CK → NIST 800-53."
      />

      <div className="relative">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search the knowledge base — a CWE, technique, control, requirement…"
          className="w-full rounded-lg border border-zinc-800 bg-zinc-900 py-2 pl-9 pr-3 text-sm text-zinc-200 placeholder-zinc-600"
        />
      </div>

      {q.length >= 2 && (
        <Card title={search.data ? `Results for “${q}” (${search.data.items.length})` : `Results for “${q}”`}>
          {search.isPending ? (
            <p className="text-sm text-zinc-500">Searching…</p>
          ) : (search.data?.items.length ?? 0) === 0 ? (
            <p className="py-2 text-sm text-zinc-500">Nothing in the knowledge base matches.</p>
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

      <section className="space-y-3">
        <h2 className="text-sm font-semibold text-zinc-300">Weaknesses, patterns & adversary behaviour</h2>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {WEAKNESS.map((r) => <ResourceCard key={r.to} r={r} stats={stats.data} />)}
        </div>
      </section>

      <section className="space-y-3">
        <h2 className="text-sm font-semibold text-zinc-300">Defenses, standards & compliance</h2>
        <div className="grid gap-3 md:grid-cols-2">
          {DEFENSE.map((r) => <ResourceCard key={r.to} r={r} stats={stats.data} />)}
        </div>
      </section>

      <Card title="How they connect">
        <p className="text-sm text-zinc-400">
          A CVE is classified under a <Link to="/cwe" className="text-cyan-300 hover:text-cyan-200">CWE</Link> weakness. That weakness is exploited by <Link to="/capec" className="text-cyan-300 hover:text-cyan-200">CAPEC</Link> attack patterns, which map to <Link to="/attack" className="text-cyan-300 hover:text-cyan-200">ATT&CK</Link> techniques. Each technique is countered by <Link to="/d3fend" className="text-cyan-300 hover:text-cyan-200">D3FEND</Link> defensive techniques, detected by <Link to="/car" className="text-cyan-300 hover:text-cyan-200">CAR</Link> analytics and mitigated by <Link to="/compliance" className="text-cyan-300 hover:text-cyan-200">NIST 800-53</Link> controls — so every CVE page rolls up to the controls that address it.
        </p>
      </Card>
    </div>
  )
}
