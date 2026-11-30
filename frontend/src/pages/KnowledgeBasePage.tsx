import { Activity, BadgeCheck, BookOpen, ClipboardCheck, Grid3x3, ListTree, Network, ShieldCheck, ShieldPlus, Swords } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { Link } from 'react-router'
import { Card, PageHeader } from '../components/ui'

// KnowledgeBasePage is the hub for the knowledge base: one cohesive entry point
// that explains each reference resource and how they interlock (a CVE's
// weakness → attack pattern → technique → mitigating control).

type Resource = {
  to: string
  name: string
  icon: LucideIcon
  what: string
  when: string
}

const WEAKNESS: Resource[] = [
  { to: '/cwe', name: 'CWE', icon: ListTree, what: 'MITRE Common Weakness Enumeration — the full dictionary of root weakness types (incl. deprecated), with consequences, mitigations, code examples and illustration diagrams.', when: 'Understand the flaw class a CVE is classified under.' },
  { to: '/capec', name: 'CAPEC', icon: Swords, what: 'MITRE Common Attack Pattern Enumeration — how adversaries exploit weaknesses: prerequisites, execution flow, indicators and mitigations.', when: 'See the "how" that bridges a weakness (CWE) to a technique (ATT&CK).' },
  { to: '/attack', name: 'MITRE ATT&CK', icon: Grid3x3, what: 'Adversary tactics and techniques across the Enterprise, ICS and Mobile matrices, with groups, software, campaigns, mitigations and data sources.', when: 'Place behaviour on the kill chain and pivot to actors and tooling.' },
]

const DEFENSE: Resource[] = [
  { to: '/d3fend', name: 'MITRE D3FEND', icon: ShieldCheck, what: 'The defensive counterpart to ATT&CK — a taxonomy of countermeasures across seven tactics (Model → Restore).', when: 'Find the defensive techniques that answer an offensive one.' },
  { to: '/car', name: 'MITRE CAR', icon: Activity, what: 'The Cyber Analytics Repository — detection analytics mapped to the ATT&CK techniques they help detect.', when: 'Turn an adversary technique into a concrete detection idea.' },
  { to: '/compliance', name: 'Compliance (NIST 800-53)', icon: ShieldPlus, what: 'NIST SP 800-53 Rev 5 controls mapped to the ATT&CK techniques they mitigate (Center for Threat-Informed Defense).', when: 'Roll a CVE’s techniques up to the controls that counter them.' },
  { to: '/csf', name: 'NIST CSF 2.0', icon: BadgeCheck, what: 'The NIST Cybersecurity Framework 2.0 Core — six functions (Govern, Identify, Protect, Detect, Respond, Recover) organised into categories and subcategories.', when: 'Frame a security programme at the outcome level.' },
  { to: '/owasp', name: 'OWASP Top 10', icon: BookOpen, what: 'OWASP’s Top 10 risk lists across web, API, mobile, LLM/GenAI, CI/CD and Kubernetes, each risk with examples, impact, prevention and mapped CWEs.', when: 'Frame application risk for developers and reviews.' },
  { to: '/asvs', name: 'OWASP ASVS', icon: ClipboardCheck, what: 'The Application Security Verification Standard v5 — 345 requirements by chapter, tagged L1/L2/L3.', when: 'Build a verification checklist to design and test against.' },
  { to: '/opencre', name: 'OpenCRE', icon: Network, what: 'OWASP Common Requirement Enumeration — security topics cross-referenced to where they are covered across standards (ASVS, CWE, NIST, Cheat Sheets, WSTG, ISO 27001 …).', when: 'Jump from one topic to the matching section of every standard.' },
]

function ResourceCard({ r }: { r: Resource }) {
  const Icon = r.icon
  return (
    <Link to={r.to} className="group">
      <Card className="h-full transition-colors group-hover:border-cyan-400/40">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-zinc-800 text-cyan-300"><Icon className="h-5 w-5" /></span>
          <div className="min-w-0">
            <div className="text-sm font-semibold text-zinc-100 group-hover:text-cyan-200">{r.name}</div>
            <p className="mt-1 text-sm text-zinc-400">{r.what}</p>
            <p className="mt-1.5 text-xs text-zinc-500"><span className="text-zinc-400">When:</span> {r.when}</p>
          </div>
        </div>
      </Card>
    </Link>
  )
}

export function KnowledgeBasePage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Knowledge base"
        subtitle="The reference layer behind every CVE: the weakness it stems from, the attack patterns and techniques that exploit it, and the defenses and controls that counter it. These resources interlock — follow the links from a CVE through CWE → CAPEC → ATT&CK → NIST 800-53."
      />

      <section className="space-y-3">
        <h2 className="text-sm font-semibold text-zinc-300">Weaknesses, patterns & adversary behaviour</h2>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {WEAKNESS.map((r) => <ResourceCard key={r.to} r={r} />)}
        </div>
      </section>

      <section className="space-y-3">
        <h2 className="text-sm font-semibold text-zinc-300">Defenses, standards & compliance</h2>
        <div className="grid gap-3 md:grid-cols-2">
          {DEFENSE.map((r) => <ResourceCard key={r.to} r={r} />)}
        </div>
      </section>

      <Card title="How they connect">
        <p className="text-sm text-zinc-400">
          A CVE is classified under a <Link to="/cwe" className="text-cyan-300 hover:text-cyan-200">CWE</Link> weakness. That weakness is exploited by <Link to="/capec" className="text-cyan-300 hover:text-cyan-200">CAPEC</Link> attack patterns, which map to <Link to="/attack" className="text-cyan-300 hover:text-cyan-200">ATT&CK</Link> techniques. Each technique is countered by <Link to="/d3fend" className="text-cyan-300 hover:text-cyan-200">D3FEND</Link> defensive techniques and mitigated by <Link to="/compliance" className="text-cyan-300 hover:text-cyan-200">NIST 800-53</Link> controls — so every CVE page rolls up to the controls that address it.
        </p>
      </Card>
    </div>
  )
}
