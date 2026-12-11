import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, BookOpenCheck, Building, Building2, CalendarClock, Check, ClipboardCheck, Cloud, Copy, FileText, Gauge, HelpCircle, Layers, ListChecks, Map as MapIcon, Route, Search, ShieldAlert, Sparkles, Target, Terminal, User, Users } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useState } from 'react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { ControlGuidance, GuidanceEvidence, GuidanceExample } from '../api/types'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { Chip, Panel } from './AttackKit'
import { Inline, Markdown } from './Markdown'

// The written guidance for one control, as tab bodies: what it asks and why,
// how to implement it at three sizes, the documents it needs, the evidence to
// collect (how, how often, by whom, with a sample), how it is audited, and
// how it maps to other frameworks and to Pahredar.

const base = '/compliance/frameworks'
export const docPath = (fw: string, slug: string) => `${base}/${fw}/documents/${slug}`
const ctlPath = (fw: string, id: string) => `${base}/${fw}/${encodeURIComponent(id)}`

export const FREQ: Record<string, { label: string; tone: Tone }> = {
  once: { label: 'Once', tone: 'zinc' }, annual: { label: 'Yearly', tone: 'sky' }, semiannual: { label: 'Every 6 months', tone: 'sky' },
  quarterly: { label: 'Quarterly', tone: 'violet' }, monthly: { label: 'Monthly', tone: 'amber' }, weekly: { label: 'Weekly', tone: 'orange' },
  daily: { label: 'Daily', tone: 'red' }, continuous: { label: 'Continuous', tone: 'emerald' }, 'per-event': { label: 'Each time it happens', tone: 'teal' },
  'per certification cycle': { label: 'Each certification cycle', tone: 'zinc' },
}
export const EVIDENCE_TYPE: Record<string, string> = {
  document: 'Document', record: 'Record', config: 'Configuration', log: 'Log', report: 'Report', ticket: 'Ticket', screenshot: 'Screenshot', interview: 'Interview', export: 'Export',
}
const KIND_LABEL: Record<string, string> = { policy: 'Policy', procedure: 'Procedure', plan: 'Plan', register: 'Register', record: 'Record', report: 'Report', statement: 'Statement', standard: 'Standard' }
const MAP_LABEL: Record<string, string> = { soc2: 'SOC 2', 'nist-csf': 'NIST CSF 2.0', 'nist-800-53': 'NIST SP 800-53', 'iso-27701': 'ISO 27701', cis: 'CIS Controls', 'pci-dss': 'PCI DSS', 'iso-27002': 'ISO 27002' }
const MAP_FW: Record<string, string> = { 'nist-800-53': 'nist-800-53', soc2: 'soc2', cis: 'cis-controls', 'pci-dss': 'pci-dss' }

export function FrameworkGuideNav({ fw, active }: { fw: string; active: 'controls' | 'journey' | 'documents' | 'evidence' }) {
  const items: [typeof active, string, string, LucideIcon][] = [
    ['controls', 'Clauses & controls', `${base}/${fw}`, Layers],
    ['journey', 'Certification journey', `${base}/${fw}/journey`, Route],
    ['documents', 'Documents', `${base}/${fw}/documents`, FileText],
  ]
  return (
    <nav className="flex flex-wrap gap-2" aria-label="Framework sections">
      {items.map(([k, label, to, Icon]) => (
        <Link key={k} to={to} className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm ring-1 transition-colors ${active === k ? 'bg-emerald-500/15 font-medium text-white ring-emerald-400/50' : 'bg-zinc-900/60 text-zinc-400 ring-zinc-800 hover:text-zinc-100'}`}>
          <Icon className={`h-4 w-4 ${active === k ? 'text-emerald-400' : ''}`} />{label}
        </Link>
      ))}
    </nav>
  )
}

function Bullets({ items, icon: Icon = Check, tone = 'sky' }: { items: string[]; icon?: LucideIcon; tone?: Tone }) {
  return (
    <ul className="space-y-2">
      {items.map((x, i) => <li key={i} className="flex gap-3 text-sm text-zinc-300"><Icon className={`mt-0.5 h-4 w-4 shrink-0 ${TONE[tone].text}`} /><span className="min-w-0"><Inline text={x} /></span></li>)}
    </ul>
  )
}

function Steps({ items }: { items: string[] }) {
  return (
    <ol className="space-y-2.5">
      {items.map((x, i) => (
        <li key={i} className="flex gap-3 text-sm text-zinc-300">
          <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-sky-500/15 text-xs font-semibold text-sky-300 ring-1 ring-sky-400/40">{i + 1}</span>
          <span className="min-w-0 pt-0.5"><Inline text={x} /></span>
        </li>
      ))}
    </ol>
  )
}

function CodeBlock({ code }: { code: string }) {
  const [done, setDone] = useState(false)
  return (
    <div className="relative">
      <pre className="overflow-x-auto rounded-lg bg-zinc-950 p-3 pr-10 font-mono text-xs leading-relaxed text-zinc-300 ring-1 ring-zinc-800">{code.trimEnd()}</pre>
      <button onClick={() => navigator.clipboard?.writeText(code).then(() => { setDone(true); setTimeout(() => setDone(false), 1200) }).catch(() => {})} title="Copy" className="absolute top-2 right-2 rounded p-1 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200">
        {done ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
      </button>
    </div>
  )
}

function ExampleCard({ e }: { e: GuidanceExample }) {
  return (
    <div className="space-y-2 rounded-lg bg-zinc-950/50 p-4 ring-1 ring-zinc-800">
      <div className="text-sm font-semibold text-zinc-100">{e.title}</div>
      {e.text && <p className="text-sm leading-relaxed text-zinc-300"><Inline text={e.text} /></p>}
      {e.code && <CodeBlock code={e.code} />}
    </div>
  )
}

// --- Overview -----------------------------------------------------------------------

export function GuidanceOverview({ d, side }: { d: ControlGuidance; side?: ReactNode }) {
  const attrs = Object.entries(d.attributes ?? {})
  const excl = { never: { label: 'Cannot be excluded', tone: 'red' as Tone }, rare: { label: 'Exclusion rarely justified', tone: 'amber' as Tone }, possible: { label: 'Can be excluded with justification', tone: 'emerald' as Tone } }[d.applicability.exclusion]
  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
      <div className="min-w-0 space-y-5">
        <Panel title="What this asks for" icon={FileText}><p className="text-sm leading-relaxed text-zinc-200"><Inline text={d.summary} /></p></Panel>
        <div className="flex items-start gap-3 rounded-xl border border-l-4 border-zinc-800 border-l-sky-500 bg-sky-500/[0.04] px-5 py-4">
          <Target className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" />
          <div><div className="text-sm font-semibold text-zinc-100">Why it matters</div><p className="mt-0.5 text-sm leading-relaxed text-zinc-300"><Inline text={d.intent} /></p></div>
        </div>
        <Panel title="In practice, you need to" icon={ListChecks}><Steps items={d.requirements} /></Panel>
        <Panel title="Risks if it is missing" icon={ShieldAlert}><Bullets items={d.risks} icon={AlertTriangle} tone="amber" /></Panel>
        <Panel title="Common mistakes" icon={AlertTriangle}><Bullets items={d.pitfalls} icon={AlertTriangle} tone="red" /></Panel>
      </div>
      <div className="space-y-5">
        {side}
        <Panel title="Applicability" icon={HelpCircle}>
          <Chip tone={excl.tone}>{excl.label}</Chip>
          <p className="mt-3 text-sm leading-relaxed text-zinc-300"><Inline text={d.applicability.notes} /></p>
          {d.applicability.examples?.length > 0 && <div className="mt-3"><Bullets items={d.applicability.examples} icon={Sparkles} tone="violet" /></div>}
        </Panel>
        {attrs.length > 0 && (
          <Panel title="Attributes" icon={Layers}>
            <dl className="space-y-2.5 text-sm">
              {attrs.map(([k, v]) => (
                <div key={k}>
                  <dt className="text-xs text-zinc-500">{k.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase())}</dt>
                  <dd className="mt-1 flex flex-wrap gap-1">{(Array.isArray(v) ? v : [v]).map((x) => <Chip key={x}>{x}</Chip>)}</dd>
                </div>
              ))}
            </dl>
          </Panel>
        )}
      </div>
    </div>
  )
}

// --- Implement ----------------------------------------------------------------------

export function GuidanceImplement({ d }: { d: ControlGuidance }) {
  const [size, setSize] = useState<'small' | 'growing' | 'enterprise'>('small')
  const sizes: [typeof size, string, string, LucideIcon][] = [
    ['small', 'Small team', '1–20 people, one product', User],
    ['growing', 'Growing company', '20–250 people, several teams', Users],
    ['enterprise', 'Enterprise', 'Many units, sites or products', Building2],
  ]
  return (
    <div className="space-y-5">
      <Panel title="How to implement it" icon={ListChecks} action={
        <div className="inline-flex rounded-lg border border-zinc-800 p-0.5 text-xs">
          {sizes.map(([k, label, , Icon]) => <button key={k} onClick={() => setSize(k)} className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 ${size === k ? 'bg-sky-500/15 text-sky-100 ring-1 ring-sky-400/40' : 'text-zinc-400 hover:text-zinc-200'}`}><Icon className="h-3.5 w-3.5" />{label}</button>)}
        </div>
      }>
        <p className="mb-4 text-xs text-zinc-500">{sizes.find((s) => s[0] === size)![2]}</p>
        <Steps items={d.implement[size] ?? []} />
      </Panel>
      {d.implement.examples?.length > 0 && (
        <Panel title="Worked examples" icon={Terminal}>
          <div className="grid gap-4 xl:grid-cols-2">{d.implement.examples.map((e, i) => <ExampleCard key={i} e={e} />)}</div>
        </Panel>
      )}
      <Panel title="Maturity levels" icon={Gauge}>
        <ol className="grid gap-3 lg:grid-cols-5">
          {d.maturity.map((m) => (
            <li key={m.level} className="rounded-lg bg-zinc-950/50 p-3 ring-1 ring-zinc-800">
              <div className="flex items-center gap-2"><span className={`flex h-6 w-6 items-center justify-center rounded-full text-xs font-bold ring-1 ${['bg-red-500/15 text-red-300 ring-red-400/40', 'bg-orange-500/15 text-orange-300 ring-orange-400/40', 'bg-amber-500/15 text-amber-300 ring-amber-400/40', 'bg-sky-500/15 text-sky-300 ring-sky-400/40', 'bg-emerald-500/15 text-emerald-300 ring-emerald-400/40'][m.level] ?? ''}`}>{m.level}</span><span className="text-sm font-semibold text-zinc-100">{m.name}</span></div>
              <p className="mt-2 text-xs leading-relaxed text-zinc-400"><Inline text={m.text} /></p>
            </li>
          ))}
        </ol>
      </Panel>
    </div>
  )
}

// --- Documents ----------------------------------------------------------------------

export function GuidanceDocuments({ fw, d }: { fw: string; d: ControlGuidance }) {
  const docs = useQuery({ queryKey: ['framework-documents', fw], queryFn: () => api.frameworkDocuments(fw) })
  const bySlug = new Map((docs.data?.items ?? []).map((x) => [x.slug, x]))
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {d.documents.map((r) => {
        const doc = bySlug.get(r.slug)
        return (
          <Link key={r.slug} to={docPath(fw, r.slug)} className="group flex flex-col rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900/70">
            <div className="flex items-start gap-3">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/10 ring-1 ring-emerald-500/25"><FileText className="h-5 w-5 text-emerald-400" /></span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-zinc-100 group-hover:text-white">{doc?.title ?? r.slug}</span>
                  {r.mandatory ? <Chip tone="red">Mandatory documented information</Chip> : <Chip>Expected by auditors</Chip>}
                  {doc && <Chip tone="zinc">{KIND_LABEL[doc.kind] ?? doc.kind}</Chip>}
                </div>
                {doc?.purpose && <p className="mt-1 text-xs text-zinc-500">{doc.purpose}</p>}
              </div>
            </div>
            <p className="mt-3 text-sm text-zinc-300"><span className="text-zinc-500">Why for this clause: </span><Inline text={r.why} /></p>
            {doc && <p className="mt-auto pt-3 text-xs text-zinc-500">Owner {doc.owner} · approved by {doc.approver} · review {doc.review.toLowerCase()}</p>}
          </Link>
        )
      })}
    </div>
  )
}

// --- Evidence -----------------------------------------------------------------------

export function GuidanceEvidenceList({ d }: { d: ControlGuidance }) {
  const [open, setOpen] = useState<string>(d.evidence[0]?.id ?? '')
  return (
    <div className="space-y-4">
      <div className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-zinc-800 text-[11px] tracking-wider text-zinc-500 uppercase">
            <tr><th className="px-4 py-2.5 font-medium">Evidence</th><th className="px-3 py-2.5 font-medium">Type</th><th className="px-3 py-2.5 font-medium">How often</th><th className="hidden px-3 py-2.5 font-medium md:table-cell">Owner</th><th className="hidden px-3 py-2.5 font-medium lg:table-cell">Keep for</th></tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/60">
            {d.evidence.map((e) => {
              const f = FREQ[e.frequency] ?? { label: e.frequency, tone: 'zinc' as Tone }
              return (
                <tr key={e.id} onClick={() => setOpen(e.id)} className={`cursor-pointer transition-colors ${open === e.id ? 'bg-sky-500/[0.06]' : 'hover:bg-zinc-800/30'}`}>
                  <td className="px-4 py-2.5 font-medium text-zinc-100">{e.name}</td>
                  <td className="px-3 py-2.5 text-zinc-400">{EVIDENCE_TYPE[e.type] ?? e.type}</td>
                  <td className="px-3 py-2.5"><Chip tone={f.tone}>{f.label}</Chip></td>
                  <td className="hidden px-3 py-2.5 text-zinc-400 md:table-cell">{e.owner}</td>
                  <td className="hidden px-3 py-2.5 text-xs text-zinc-500 lg:table-cell">{e.retention}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {d.evidence.filter((e) => e.id === open).map((e) => <EvidenceDetail key={e.id} e={e} />)}
    </div>
  )
}

function EvidenceDetail({ e }: { e: GuidanceEvidence }) {
  const f = FREQ[e.frequency] ?? { label: e.frequency, tone: 'zinc' as Tone }
  return (
    <section className="rounded-xl border border-sky-500/30 bg-zinc-900/40">
      <div className="flex flex-wrap items-center gap-2 border-b border-zinc-800/70 px-5 py-3.5">
        <ClipboardCheck className="h-[18px] w-[18px] text-sky-400" />
        <h3 className="flex-1 text-[15px] font-semibold text-zinc-100">{e.name}</h3>
        <Chip>{EVIDENCE_TYPE[e.type] ?? e.type}</Chip><Chip tone={f.tone}><CalendarClock className="mr-1 inline h-3 w-3" />{f.label}</Chip>
      </div>
      <div className="grid gap-5 p-5 xl:grid-cols-2">
        <div className="space-y-4">
          <div>
            <div className="mb-1.5 text-xs font-semibold tracking-wider text-zinc-500 uppercase">What good evidence looks like</div>
            <p className="text-sm leading-relaxed text-zinc-200"><Inline text={e.good} /></p>
          </div>
          <div>
            <div className="mb-1.5 text-xs font-semibold tracking-wider text-zinc-500 uppercase">How to collect it</div>
            <Steps items={e.collect} />
          </div>
          {(e.commands?.length ?? 0) > 0 && (
            <div className="space-y-3">
              <div className="text-xs font-semibold tracking-wider text-zinc-500 uppercase">Commands</div>
              {e.commands!.map((c, i) => <div key={i}><div className="mb-1 text-xs text-zinc-400">{c.title}</div>{c.code && <CodeBlock code={c.code} />}{c.text && <p className="mt-1 text-xs text-zinc-500">{c.text}</p>}</div>)}
            </div>
          )}
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
            <dt className="text-zinc-500">Owner</dt><dd className="text-zinc-200">{e.owner}</dd>
            <dt className="text-zinc-500">Keep for</dt><dd className="text-zinc-200">{e.retention}</dd>
          </dl>
        </div>
        <div>
          <div className="mb-1.5 flex items-center gap-2 text-xs font-semibold tracking-wider text-zinc-500 uppercase">Sample evidence <Chip tone="amber">fictional — Example Co</Chip></div>
          <div className="rounded-lg bg-zinc-950/50 p-4 ring-1 ring-zinc-800"><Markdown text={e.sample} /></div>
        </div>
      </div>
    </section>
  )
}

// --- Audit --------------------------------------------------------------------------

export function GuidanceAudit({ d }: { d: ControlGuidance }) {
  const a = d.audit
  return (
    <div className="grid gap-5 xl:grid-cols-2">
      <Panel title="What the auditor will ask" icon={HelpCircle}><Bullets items={a.questions} icon={HelpCircle} tone="sky" /></Panel>
      <div className="space-y-5">
        <Panel title="What the auditor inspects" icon={Search}><Bullets items={a.inspect} icon={Search} tone="violet" /></Panel>
        <Panel title="Sampling" icon={BookOpenCheck}><p className="text-sm leading-relaxed text-zinc-300"><Inline text={a.sampling} /></p></Panel>
      </div>
      <Panel title="Typical major nonconformities" icon={ShieldAlert}><Bullets items={a.nonconformities.major} icon={ShieldAlert} tone="red" /></Panel>
      <Panel title="Typical minor nonconformities" icon={AlertTriangle}><Bullets items={a.nonconformities.minor} icon={AlertTriangle} tone="amber" /></Panel>
      {a.tips?.length > 0 && <Panel title="Tips for the audit" icon={Sparkles} className="xl:col-span-2"><Bullets items={a.tips} icon={Sparkles} tone="emerald" /></Panel>}
    </div>
  )
}

// --- Mappings -----------------------------------------------------------------------

export function GuidanceMappings({ fw, d }: { fw: string; d: ControlGuidance }) {
  return (
    <div className="grid gap-5 xl:grid-cols-2">
      <div className="space-y-5">
        <Panel title="Related clauses and controls" icon={MapIcon}>
          <div className="flex flex-wrap gap-1.5">{d.related.map((r) => <Chip key={r} tone="emerald" to={ctlPath(fw, r)}><span className="font-mono">{r}</span></Chip>)}</div>
        </Panel>
        <Panel title="Other frameworks" icon={Layers}>
          <dl className="space-y-3">
            {Object.entries(d.mappings ?? {}).map(([k, ids]) => (
              <div key={k}>
                <dt className="text-xs font-semibold text-zinc-400">{MAP_LABEL[k] ?? k}</dt>
                <dd className="mt-1 flex flex-wrap gap-1">{(Array.isArray(ids) ? ids : [String(ids)]).map((x) => {
                  const target = MAP_FW[k] && /^[A-Za-z0-9.()-]+$/.test(x) ? ctlPath(MAP_FW[k], k === 'nist-800-53' ? x.replace(/-(\d)$/, '-0$1') : x) : undefined
                  return <Chip key={x} tone={target ? 'sky' : 'zinc'} to={target}><span className="font-mono">{x}</span></Chip>
                })}</dd>
              </div>
            ))}
          </dl>
        </Panel>
      </div>
      <Panel title="What Pahredar gives you for this" icon={Cloud}>
        {d.pahredar.length === 0 ? <p className="text-sm text-zinc-500">Nothing automated for this one — it is a management activity.</p> : (
          <ul className="space-y-3">
            {d.pahredar.map((p, i) => (
              <li key={i} className="rounded-lg bg-zinc-950/50 p-3 ring-1 ring-zinc-800">
                <Link to={p.path} className="inline-flex items-center gap-1.5 text-sm font-semibold text-sky-300 hover:text-sky-200"><Building className="h-4 w-4" />{p.feature}</Link>
                <p className="mt-1 text-sm text-zinc-400"><Inline text={p.provides} /></p>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  )
}
