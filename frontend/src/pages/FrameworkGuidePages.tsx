import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, BadgeCheck, CalendarRange, Clock, Download, FileText, Flag, HelpCircle, Layers, ListChecks, Route, ShieldCheck, Sparkles, Users } from 'lucide-react'
import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import type { FrameworkDocument } from '../api/types'
import { Chip, Empty, ErrorPanel, Loading, Panel } from '../components/AttackKit'
import { docPath, FrameworkGuideNav } from '../components/ControlGuidance'
import { StandardsShell } from '../components/KbShells'
import { Inline, Markdown } from '../components/Markdown'
import { useFrameworks } from '../lib/standards'

// A framework's walkthrough pages: the certification journey (stages,
// audits, roles, a sample timeline, FAQ) and the document library — every
// template with a complete sample for a fictional company.

const base = '/compliance/frameworks'
const ctlPath = (fw: string, id: string) => `${base}/${fw}/${encodeURIComponent(id)}`
const KIND_LABEL: Record<string, string> = { policy: 'Policy', procedure: 'Procedure', plan: 'Plan', register: 'Register', record: 'Record', report: 'Report', statement: 'Statement', standard: 'Standard' }

function useShellBits(fw: string) {
  const fws = useFrameworks()
  const meta = fws.byId.get(fw)
  const crumbs = [{ label: 'Standards', to: `${base}?category=standard` }, { label: meta?.short ?? fw, to: `${base}/${fw}` }]
  return { meta, crumbs }
}

function Notice() {
  return (
    <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/[0.06] px-4 py-3 text-sm text-amber-100">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
      <span>Original guidance written for Pahredar — not the text of the standard. Samples use a fictional company, <em>Example Co</em>; replace every highlighted value with your own.</span>
    </div>
  )
}

// --- Certification journey ------------------------------------------------------------

export function FrameworkJourneyPage() {
  const { fw = '' } = useParams()
  const { meta, crumbs } = useShellBits(fw)
  const q = useQuery({ queryKey: ['framework-guide', fw], queryFn: () => api.frameworkGuide(fw), retry: false })
  const [open, setOpen] = useState(0)
  const shell = (body: React.ReactNode) => <StandardsShell title={meta ? `${meta.short} certification journey` : 'Certification journey'} subtitle="From the decision to certify to the certificate and the audits that keep it." crumbs={[...crumbs, { label: 'Certification journey' }]}>{body}</StandardsShell>
  if (q.isPending) return shell(<Loading />)
  if (q.isError) return shell(<Empty>No walkthrough for this framework yet.</Empty>)
  const g = q.data
  const stage = g.journey[open]
  return shell(
    <>
      <Notice />
      <FrameworkGuideNav fw={fw} active="journey" />
      <Panel title="Overview" icon={Layers}><Markdown text={g.overview} /></Panel>

      <section className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5">
        <h2 className="mb-4 flex items-center gap-2 text-[15px] font-semibold text-zinc-100"><Route className="h-[18px] w-[18px] text-emerald-400" />The journey, stage by stage</h2>
        <ol className="flex gap-2 overflow-x-auto pb-2">
          {g.journey.map((s, i) => (
            <li key={s.key} className="shrink-0">
              <button onClick={() => setOpen(i)} className={`flex w-40 flex-col items-start rounded-lg p-3 text-left ring-1 transition-colors ${open === i ? 'bg-emerald-500/10 ring-emerald-400/50' : 'bg-zinc-950/50 ring-zinc-800 hover:ring-zinc-700'}`}>
                <span className={`flex h-6 w-6 items-center justify-center rounded-full text-xs font-bold ${open === i ? 'bg-emerald-500/25 text-emerald-200' : 'bg-zinc-800 text-zinc-400'}`}>{i + 1}</span>
                <span className="mt-2 text-sm font-medium text-zinc-100">{s.title}</span>
                <span className="mt-0.5 text-[11px] text-zinc-500">{s.duration}</span>
              </button>
            </li>
          ))}
        </ol>
        {stage && (
          <div className="mt-4 grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2"><h3 className="text-lg font-semibold text-white">{open + 1}. {stage.title}</h3><Chip tone="sky"><Clock className="mr-1 inline h-3 w-3" />{stage.duration}</Chip></div>
              <p className="text-sm leading-relaxed text-zinc-300"><Inline text={stage.what} /></p>
              <ol className="space-y-2.5">{stage.steps.map((x, i) => <li key={i} className="flex gap-3 text-sm text-zinc-300"><span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-sky-500/15 text-xs font-semibold text-sky-300 ring-1 ring-sky-400/40">{i + 1}</span><span className="pt-0.5"><Inline text={x} /></span></li>)}</ol>
            </div>
            <div className="space-y-4">
              <div className="rounded-lg bg-zinc-950/50 p-4 ring-1 ring-zinc-800">
                <div className="mb-2 text-xs font-semibold tracking-wider text-zinc-500 uppercase">You come out with</div>
                <ul className="space-y-1.5">{stage.outputs.map((x, i) => <li key={i} className="flex gap-2 text-sm text-zinc-200"><BadgeCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" /><Inline text={x} /></li>)}</ul>
              </div>
              {stage.clauses?.length > 0 && <div className="flex flex-wrap gap-1.5">{stage.clauses.map((c) => <Chip key={c} tone="emerald" to={ctlPath(fw, c)}><span className="font-mono">{c}</span></Chip>)}</div>}
              {stage.tips?.length > 0 && <div className="rounded-lg bg-emerald-500/[0.05] p-4 ring-1 ring-emerald-500/20"><div className="mb-2 text-xs font-semibold tracking-wider text-emerald-300/80 uppercase">Tips</div><ul className="space-y-1.5">{stage.tips.map((x, i) => <li key={i} className="flex gap-2 text-sm text-zinc-300"><Sparkles className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" /><Inline text={x} /></li>)}</ul></div>}
            </div>
          </div>
        )}
      </section>

      {g.structure?.length > 0 && <Sections title="How the standard is organised" icon={Layers} items={g.structure} />}
      <Panel title={`Mandatory documented information (${g.mandatory_documents.length})`} icon={FileText} flush>
        <ul className="divide-y divide-zinc-800/60">
          {g.mandatory_documents.map((d) => (
            <li key={d.slug}><Link to={docPath(fw, d.slug)} className="flex items-center gap-3 px-5 py-2.5 hover:bg-zinc-800/30"><FileText className="h-4 w-4 shrink-0 text-emerald-400" /><span className="flex-1 text-sm text-zinc-100">{d.title}</span><span className="hidden text-xs text-zinc-500 sm:block">{d.clauses.join(', ')}</span></Link></li>
          ))}
        </ul>
      </Panel>
      {g.audits?.length > 0 && <Sections title="Certification audits" icon={ShieldCheck} items={g.audits} />}
      {g.roles?.length > 0 && <Sections title="Who does what" icon={Users} items={g.roles} grid />}
      {g.timeline?.length > 0 && <Sections title="Sample timeline — Example Co" icon={CalendarRange} items={g.timeline} grid />}
      {g.faq?.length > 0 && <Sections title="Questions people ask" icon={HelpCircle} items={g.faq} />}
    </>,
  )
}

function Sections({ title, icon, items, grid }: { title: string; icon: typeof Layers; items: { title: string; text: string; items?: string[] }[]; grid?: boolean }) {
  return (
    <Panel title={title} icon={icon}>
      <div className={grid ? 'grid gap-4 lg:grid-cols-2' : 'space-y-5'}>
        {items.map((s, i) => (
          <div key={i} className={grid ? 'rounded-lg bg-zinc-950/50 p-4 ring-1 ring-zinc-800' : ''}>
            <div className="text-sm font-semibold text-zinc-100">{s.title}</div>
            {s.text && <div className="mt-1"><Markdown text={s.text} /></div>}
            {(s.items?.length ?? 0) > 0 && <ul className="mt-2 space-y-1.5">{s.items!.map((x, j) => <li key={j} className="flex gap-2 text-sm text-zinc-300"><ListChecks className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" /><Inline text={x} /></li>)}</ul>}
          </div>
        ))}
      </div>
    </Panel>
  )
}

// --- Document library ------------------------------------------------------------------

export function FrameworkDocumentsPage() {
  const { fw = '' } = useParams()
  const { meta, crumbs } = useShellBits(fw)
  const q = useQuery({ queryKey: ['framework-documents', fw], queryFn: () => api.frameworkDocuments(fw) })
  const [filter, setFilter] = useState<'all' | 'mandatory' | 'other'>('all')
  const items = (q.data?.items ?? []).filter((d) => filter === 'all' || (filter === 'mandatory' ? d.mandatory : !d.mandatory))
  return (
    <StandardsShell title={meta ? `${meta.short} documents` : 'Documents'} subtitle="Every policy, procedure, register and record the standard expects — each with a complete sample you can adapt." crumbs={[...crumbs, { label: 'Documents' }]}>
      <Notice />
      <FrameworkGuideNav fw={fw} active="documents" />
      <div className="inline-flex rounded-lg border border-zinc-800 p-0.5 text-xs">
        {(['all', 'mandatory', 'other'] as const).map((k) => <button key={k} onClick={() => setFilter(k)} className={`rounded-md px-3 py-1.5 ${filter === k ? 'bg-emerald-500/15 text-emerald-100 ring-1 ring-emerald-400/40' : 'text-zinc-400 hover:text-zinc-200'}`}>{k === 'all' ? `All ${q.data?.items.length ?? ''}` : k === 'mandatory' ? 'Mandatory documented information' : 'Expected by auditors'}</button>)}
      </div>
      {q.isPending ? <Loading /> : q.isError ? <ErrorPanel error={q.error} /> : items.length === 0 ? <Empty>No documents.</Empty> : (
        <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
          {items.map((d) => <DocCard key={d.slug} fw={fw} d={d} />)}
        </div>
      )}
    </StandardsShell>
  )
}

function DocCard({ fw, d }: { fw: string; d: FrameworkDocument }) {
  return (
    <Link to={docPath(fw, d.slug)} className="group flex flex-col rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900/70">
      <div className="flex items-start gap-3">
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/10 ring-1 ring-emerald-500/25"><FileText className="h-5 w-5 text-emerald-400" /></span>
        <div className="min-w-0 flex-1">
          <div className="font-semibold text-zinc-100 group-hover:text-white">{d.title}</div>
          <div className="mt-1 flex flex-wrap gap-1.5">{d.mandatory ? <Chip tone="red">Mandatory</Chip> : <Chip>Expected</Chip>}<Chip tone="zinc">{KIND_LABEL[d.kind] ?? d.kind}</Chip></div>
        </div>
      </div>
      <p className="mt-3 text-sm text-zinc-400">{d.purpose}</p>
      <div className="mt-auto flex flex-wrap gap-1 pt-3">{[...d.clauses, ...d.controls].map((c) => <span key={c} className="rounded bg-zinc-800 px-1.5 py-px font-mono text-[11px] text-zinc-300">{c}</span>)}</div>
    </Link>
  )
}

export function FrameworkDocumentPage() {
  const { fw = '', slug = '' } = useParams()
  const { crumbs } = useShellBits(fw)
  const q = useQuery({ queryKey: ['framework-document', fw, slug], queryFn: () => api.frameworkDocument(fw, slug) })
  const d = q.data
  const allCrumbs = [...crumbs, { label: 'Documents', to: `${base}/${fw}/documents` }, { label: d?.title ?? slug }]
  if (q.isPending) return <StandardsShell title="Document" crumbs={allCrumbs}><Loading /></StandardsShell>
  if (q.isError || !d) return <StandardsShell title="Document" crumbs={allCrumbs}><ErrorPanel error={q.error} /></StandardsShell>
  const download = () => {
    const url = URL.createObjectURL(new Blob([d.body ?? ''], { type: 'text/markdown' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `${d.slug}.md`
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return (
    <StandardsShell title={d.title} subtitle={d.purpose} crumbs={allCrumbs}>
      <Notice />
      <FrameworkGuideNav fw={fw} active="documents" />
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <section className="min-w-0 rounded-xl border border-zinc-800 bg-zinc-900/40">
          <div className="flex items-center gap-2 border-b border-zinc-800/70 px-5 py-3.5">
            <FileText className="h-[18px] w-[18px] text-emerald-400" />
            <h2 className="flex-1 text-[15px] font-semibold text-zinc-100">Sample document</h2>
            <button onClick={download} className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 px-2.5 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/10"><Download className="h-3.5 w-3.5" />Markdown</button>
          </div>
          <div className="p-5 sm:p-7"><Markdown text={d.body ?? ''} /></div>
        </section>
        <div className="space-y-5">
          <Panel title="About this document" icon={Flag}>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
              <dt className="text-zinc-500">Type</dt><dd className="text-zinc-200">{KIND_LABEL[d.kind] ?? d.kind}</dd>
              <dt className="text-zinc-500">Status</dt><dd>{d.mandatory ? <Chip tone="red">Mandatory documented information</Chip> : <Chip>Expected by auditors</Chip>}</dd>
              <dt className="text-zinc-500">Owner</dt><dd className="text-zinc-200">{d.owner}</dd>
              <dt className="text-zinc-500">Approved by</dt><dd className="text-zinc-200">{d.approver}</dd>
              <dt className="text-zinc-500">Review</dt><dd className="text-zinc-200">{d.review}</dd>
              {d.audience && <><dt className="text-zinc-500">Audience</dt><dd className="text-zinc-200">{d.audience}</dd></>}
            </dl>
          </Panel>
          <Panel title="Required by" icon={Layers}>
            <div className="flex flex-wrap gap-1.5">{[...new Set([...d.clauses, ...d.controls, ...d.used_by])].map((c) => <Chip key={c} tone="emerald" to={ctlPath(fw, c)}><span className="font-mono">{c}</span></Chip>)}</div>
          </Panel>
          <Panel title="Writing it well" icon={Sparkles}>
            <ul className="space-y-2">{d.tips.map((x, i) => <li key={i} className="flex gap-2 text-sm text-zinc-300"><Sparkles className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" /><Inline text={x} /></li>)}</ul>
          </Panel>
        </div>
      </div>
    </StandardsShell>
  )
}
