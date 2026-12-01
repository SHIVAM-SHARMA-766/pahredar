import { BadgeCheck, BarChart3, CheckCircle2, Grid3x3, Layers, Network, ShieldPlus, TrendingUp } from 'lucide-react'
import { useMemo } from 'react'
import { Link, Navigate, useSearchParams } from 'react-router'
import { ActionLink, BarList, Chip, CountBadge, IconTile, IdLink, Loading, Panel, ROW, StatCard, TD, Table } from '../components/AttackKit'
import { StandardsShell } from '../components/KbShells'
import { TONE } from '../lib/attack'
import { CSF_FUNCTIONS, FAMILIES, familyTone, frameworkStyle, useControls, useCsf, useFrameworks, useOpenCre } from '../lib/standards'

// CompliancePage is the Standards overview (/compliance): NIST 800-53 controls
// and the ATT&CK techniques they mitigate, CSF 2.0 functions, and how OpenCRE
// ties the standards together.

export function CompliancePage() {
  const [params] = useSearchParams()
  const controls = useControls()
  const csf = useCsf()
  const cre = useOpenCre()
  const fws = useFrameworks()

  const s = useMemo(() => {
    const items = controls.data?.items ?? []
    const fam = new Map<string, number>()
    const techs = new Set<string>()
    for (const c of items) {
      fam.set(c.family, (fam.get(c.family) ?? 0) + 1)
      c.techniques.forEach((t) => techs.add(t.id))
    }
    const csfItems = csf.data?.items ?? []
    const stdCount = new Map<string, number>()
    for (const t of cre.data?.items ?? []) for (const n of new Set(t.standards.map((x) => x.name))) stdCount.set(n, (stdCount.get(n) ?? 0) + 1)
    return {
      families: [...fam.entries()].sort((a, b) => b[1] - a[1]),
      techs: techs.size,
      top: [...items].sort((a, b) => b.techniques.length - a.techniques.length).slice(0, 8),
      functions: csfItems.filter((e) => e.kind === 'function'),
      csfCats: csfItems.filter((e) => e.kind === 'category'),
      csfSubs: csfItems.filter((e) => e.kind === 'subcategory').length,
      standards: [...stdCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8),
    }
  }, [controls.data, csf.data, cre.data])

  // Old ?tab= / ?q= links now have their own pages.
  const tab = params.get('tab')
  if (tab === 'csf' || tab === 'opencre') return <Navigate to={`/compliance/${tab}`} replace />
  const q = params.get('q')
  if (q) {
    if (controls.isPending) return <StandardsShell title="Standards & Compliance"><Loading /></StandardsShell>
    return <Navigate to={controls.byId.has(q) ? `/compliance/frameworks/nist-800-53/${q}` : `/compliance/frameworks/nist-800-53?q=${encodeURIComponent(q)}`} replace />
  }

  const n = (v: number | undefined) => (v === undefined ? '—' : v.toLocaleString())
  const frameworks = [
    ...(fws.data?.items ?? []).map((f) => ({ to: `/compliance/frameworks/${f.id}`, name: f.name, ...frameworkStyle(f.id), count: `${f.count.toLocaleString()} entries`, blurb: f.description, summary: f.kind === 'summary' })),
    { to: '/compliance/csf', name: 'NIST CSF 2.0', icon: BadgeCheck, tone: 'violet' as const, count: `${n(csf.data ? s.csfSubs : undefined)} outcomes`, blurb: 'Six functions of security outcomes: Govern, Identify, Protect, Detect, Respond, Recover.', summary: false },
    { to: '/compliance/opencre', name: 'OpenCRE', icon: Network, tone: 'sky' as const, count: `${n(cre.data?.items.length)} topics`, blurb: 'Common requirements cross-referenced across ASVS, CWE, 800-53, ISO 27001 and more.', summary: false },
  ]
  const n53 = fws.byId.get('nist-800-53')?.count

  return (
    <StandardsShell title="Standards & Compliance" subtitle="Security frameworks and control mappings for compliance, risk assessment and security-program design." url="https://csrc.nist.gov/">
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard icon={Layers} tone="emerald" value={n(fws.data ? frameworks.length : undefined)} label="Frameworks & standards" to="/compliance/frameworks" />
        <StatCard icon={Grid3x3} tone="red" value={n(controls.data ? s.techs : undefined)} label="ATT&CK techniques mitigated" to="/compliance/frameworks/nist-800-53" />
        <StatCard icon={ShieldPlus} tone="teal" value={n(n53)} label="NIST 800-53 controls & enhancements" to="/compliance/frameworks/nist-800-53" />
        <StatCard icon={Network} tone="sky" value={n(cre.data?.items.length)} label="OpenCRE topics" to="/compliance/opencre" />
      </div>

      <section className="grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="p-5">
          <div className="flex items-center gap-2.5">
            <span className="h-4 w-1 rounded-full bg-sky-500" />
            <h2 className="text-[15px] font-semibold text-zinc-100">How the standards connect</h2>
          </div>
          <div className="mt-4 flex flex-col gap-5 sm:flex-row sm:items-center">
            <div className="flex shrink-0 items-center rounded-xl bg-gradient-to-br from-emerald-950/60 to-zinc-950 px-6 py-6 ring-1 ring-emerald-900/40">
              <span className="text-4xl leading-none font-black tracking-tight text-emerald-500">NIST</span>
            </div>
            <div className="space-y-3 text-sm leading-relaxed text-zinc-300">
              <p>NIST SP 800-53 is the catalogue of security controls; here each control is mapped to the ATT&CK techniques it mitigates, so a CVE connects to compliance: <span className="text-zinc-100">CVE → ATT&CK technique → 800-53 controls</span>.</p>
              <p className="text-zinc-400">CSF 2.0 frames the outcomes a programme should achieve; 800-171, the SSDF and CISA's CPGs are reproduced from official sources; ISO 27001, PCI DSS, SOC 2 and CIS appear as plain-language summaries; OpenCRE links requirements across all of them.</p>
            </div>
          </div>
        </div>
        <div className="border-t border-zinc-800 p-5 lg:border-t-0 lg:border-l">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-100">Key highlights</h3>
            <ActionLink href="https://www.nist.gov/cyberframework">Learn more</ActionLink>
          </div>
          <ul className="mt-3 space-y-2.5 text-sm text-zinc-300">
            {['800-53 controls ↔ ATT&CK mappings (CTID)', 'Shown on every ATT&CK technique and CVE', 'CSF 2.0 outcomes by function', 'OpenCRE cross-standard topics'].map((h) => (
              <li key={h} className="flex items-start gap-2.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />{h}</li>
            ))}
          </ul>
        </div>
      </section>

      <Panel title="Frameworks" icon={Layers} action={<ActionLink to="/compliance/frameworks">All frameworks</ActionLink>}>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {frameworks.map((f) => (
            <Link key={f.to} to={f.to} className="group relative flex items-start gap-3.5 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 pl-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
              <span className={`absolute inset-y-0 left-0 w-1 ${TONE[f.tone].bar}`} />
              <IconTile icon={f.icon} tone={f.tone} />
              <div className="min-w-0 flex-1">
                <div className="text-sm font-semibold text-zinc-100 group-hover:text-white">{f.name}</div>
                <div className="text-xs font-medium text-sky-400">{f.count}{f.summary && <span className="ml-1.5 text-amber-400">· summary</span>}</div>
                <div className="mt-1 text-xs text-zinc-500">{f.blurb}</div>
              </div>
            </Link>
          ))}
        </div>
      </Panel>

      <Panel title="CSF 2.0 Functions" icon={BadgeCheck} action={<ActionLink to="/compliance/csf">Open CSF</ActionLink>}>
        {csf.isPending ? <Loading /> : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6">
            {s.functions.map((f) => {
              const m = CSF_FUNCTIONS[f.id]
              const cats = s.csfCats.filter((c) => c.func === f.id).length
              return (
                <Link key={f.id} to={`/compliance/csf?function=${f.id}`} className="group relative flex items-start gap-3 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 pl-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
                  <span className={`absolute inset-y-0 left-0 w-1 ${TONE[m?.tone ?? 'zinc'].bar}`} />
                  {m && <IconTile icon={m.icon} tone={m.tone} size="sm" />}
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-zinc-100">{m?.label ?? f.title}</div>
                    <div className="font-mono text-[11px] text-zinc-500">{f.id}</div>
                    <div className="text-xs font-medium text-sky-400">{cats} categories</div>
                  </div>
                </Link>
              )
            })}
          </div>
        )}
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_26rem]">
        <Panel title="Controls mitigating the most ATT&CK techniques" icon={TrendingUp} flush action={<ActionLink to="/compliance/frameworks/nist-800-53">All controls</ActionLink>}>
          {controls.isPending ? <div className="p-5"><Loading /></div> : (
            <Table columns={[{ label: 'Control' }, { label: 'Name' }, { label: 'Family', className: 'hidden md:table-cell' }, { label: 'Techniques', className: 'text-center' }]}>
              {s.top.map((c) => (
                <tr key={c.control_id} className={ROW}>
                  <td className={TD}><IdLink to={`/compliance/frameworks/nist-800-53/${c.control_id}`}>{c.control_id}</IdLink></td>
                  <td className={TD}><Link to={`/compliance/frameworks/nist-800-53/${c.control_id}`} className="text-zinc-200 hover:text-sky-200">{c.control_name}</Link></td>
                  <td className={`${TD} hidden md:table-cell`}><Chip tone={familyTone(c.family)}>{FAMILIES[c.family] ?? c.family}</Chip></td>
                  <td className={`${TD} text-center`}><CountBadge n={c.techniques.length} /></td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
        <div className="space-y-5">
          <Panel title="800-53 Controls by Family" icon={BarChart3}>
            <BarList rows={s.families.map(([f, v]) => ({ label: FAMILIES[f] ?? f, value: v, tone: familyTone(f), to: `/compliance/frameworks/nist-800-53?family=${f}` }))} labelWidth="11rem" />
          </Panel>
          <Panel title="Standards most linked in OpenCRE" icon={Network}>
            <BarList rows={s.standards.map(([k, v]) => ({ label: k, value: v, tone: 'sky' as const, to: `/compliance/opencre?standard=${encodeURIComponent(k)}` }))} labelWidth="11rem" />
          </Panel>
        </div>
      </div>
    </StandardsShell>
  )
}
