import { BarChart3, Grid3x3, Info, Link2, ShieldPlus } from 'lucide-react'
import { useParams } from 'react-router'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { TacticSpread, TechniqueTable } from '../components/AttackEntity'
import { ActionLink, Chip, DetailHero, Empty, ErrorPanel, ExtLink, FactList, LinkRows, Loading, Panel, SectionTabs, SideCard, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { StandardsShell } from '../components/KbShells'
import { CTID_MAPPINGS_URL, FAMILIES, familyTone, NIST_80053_URL, useControls } from '../lib/standards'

// ControlDetailPage: one NIST 800-53 control (/compliance/800-53/:id) — the
// ATT&CK techniques it mitigates, by tactic and on the matrix.

export function ControlDetailPage() {
  const { id = '' } = useParams()
  const controls = useControls()
  const c = controls.byId.get(id)

  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    { key: 'techniques', label: 'Mitigated techniques', icon: Grid3x3, count: c?.techniques.length },
    { key: 'matrix', label: 'Matrix', icon: BarChart3 },
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbs = [{ label: 'NIST 800-53', to: '/compliance/800-53' }, { label: id }]
  if (controls.isPending) return <StandardsShell title="NIST 800-53 — Control Details" crumbs={crumbs}><Loading /></StandardsShell>
  if (controls.isError) return <StandardsShell title="NIST 800-53 — Control Details" crumbs={crumbs}><ErrorPanel error={controls.error} /></StandardsShell>
  if (!c) return <StandardsShell title="NIST 800-53 — Control Details" crumbs={crumbs}><Empty>This control has no ATT&CK mappings, or does not exist.</Empty></StandardsShell>

  const ids = c.techniques.map((t) => t.id)
  const base = ids.filter((t) => !t.includes('.')).length
  const siblings = (controls.data?.items ?? []).filter((x) => x.family === c.family && x.control_id !== c.control_id)
  const familyName = FAMILIES[c.family] ?? c.family

  return (
    <StandardsShell title="NIST 800-53 — Control Details" subtitle={`${c.control_id} ${c.control_name} and the ATT&CK techniques it mitigates.`} url={NIST_80053_URL} crumbs={crumbs}>
      <DetailHero
        icon={ShieldPlus}
        tone={familyTone(c.family)}
        title={<>{c.control_id} <span className="text-zinc-500">–</span> {c.control_name}</>}
        badges={<Chip tone={familyTone(c.family)}>{familyName}</Chip>}
        description={`A NIST SP 800-53 Rev 5 control in the ${familyName} (${c.family}) family, mapped to ${c.techniques.length} ATT&CK techniques and sub-techniques it helps mitigate.`}
        side={
          <SideCard icon={Grid3x3} title="Mitigates ATT&CK" action={<ActionLink href={CTID_MAPPINGS_URL}>Mappings source</ActionLink>}>
            <div className="text-4xl font-bold tracking-tight text-sky-400 tabular-nums">{c.techniques.length}</div>
            <div className="mt-3"><FactList rows={[['Family', `${c.family} · ${familyName}`], ['Techniques', base], ['Sub-techniques', c.techniques.length - base]]} /></div>
          </SideCard>
        }
      />

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <Panel title={`Mitigated ATT&CK Techniques (${c.techniques.length})`} icon={Grid3x3} flush action={c.techniques.length > 8 ? <ActionLink onClick={() => setTab('techniques')}>View all</ActionLink> : undefined}>
            <TechniqueTable ids={ids} limit={8} />
          </Panel>
          <div className="space-y-5">
            <Panel title="Techniques by Tactic" icon={BarChart3}><TacticSpread ids={ids} /></Panel>
            <Panel title={`Other ${c.family} controls`} icon={ShieldPlus}>
              <LinkRows icon={ShieldPlus} tone={familyTone(c.family)} items={siblings.map((x) => ({ to: `/compliance/800-53/${x.control_id}`, id: x.control_id, name: x.control_name }))} empty="No other mapped controls in this family." />
            </Panel>
            <Panel title="References" icon={Link2}>
              <ExtLink href={NIST_80053_URL}>NIST SP 800-53 Rev. 5</ExtLink>
              <ExtLink href={CTID_MAPPINGS_URL}>CTID Mappings Explorer</ExtLink>
            </Panel>
          </div>
        </div>
      )}

      {tab === 'techniques' && <Panel title={`Techniques mitigated by ${c.control_id} (${c.techniques.length})`} flush><TechniqueTable ids={ids} describe /></Panel>}
      {tab === 'matrix' && <AttackHeatmap highlight={ids} caption={`ATT&CK techniques mitigated by ${c.control_id}`} />}
    </StandardsShell>
  )
}
