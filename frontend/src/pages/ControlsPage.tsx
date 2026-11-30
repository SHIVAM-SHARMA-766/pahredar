import { Grid3x3, ShieldPlus } from 'lucide-react'
import { useMemo } from 'react'
import { Link, useSearchParams } from 'react-router'
import { AboutCard, Chip, CountBadge, Empty, ErrorPanel, FilterSelect, IdLink, Loading, Pager, ROW, StatCard, TD, Table, Toolbar, usePaged, ViewDetails } from '../components/AttackKit'
import { StandardsShell } from '../components/KbShells'
import { CTID_MAPPINGS_URL, FAMILIES, familyTone, NIST_80053_URL, useControls } from '../lib/standards'

// ControlsPage is the NIST 800-53 controls table (/compliance/800-53), with the
// ATT&CK techniques each control mitigates; filters live in the URL.

const SORTS = [{ value: 'techniques', label: 'Most techniques' }, { value: 'name', label: 'Name (A–Z)' }]

export function ControlsPage() {
  const q = useControls()
  const [params, setParams] = useSearchParams()
  const query = params.get('q') ?? ''
  const family = params.get('family') ?? ''
  const sort = params.get('sort') ?? ''
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const items = useMemo(() => q.data?.items ?? [], [q.data])
  const families = useMemo(() => [...new Set(items.map((c) => c.family))].sort(), [items])
  const techTotal = useMemo(() => new Set(items.flatMap((c) => c.techniques.map((t) => t.id))).size, [items])

  const rows = useMemo(() => {
    const s = query.trim().toLowerCase()
    const out = items.filter((c) => (!s || c.control_id.toLowerCase().includes(s) || c.control_name.toLowerCase().includes(s) || c.techniques.some((t) => t.id.toLowerCase() === s || t.name.toLowerCase().includes(s)))
      && (!family || c.family === family))
    if (sort === 'techniques') out.sort((a, b) => b.techniques.length - a.techniques.length)
    else if (sort === 'name') out.sort((a, b) => a.control_name.localeCompare(b.control_name))
    return out
  }, [items, query, family, sort])

  const p = usePaged(rows, 25)
  const filtering = !!(query || family || sort)

  return (
    <StandardsShell title="NIST SP 800-53 Rev 5 — Controls" subtitle="Security controls mapped to the MITRE ATT&CK techniques each one mitigates." url={NIST_80053_URL} crumbs={[{ label: 'NIST 800-53' }]}>
      <Toolbar query={query} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder="Search controls or techniques (AC-02, least privilege, T1078)…" onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        <FilterSelect label="Family" value={family} onChange={(v) => { set('family', v); p.setPage(1) }} options={families.map((f) => ({ value: f, label: `${f} · ${FAMILIES[f] ?? f}` }))} />
        <FilterSelect label="Sort" value={sort} onChange={(v) => set('sort', v)} options={SORTS} />
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[1fr_1fr_2fr]">
        <StatCard icon={ShieldPlus} tone="emerald" value={q.data ? rows.length : '—'} label={filtering ? `Matching of ${items.length} controls` : 'Controls'} />
        <StatCard icon={Grid3x3} tone="red" value={q.data ? techTotal : '—'} label="ATT&CK techniques mitigated" />
        <AboutCard title="About these mappings" href={CTID_MAPPINGS_URL}>The control-to-technique mappings come from MITRE's Center for Threat-Informed Defense. Only controls with at least one mapping are listed.</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {q.isPending ? <div className="p-5"><Loading /></div> : q.isError ? <div className="p-5"><ErrorPanel error={q.error} /></div> : rows.length === 0 ? <Empty>No controls match these filters.</Empty> : (
          <Table columns={[{ label: 'Control' }, { label: 'Name' }, { label: 'Family', className: 'hidden md:table-cell' }, { label: 'Mitigates', className: 'hidden xl:table-cell' }, { label: 'Techniques', className: 'text-center' }, { label: '', className: 'hidden lg:table-cell' }]}>
            {p.slice.map((c) => (
              <tr key={c.control_id} className={ROW}>
                <td className={TD}><IdLink to={`/compliance/800-53/${c.control_id}`}>{c.control_id}</IdLink></td>
                <td className={TD}><Link to={`/compliance/800-53/${c.control_id}`} className="font-medium text-zinc-100 hover:text-sky-200">{c.control_name}</Link></td>
                <td className={`${TD} hidden md:table-cell`}><Chip tone={familyTone(c.family)}>{FAMILIES[c.family] ?? c.family}</Chip></td>
                <td className={`${TD} hidden xl:table-cell`}>
                  <span className="flex flex-wrap items-center gap-1">
                    {c.techniques.slice(0, 3).map((t) => <Link key={t.id} to={`/attack/techniques/${t.id}`} title={t.name} className="rounded bg-zinc-800/70 px-1.5 py-0.5 font-mono text-[11px] text-zinc-300 hover:bg-zinc-700 hover:text-sky-200">{t.id}</Link>)}
                    {c.techniques.length > 3 && <span className="text-xs text-zinc-500">+{c.techniques.length - 3}</span>}
                  </span>
                </td>
                <td className={`${TD} text-center`}><CountBadge n={c.techniques.length} /></td>
                <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={`/compliance/800-53/${c.control_id}`} /></td>
              </tr>
            ))}
          </Table>
        )}
        <Pager {...p} noun="controls" />
      </section>
    </StandardsShell>
  )
}
