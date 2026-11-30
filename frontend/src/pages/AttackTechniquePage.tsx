import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import { useAttackNames } from '../lib/attack'
import { capecSeverityTone } from '../lib/capec'
import { RefList } from '../components/AttackRefs'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// AttackTechniquePage is the dedicated page for one ATT&CK (sub-)technique
// (/attack/techniques/:id): description, platforms, detection, mitigations,
// sub-techniques and the tracked CVEs mapped to it.

export function AttackTechniquePage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-technique', id], queryFn: () => api.attackTechnique(id) })
  const capec = useQuery({ queryKey: ['technique-capec', id], queryFn: () => api.techniqueCapec(id) })
  const controls = useQuery({ queryKey: ['technique-controls', id], queryFn: () => api.techniqueControls(id) })
  const d3fend = useQuery({ queryKey: ['technique-d3fend', id], queryFn: () => api.techniqueD3fend(id) })
  const car = useQuery({ queryKey: ['technique-car', id], queryFn: () => api.techniqueCAR(id) })
  const names = useAttackNames()

  if (q.isPending) return <div className="space-y-4"><PageHeader title={id} /><Spinner /></div>
  if (q.isError) return (
    <div className="space-y-4">
      <Breadcrumbs items={[{ label: 'ATT&CK', to: '/attack' }, { label: id }]} />
      <ErrorBox error={q.error} />
    </div>
  )
  const d = q.data!
  const t = d.technique

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[
        { label: 'MITRE ATT&CK', to: '/attack' },
        ...(t.parent ? [{ label: t.parent, to: `/attack/techniques/${t.parent}` }] : []),
        { label: t.id },
      ]} />

      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg bg-zinc-800 px-2 py-1 font-mono text-xs text-cyan-300">{t.id}</span>
          <h1 className="text-2xl font-bold text-white">{t.name}</h1>
          {t.is_sub && <Tag tone="zinc">sub-technique</Tag>}
        </div>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {t.platforms?.map((p) => <Tag key={p} tone="violet">{p}</Tag>)}
          {t.url && <a href={t.url} target="_blank" rel="noreferrer" className="rounded-md border border-zinc-700 px-2 py-0.5 text-xs text-cyan-300 hover:bg-zinc-800">attack.mitre.org →</a>}
        </div>
      </div>

      {t.description && <Card title="Description"><p className="text-sm whitespace-pre-line text-zinc-300">{t.description}</p></Card>}

      {t.detection && <Card title="Detection"><p className="text-sm whitespace-pre-line text-zinc-400">{t.detection}</p></Card>}

      {(t.mitigations?.length ?? 0) > 0 && (
        <Card title={`Mitigations (${t.mitigations!.length})`}>
          <ul className="space-y-2 text-sm text-zinc-300">
            {t.mitigations!.map((m) => (
              <li key={m.id} className="flex gap-2">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-emerald-400" />
                <span><span className="font-mono text-xs text-zinc-500">{m.id}</span> <span className="font-medium">{m.name}</span>{m.description && <span className="text-zinc-400"> — {m.description}</span>}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {d.sub_techniques.length > 0 && (
        <Card title={`Sub-techniques (${d.sub_techniques.length})`}>
          <ul className="divide-y divide-zinc-800">
            {d.sub_techniques.map((s) => (
              <li key={s.id}>
                <Link to={`/attack/techniques/${s.id}`} className="flex items-center gap-2 py-2 text-sm hover:text-cyan-200">
                  <span className="font-mono text-xs text-zinc-500">{s.id}</span>
                  <span className="text-zinc-200">{s.name}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <RefList title="Used by groups" ids={t.groups ?? []} names={names.group} to="/attack/groups" />
      <RefList title="Used by software" ids={t.software ?? []} names={names.sw} to="/attack/software" />

      {car.data && car.data.items.length > 0 && (
        <Card title={`Detection analytics — MITRE CAR (${car.data.items.length})`}>
          <ul className="space-y-1.5 text-sm">
            {car.data.items.map((a) => (
              <li key={a.id} className="flex flex-wrap items-baseline gap-2">
                <a href={`https://car.mitre.org/analytics/${a.id}/`} target="_blank" rel="noreferrer" className="font-mono text-xs text-cyan-300 hover:text-cyan-200">{a.id}</a>
                <span className="text-zinc-300">{a.name}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {d3fend.data && d3fend.data.items.length > 0 && (
        <Card title={`D3FEND defenses that counter this (${d3fend.data.items.length})`}>
          <div className="flex flex-wrap gap-1.5">
            {d3fend.data.items.map((c) => (
              <Link key={c.id} to={`/d3fend/${c.id}`} title={c.name} className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-300 hover:bg-zinc-700 hover:text-emerald-200">
                <span className="font-mono text-emerald-300">{c.id}</span> {c.name}
              </Link>
            ))}
          </div>
        </Card>
      )}

      {controls.data && controls.data.items.length > 0 && (
        <Card title={`NIST 800-53 controls that mitigate this (${controls.data.items.length})`}>
          <div className="flex flex-wrap gap-1.5">
            {controls.data.items.map((c) => (
              <Link key={c.id} to={`/compliance?q=${encodeURIComponent(c.id)}`} title={c.name} className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-300 hover:bg-zinc-700 hover:text-cyan-200">
                <span className="font-mono text-emerald-300">{c.id}</span> {c.name}
              </Link>
            ))}
          </div>
        </Card>
      )}

      {capec.data && capec.data.items.length > 0 && (
        <Card title={`Attack patterns (CAPEC) (${capec.data.items.length})`}>
          <ul className="space-y-1.5 text-sm">
            {capec.data.items.map((p) => (
              <li key={p.id} className="flex flex-wrap items-baseline gap-2">
                <Link to={`/capec/${p.id}`} className="font-mono text-xs text-cyan-300 hover:text-cyan-200">{p.id}</Link>
                <span className="text-zinc-300">{p.name}</span>
                {p.severity && <Tag tone={capecSeverityTone(p.severity)}>{p.severity}</Tag>}
              </li>
            ))}
          </ul>
        </Card>
      )}

      {(t.data_sources?.length ?? 0) > 0 && (
        <Card title="Detection — data sources">
          <div className="flex flex-wrap gap-1.5">
            {t.data_sources!.map((ds) => <Tag key={ds} tone="zinc">{ds}</Tag>)}
          </div>
        </Card>
      )}

      <Card title={`Tracked CVEs mapped to this technique (${d.cves.length})`}>
        {d.cves.length === 0 ? (
          <p className="text-sm text-zinc-600">None of the tracked KEV CVEs map to this technique yet.</p>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {d.cves.map((c) => <Link key={c} to={`/cves/${c}`} className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-xs text-cyan-300 hover:bg-zinc-700">{c}</Link>)}
          </div>
        )}
      </Card>
    </div>
  )
}
