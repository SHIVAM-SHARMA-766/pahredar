import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { AttackTechnique } from '../api/types'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// AttackPage is the Module 5 MITRE ATT&CK Enterprise matrix explorer: tactics as
// columns, their techniques listed, each opening a detail panel with the
// description, sub-techniques and the tracked CVEs mapped to it.

export function AttackPage() {
  const [selected, setSelected] = useState<string | null>(null)
  const matrix = useQuery({ queryKey: ['attack-matrix'], queryFn: () => api.attackMatrix() })

  // Base techniques grouped by tactic shortname (sub-techniques show in detail).
  const byTactic = useMemo(() => {
    const m = new Map<string, AttackTechnique[]>()
    for (const t of matrix.data?.techniques ?? []) {
      if (t.is_sub) continue
      for (const tac of t.tactics) {
        if (!m.has(tac)) m.set(tac, [])
        m.get(tac)!.push(t)
      }
    }
    for (const list of m.values()) list.sort((a, b) => a.name.localeCompare(b.name))
    return m
  }, [matrix.data])

  if (matrix.isPending) return <div className="space-y-6"><PageHeader title="MITRE ATT&CK" /><Spinner /></div>
  if (matrix.isError) return <div className="space-y-6"><PageHeader title="MITRE ATT&CK" /><ErrorBox error={matrix.error} /></div>

  const tactics = matrix.data!.tactics
  if (tactics.length === 0) {
    return (
      <div className="space-y-6">
        <PageHeader title="MITRE ATT&CK" />
        <Card><p className="py-8 text-center text-sm text-zinc-500">The ATT&CK matrix has not been ingested yet — it syncs with the other knowledge-base sources.</p></Card>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="MITRE ATT&CK — Enterprise"
        subtitle="Adversary tactics (columns) and the techniques used to achieve them. Click a technique for its description, sub-techniques and the tracked CVEs mapped to it. ATT&CK describes adversary behaviour in general, not attacks against any specific system."
      />
      <div className="overflow-x-auto pb-2">
        <div className="flex gap-2" style={{ minWidth: 'max-content' }}>
          {tactics.map((tac) => {
            const techs = byTactic.get(tac.shortname) ?? []
            return (
              <div key={tac.id} className="w-56 shrink-0">
                <div className="rounded-t-lg border border-zinc-800 bg-zinc-900 px-2 py-2">
                  <div className="truncate text-sm font-semibold text-zinc-100" title={tac.name}>{tac.name}</div>
                  <div className="text-[11px] text-zinc-500">{techs.length} techniques · {tac.id}</div>
                </div>
                <div className="space-y-1 rounded-b-lg border border-t-0 border-zinc-800 p-1">
                  {techs.map((t) => (
                    <button
                      key={t.id}
                      onClick={() => setSelected(t.id)}
                      className={`w-full truncate rounded px-2 py-1 text-left text-xs ${selected === t.id ? 'bg-cyan-500/15 text-cyan-200' : 'text-zinc-300 hover:bg-zinc-800'}`}
                      title={t.name}
                    >
                      {t.name}
                    </button>
                  ))}
                </div>
              </div>
            )
          })}
        </div>
      </div>

      {selected && <TechniqueDetail id={selected} onClose={() => setSelected(null)} />}
    </div>
  )
}

function Sec({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="mb-1 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{title}</div>
      {children}
    </div>
  )
}

function TechniqueDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const detail = useQuery({ queryKey: ['attack-technique', id], queryFn: () => api.attackTechnique(id) })
  const d = detail.data
  return (
    <Card
      title={<span className="flex items-center gap-2"><span className="font-mono text-xs text-cyan-300">{id}</span><span>{d?.technique.name ?? '…'}</span></span>}
      actions={<button onClick={onClose} className="text-xs text-zinc-500 hover:text-zinc-300">close ✕</button>}
    >
      {detail.isPending ? <Spinner /> : detail.isError ? <ErrorBox error={detail.error} /> : d && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-1.5">
            {d.technique.platforms?.map((p) => <Tag key={p} tone="violet">{p}</Tag>)}
            {d.technique.url && <a href={d.technique.url} target="_blank" rel="noreferrer" className="rounded-md border border-zinc-700 px-2 py-0.5 text-xs text-cyan-300 hover:bg-zinc-800">attack.mitre.org →</a>}
          </div>
          {d.technique.description && <p className="text-sm whitespace-pre-line text-zinc-300">{d.technique.description}</p>}

          {d.technique.detection && (
            <Sec title="Detection">
              <p className="text-sm whitespace-pre-line text-zinc-400">{d.technique.detection}</p>
            </Sec>
          )}

          {(d.technique.mitigations?.length ?? 0) > 0 && (
            <Sec title={`Mitigations (${d.technique.mitigations!.length})`}>
              <ul className="space-y-1.5">
                {d.technique.mitigations!.map((m) => (
                  <li key={m.id} className="flex gap-2 text-sm text-zinc-300">
                    <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-emerald-400" />
                    <span><span className="font-mono text-xs text-zinc-500">{m.id}</span> <span className="font-medium">{m.name}</span>{m.description && <span className="text-zinc-400"> — {m.description}</span>}</span>
                  </li>
                ))}
              </ul>
            </Sec>
          )}

          {d.sub_techniques.length > 0 && (
            <div>
              <div className="mb-1 text-[11px] tracking-wider text-zinc-500 uppercase">Sub-techniques ({d.sub_techniques.length})</div>
              <div className="flex flex-wrap gap-1.5">
                {d.sub_techniques.map((s) => (
                  <span key={s.id} className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-300"><span className="font-mono text-zinc-500">{s.id}</span> {s.name}</span>
                ))}
              </div>
            </div>
          )}

          <div>
            <div className="mb-1 text-[11px] tracking-wider text-zinc-500 uppercase">Tracked CVEs mapped to this technique ({d.cves.length})</div>
            {d.cves.length === 0 ? (
              <p className="text-xs text-zinc-600">None of the tracked KEV CVEs map to this technique yet.</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {d.cves.slice(0, 60).map((c) => (
                  <Link key={c} to={`/cves/${c}`} className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-xs text-cyan-300 hover:bg-zinc-700">{c}</Link>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </Card>
  )
}
