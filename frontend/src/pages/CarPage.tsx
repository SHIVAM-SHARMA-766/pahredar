import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

function coverageTone(c?: string): 'red' | 'amber' | 'cyan' | 'zinc' {
  switch ((c ?? '').toLowerCase()) {
    case 'high': return 'red'
    case 'moderate': case 'medium': return 'amber'
    case 'low': return 'cyan'
    default: return 'zinc'
  }
}

export function CarPage() {
  const q = useQuery({ queryKey: ['car'], queryFn: () => api.car() })
  const [query, setQuery] = useState('')

  const shown = useMemo(() => {
    const ql = query.trim().toLowerCase()
    return (q.data?.items ?? []).filter((a) => !ql || a.id.toLowerCase().includes(ql) || a.title.toLowerCase().includes(ql) || a.techniques.some((t) => t.id.toLowerCase().includes(ql)))
  }, [q.data, query])

  const totalTechs = useMemo(() => {
    const ids = new Set<string>()
    for (const a of q.data?.items ?? []) for (const t of a.techniques) ids.add(t.id)
    return ids.size
  }, [q.data])

  return (
    <div className="space-y-6">
      <PageHeader
        title="MITRE CAR"
        subtitle="Cyber Analytics Repository — detection analytics mapped to ATT&CK techniques."
      />

      <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 px-4 py-3">
        <p className="text-sm text-zinc-300">CAR is a knowledge base of <strong className="text-amber-300">detection analytics</strong> — each one describes a concrete detection idea and the ATT&CK techniques it helps detect. Use it to turn adversary techniques into detection rules and coverage analysis.</p>
        {q.data && (
          <div className="mt-2.5 flex flex-wrap gap-3 text-xs">
            <span><span className="font-semibold text-zinc-200">{q.data.items.length}</span> <span className="text-zinc-500">analytics</span></span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-200">{totalTechs}</span> <span className="text-zinc-500">ATT&CK techniques covered</span></span>
          </div>
        )}
      </div>

      <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search analytics or technique id…" className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600" />

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : (
        <>
          <p className="text-xs text-zinc-500">{shown.length} analytics</p>
          <div className="space-y-2">
            {shown.map((a) => (
              <div key={a.id} className="rounded-lg border border-zinc-800 bg-zinc-900/30 px-4 py-3 hover:border-zinc-700">
                <div className="flex flex-wrap items-baseline gap-2">
                  <a href={`https://car.mitre.org/analytics/${a.id}/`} target="_blank" rel="noreferrer" className="font-mono text-xs text-amber-300 hover:text-amber-200">{a.id}</a>
                  <span className="text-sm font-semibold text-zinc-100">{a.title}</span>
                </div>
                {a.techniques.length > 0 && (
                  <div className="mt-2 flex flex-wrap items-center gap-1">
                    <span className="mr-1 text-[11px] text-zinc-600">detects:</span>
                    {a.techniques.map((t) => (
                      <Link key={t.id} to={`/attack/techniques/${t.id}`} className="inline-flex items-center gap-1 rounded bg-zinc-800/60 px-1.5 py-0.5 text-[11px] text-zinc-300 transition-colors hover:bg-zinc-700 hover:text-cyan-200">
                        <span className="font-mono text-cyan-400/80">{t.id}</span>
                        {t.coverage && <Tag tone={coverageTone(t.coverage)}>{t.coverage}</Tag>}
                      </Link>
                    ))}
                  </div>
                )}
                {a.fields.length > 0 && (
                  <p className="mt-1.5 text-[11px] text-zinc-600">Data model: {a.fields.join(', ')}</p>
                )}
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  )
}
