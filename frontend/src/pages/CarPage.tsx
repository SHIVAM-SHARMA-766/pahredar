import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// CarPage browses the MITRE Cyber Analytics Repository: detection analytics, each
// mapped to the ATT&CK techniques it helps detect. Pairs the offensive matrix
// with concrete detection ideas.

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

  return (
    <div className="space-y-6">
      <PageHeader
        title="MITRE CAR"
        subtitle="The MITRE Cyber Analytics Repository — a knowledge base of detection analytics, each mapped to the ATT&CK techniques it helps detect. The detection counterpart to the ATT&CK matrix."
      />
      <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search analytics or technique id…" className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600" />

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : (
        <>
          <p className="text-xs text-zinc-500">{shown.length} analytics</p>
          <div className="grid gap-3 md:grid-cols-2">
            {shown.map((a) => (
              <Card key={a.id}>
                <div className="flex flex-wrap items-baseline gap-2">
                  <a href={`https://car.mitre.org/analytics/${a.id}/`} target="_blank" rel="noreferrer" className="font-mono text-xs text-cyan-300 hover:text-cyan-200">{a.id}</a>
                  <span className="text-sm font-semibold text-zinc-100">{a.title}</span>
                </div>
                {a.techniques.length > 0 && (
                  <div className="mt-2">
                    <div className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-zinc-500">Detects</div>
                    <div className="flex flex-wrap gap-1">
                      {a.techniques.map((t) => (
                        <Link key={t.id} to={`/attack/techniques/${t.id}`} className="inline-flex items-center gap-1 rounded bg-zinc-800 px-1.5 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-700 hover:text-cyan-200">
                          <span className="font-mono text-cyan-300">{t.id}</span>
                          {t.coverage && <Tag tone={coverageTone(t.coverage)}>{t.coverage}</Tag>}
                        </Link>
                      ))}
                    </div>
                  </div>
                )}
                {a.fields.length > 0 && (
                  <p className="mt-2 text-[11px] text-zinc-500">Data: {a.fields.join(', ')}</p>
                )}
              </Card>
            ))}
          </div>
        </>
      )}
    </div>
  )
}
