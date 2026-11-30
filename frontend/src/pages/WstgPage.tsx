import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import type { WSTGTest } from '../api/types'
import { Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

// WstgPage browses the OWASP Web Security Testing Guide checklist — test
// categories, each with the individual tests, their objectives and a reference.

export function WstgPage() {
  const q = useQuery({ queryKey: ['wstg'], queryFn: () => api.wstg() })
  const [query, setQuery] = useState('')

  const cats = useMemo(() => {
    const ql = query.trim().toLowerCase()
    const items = (q.data?.items ?? []).filter((t) => !ql || t.id.toLowerCase().includes(ql) || t.name.toLowerCase().includes(ql) || t.category.toLowerCase().includes(ql))
    const out: { id: string; name: string; tests: WSTGTest[] }[] = []
    for (const t of items) {
      let c = out[out.length - 1]
      if (!c || c.id !== t.category_id) { c = { id: t.category_id, name: t.category, tests: [] }; out.push(c) }
      c.tests.push(t)
    }
    return out
  }, [q.data, query])

  return (
    <div className="space-y-6">
      <PageHeader
        title="OWASP WSTG"
        subtitle="The OWASP Web Security Testing Guide checklist — test categories (Information Gathering, Authentication, Session Management, Input Validation …), each with the individual tests, their objectives and a link to the guide. A testing reference."
      />
      <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search tests…" className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600" />

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : cats.length === 0 ? (
        <Card><p className="py-8 text-center text-sm text-zinc-500">No tests match.</p></Card>
      ) : (
        cats.map((c) => (
          <Card key={c.id} title={`${c.id} · ${c.name}`}>
            <ul className="space-y-3">
              {c.tests.map((t) => (
                <li key={t.id}>
                  <div className="flex flex-wrap items-baseline gap-2">
                    <span className="font-mono text-xs text-cyan-300">{t.id}</span>
                    {t.reference ? (
                      <a href={t.reference} target="_blank" rel="noreferrer" className="text-sm font-medium text-zinc-100 hover:text-cyan-200">{t.name}</a>
                    ) : (
                      <span className="text-sm font-medium text-zinc-100">{t.name}</span>
                    )}
                  </div>
                  {t.objectives.length > 0 && (
                    <ul className="mt-1 space-y-0.5">
                      {t.objectives.map((o, i) => (
                        <li key={i} className="flex gap-2 text-xs text-zinc-500"><span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-zinc-600" /><span>{o}</span></li>
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ul>
          </Card>
        ))
      )}
    </div>
  )
}
