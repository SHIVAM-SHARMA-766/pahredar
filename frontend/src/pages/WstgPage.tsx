import { useQuery } from '@tanstack/react-query'
import { ExternalLink } from 'lucide-react'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import type { WSTGTest } from '../api/types'
import { ErrorBox, PageHeader, Spinner } from '../components/ui'

export function WstgContent() {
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

  const totalTests = q.data?.items.length ?? 0
  const totalCats = useMemo(() => new Set((q.data?.items ?? []).map((t) => t.category_id)).size, [q.data])

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/60 px-4 py-3">
        <p className="text-sm text-zinc-300">Web Security Testing Guide — a practitioner's checklist for web application penetration testing. {totalTests > 0 && <>{totalTests} tests across {totalCats} categories, </>}each with testing objectives and a link to the full OWASP guide. Work through the categories to cover all test angles systematically.</p>
      </div>

      <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search tests or categories…" className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600" />

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : cats.length === 0 ? (
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/30 px-4 py-8 text-center text-sm text-zinc-500">No tests match.</div>
      ) : (
        cats.map((c) => (
          <div key={c.id} className="rounded-lg border border-zinc-800 bg-zinc-900/30 overflow-hidden">
            <div className="flex items-center justify-between border-b border-zinc-800 bg-zinc-900/80 px-4 py-2.5">
              <div className="flex items-center gap-2">
                <span className="rounded bg-amber-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-amber-300">{c.id}</span>
                <span className="text-sm font-semibold text-zinc-100">{c.name}</span>
              </div>
              <span className="text-xs text-zinc-600">{c.tests.length} tests</span>
            </div>
            <div className="divide-y divide-zinc-800/40">
              {c.tests.map((t) => (
                <div key={t.id} className="px-4 py-3 hover:bg-zinc-800/20">
                  <div className="flex items-start gap-3">
                    <span className="mt-0.5 shrink-0 font-mono text-[11px] text-zinc-600">{t.id}</span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        {t.reference ? (
                          <a href={t.reference} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sm font-medium text-zinc-100 hover:text-cyan-200">
                            {t.name}
                            <ExternalLink className="h-3 w-3 text-zinc-600" />
                          </a>
                        ) : (
                          <span className="text-sm font-medium text-zinc-100">{t.name}</span>
                        )}
                      </div>
                      {t.objectives.length > 0 && (
                        <ul className="mt-1.5 space-y-1">
                          {t.objectives.map((o, i) => (
                            <li key={i} className="flex gap-2 text-xs leading-relaxed text-zinc-500">
                              <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-amber-400/40" />
                              <span>{o}</span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        ))
      )}
    </div>
  )
}

export function WstgPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="OWASP WSTG"
        subtitle="Web Security Testing Guide checklist — test categories with objectives and references."
      />
      <WstgContent />
    </div>
  )
}
