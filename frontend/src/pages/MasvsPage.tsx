import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import type { MASVSControl } from '../api/types'
import { ErrorBox, PageHeader, Spinner } from '../components/ui'

const GROUP_COLORS: Record<string, string> = {
  'MASVS-STORAGE': 'border-l-violet-400',
  'MASVS-CRYPTO': 'border-l-amber-400',
  'MASVS-AUTH': 'border-l-cyan-400',
  'MASVS-NETWORK': 'border-l-emerald-400',
  'MASVS-PLATFORM': 'border-l-rose-400',
  'MASVS-CODE': 'border-l-sky-400',
  'MASVS-RESILIENCE': 'border-l-orange-400',
  'MASVS-PRIVACY': 'border-l-indigo-400',
}

export function MasvsContent() {
  const q = useQuery({ queryKey: ['masvs'], queryFn: () => api.masvs() })
  const [query, setQuery] = useState('')

  const groups = useMemo(() => {
    const ql = query.trim().toLowerCase()
    const items = (q.data?.items ?? []).filter((c) => !ql || c.id.toLowerCase().includes(ql) || c.statement.toLowerCase().includes(ql) || (c.description ?? '').toLowerCase().includes(ql))
    const out: { id: string; title: string; controls: MASVSControl[] }[] = []
    for (const c of items) {
      let g = out[out.length - 1]
      if (!g || g.id !== c.group_id) { g = { id: c.group_id, title: c.group_title, controls: [] }; out.push(g) }
      g.controls.push(c)
    }
    return out
  }, [q.data, query])

  const totalControls = q.data?.items.length ?? 0

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/60 px-4 py-3">
        <p className="text-sm text-zinc-300">Mobile Application Security Verification Standard v2 — the mobile counterpart to ASVS. Organized into {totalControls > 0 ? `${totalControls} controls across 8 areas` : '8 areas'}: storage, cryptography, authentication, network, platform, code quality, resilience and privacy. Use it as a checklist when building or testing a mobile app.</p>
      </div>

      <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search controls…" className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-200 placeholder-zinc-600" />

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : groups.length === 0 ? (
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/30 px-4 py-8 text-center text-sm text-zinc-500">No controls match.</div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {groups.map((g) => (
            <div key={g.id} className={`rounded-lg border border-zinc-800 border-l-[3px] bg-zinc-900/30 overflow-hidden ${GROUP_COLORS[g.id] ?? 'border-l-zinc-500'}`}>
              <div className="bg-zinc-900/80 px-4 py-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-zinc-100">{g.title}</span>
                  <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[11px] text-zinc-500">{g.controls.length}</span>
                </div>
              </div>
              <div className="px-4 py-2">
                <ul className="divide-y divide-zinc-800/40">
                  {g.controls.map((c) => (
                    <li key={c.id} className="py-2.5">
                      <div className="flex items-start gap-2">
                        <span className="mt-0.5 shrink-0 font-mono text-[11px] text-cyan-400/80">{c.id.replace('MASVS-', '')}</span>
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-zinc-200">{c.statement}</p>
                          {c.description && <p className="mt-1 text-xs leading-relaxed text-zinc-500">{c.description}</p>}
                        </div>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

export function MasvsPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="OWASP MASVS"
        subtitle="Mobile Application Security Verification Standard v2 — control groups for mobile apps."
      />
      <MasvsContent />
    </div>
  )
}
