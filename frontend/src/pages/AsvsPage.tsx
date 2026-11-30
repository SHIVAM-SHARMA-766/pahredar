import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import type { ASVSRequirement } from '../api/types'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

const LEVELS = [
  { v: 3, label: 'All levels' },
  { v: 2, label: 'L1 + L2' },
  { v: 1, label: 'L1 only' },
]

function levelTone(l: number): 'cyan' | 'amber' | 'red' | 'zinc' {
  return l === 1 ? 'cyan' : l === 2 ? 'amber' : l === 3 ? 'red' : 'zinc'
}

function levelLabel(l: number): string {
  return l === 1 ? 'L1 · Opportunistic' : l === 2 ? 'L2 · Standard' : l === 3 ? 'L3 · Advanced' : ''
}

function useAsvs(level: number, query: string) {
  const q = useQuery({ queryKey: ['asvs'], queryFn: () => api.asvs() })
  const items = q.data?.items ?? []

  const stats = useMemo(() => {
    const lvls = { 1: 0, 2: 0, 3: 0, total: items.length } as Record<string | number, number>
    const chs = new Set<string>()
    for (const r of items) {
      if (r.level >= 1 && r.level <= 3) lvls[r.level]++
      chs.add(r.chapter_id)
    }
    lvls.chapters = chs.size
    return lvls
  }, [items])

  const chapters = useMemo(() => {
    const ql = query.trim().toLowerCase()
    const filtered = items.filter((r) => {
      if (r.level > 0 && r.level > level) return false
      if (ql && !r.description.toLowerCase().includes(ql) && !r.req_id.toLowerCase().includes(ql) && !r.chapter_name.toLowerCase().includes(ql) && !r.section_name.toLowerCase().includes(ql)) return false
      return true
    })
    const chaps: { id: string; name: string; sections: { id: string; name: string; reqs: ASVSRequirement[] }[] }[] = []
    for (const r of filtered) {
      let ch = chaps[chaps.length - 1]
      if (!ch || ch.id !== r.chapter_id) { ch = { id: r.chapter_id, name: r.chapter_name, sections: [] }; chaps.push(ch) }
      let sec = ch.sections[ch.sections.length - 1]
      if (!sec || sec.id !== r.section_id) { sec = { id: r.section_id, name: r.section_name, reqs: [] }; ch.sections.push(sec) }
      sec.reqs.push(r)
    }
    return chaps
  }, [items, level, query])

  const total = chapters.reduce((n, c) => n + c.sections.reduce((m, s) => m + s.reqs.length, 0), 0)

  return { q, stats, chapters, total }
}

export function AsvsContent() {
  const [level, setLevel] = useState(3)
  const [query, setQuery] = useState('')
  const { q, stats, chapters, total } = useAsvs(level, query)

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/60 px-4 py-3">
        <p className="text-sm text-zinc-300">Application Security Verification Standard v5 — a comprehensive checklist of security requirements for designing, building and testing web applications. Each requirement is tagged with the minimum verification level it applies at.</p>
        {stats.total > 0 && (
          <div className="mt-2.5 flex flex-wrap gap-3">
            <span className="inline-flex items-center gap-1.5 text-xs"><span className="font-semibold text-zinc-200">{stats.total}</span><span className="text-zinc-500">requirements</span></span>
            <span className="text-zinc-700">·</span>
            <span className="inline-flex items-center gap-1.5 text-xs"><span className="font-semibold text-zinc-200">{stats.chapters}</span><span className="text-zinc-500">chapters</span></span>
            <span className="text-zinc-700">·</span>
            <span className="inline-flex items-center gap-1.5 text-xs"><Tag tone="cyan">L1</Tag><span className="text-zinc-500">{stats[1]}</span></span>
            <span className="inline-flex items-center gap-1.5 text-xs"><Tag tone="amber">L2</Tag><span className="text-zinc-500">{stats[2]}</span></span>
            <span className="inline-flex items-center gap-1.5 text-xs"><Tag tone="red">L3</Tag><span className="text-zinc-500">{stats[3]}</span></span>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {LEVELS.map((l) => (
          <button key={l.v} onClick={() => setLevel(l.v)} className={`rounded-lg px-3 py-1.5 text-sm transition-colors ${level === l.v ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>{l.label}</button>
        ))}
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search requirements…"
          className="ml-auto w-full max-w-sm rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600"
        />
      </div>

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : total === 0 ? (
        <Card><p className="py-8 text-center text-sm text-zinc-500">No requirements match.</p></Card>
      ) : (
        <>
          <p className="text-xs text-zinc-500">{total} requirements shown</p>
          {chapters.map((ch) => (
            <div key={ch.id} className="rounded-lg border border-zinc-800 bg-zinc-900/30 overflow-hidden">
              <div className="border-b border-zinc-800 bg-zinc-900/80 px-4 py-2.5">
                <div className="flex items-center gap-2">
                  <span className="rounded bg-cyan-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-300">{ch.id}</span>
                  <span className="text-sm font-semibold text-zinc-100">{ch.name}</span>
                  <span className="text-xs text-zinc-600">{ch.sections.reduce((n, s) => n + s.reqs.length, 0)} requirements</span>
                </div>
              </div>
              <div className="divide-y divide-zinc-800/60 px-4">
                {ch.sections.map((sec) => (
                  <div key={sec.id} className="py-3">
                    <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-zinc-500">{sec.id} {sec.name}</h3>
                    <ul className="space-y-2">
                      {sec.reqs.map((r) => (
                        <li key={r.req_id} className="flex items-start gap-3 rounded-md px-2 py-1.5 hover:bg-zinc-800/40">
                          <span className="mt-0.5 shrink-0 font-mono text-[11px] text-zinc-600 w-14">{r.req_id}</span>
                          {r.level > 0 && (
                            <span className="mt-0.5 shrink-0" title={levelLabel(r.level)}>
                              <Tag tone={levelTone(r.level)}>L{r.level}</Tag>
                            </span>
                          )}
                          <span className="text-sm text-zinc-300">{r.description}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </>
      )}
    </div>
  )
}

export function AsvsPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="OWASP ASVS"
        subtitle="Application Security Verification Standard v5 — security requirements by chapter, tagged L1/L2/L3."
      />
      <AsvsContent />
    </div>
  )
}
