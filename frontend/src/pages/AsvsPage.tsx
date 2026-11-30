import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import type { ASVSRequirement } from '../api/types'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// AsvsPage is the OWASP ASVS knowledge base: the Application Security
// Verification Standard as a browsable checklist, grouped by chapter and
// section, filterable by verification level and free text.

const LEVELS = [
  { v: 3, label: 'All (L3)' },
  { v: 2, label: 'L2 scope' },
  { v: 1, label: 'L1 scope' },
]

function levelTone(l: number): 'cyan' | 'amber' | 'red' | 'zinc' {
  return l === 1 ? 'cyan' : l === 2 ? 'amber' : l === 3 ? 'red' : 'zinc'
}

export function AsvsPage() {
  const q = useQuery({ queryKey: ['asvs'], queryFn: () => api.asvs() })
  const [level, setLevel] = useState(3)
  const [query, setQuery] = useState('')

  const chapters = useMemo(() => {
    const items = q.data?.items ?? []
    const ql = query.trim().toLowerCase()
    const filtered = items.filter((r) => {
      if (r.level > 0 && r.level > level) return false
      if (ql && !r.description.toLowerCase().includes(ql) && !r.req_id.toLowerCase().includes(ql) && !r.chapter_name.toLowerCase().includes(ql) && !r.section_name.toLowerCase().includes(ql)) return false
      return true
    })
    // chapter -> section -> requirements, preserving order.
    const chaps: { id: string; name: string; sections: { id: string; name: string; reqs: ASVSRequirement[] }[] }[] = []
    for (const r of filtered) {
      let ch = chaps[chaps.length - 1]
      if (!ch || ch.id !== r.chapter_id) { ch = { id: r.chapter_id, name: r.chapter_name, sections: [] }; chaps.push(ch) }
      let sec = ch.sections[ch.sections.length - 1]
      if (!sec || sec.id !== r.section_id) { sec = { id: r.section_id, name: r.section_name, reqs: [] }; ch.sections.push(sec) }
      sec.reqs.push(r)
    }
    return chaps
  }, [q.data, level, query])

  const total = chapters.reduce((n, c) => n + c.sections.reduce((m, s) => m + s.reqs.length, 0), 0)

  return (
    <div className="space-y-6">
      <PageHeader
        title="OWASP ASVS"
        subtitle="The OWASP Application Security Verification Standard (v5.0) — a catalogue of security requirements to design, build and test against, organised by chapter and tagged with the level (L1 basic → L3 advanced) at which each applies. Reference content, not findings."
      />

      <div className="flex flex-wrap items-center gap-2">
        {LEVELS.map((l) => (
          <button key={l.v} onClick={() => setLevel(l.v)} className={`rounded-lg px-3 py-1.5 text-sm ${level === l.v ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>{l.label}</button>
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
          <p className="text-xs text-zinc-500">{total} requirements across {chapters.length} chapters</p>
          {chapters.map((ch) => (
            <Card key={ch.id} title={`${ch.id} · ${ch.name}`}>
              <div className="space-y-4">
                {ch.sections.map((sec) => (
                  <div key={sec.id}>
                    <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-zinc-500">{sec.id} {sec.name}</h3>
                    <ul className="space-y-1.5">
                      {sec.reqs.map((r) => (
                        <li key={r.req_id} className="flex gap-2 text-sm">
                          <span className="font-mono text-xs text-zinc-500 shrink-0 w-16">{r.req_id}</span>
                          {r.level > 0 && <Tag tone={levelTone(r.level)}>L{r.level}</Tag>}
                          <span className="text-zinc-300">{r.description}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </Card>
          ))}
        </>
      )}
    </div>
  )
}
