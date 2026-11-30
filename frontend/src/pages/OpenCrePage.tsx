import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { OpenCreTopic } from '../api/types'
import { Card, ErrorBox, PageHeader, Spinner } from '../components/ui'

// OpenCrePage browses OpenCRE (OWASP Common Requirement Enumeration): security
// topics, each cross-referenced to where it is covered across standards (ASVS,
// CWE, NIST 800-53, OWASP Cheat Sheets, WSTG, ISO 27001, …). The glue that ties
// the knowledge base to the wider standards landscape.

// internalLink maps a standard + section to one of our own pages where we host
// it; otherwise the topic links out via its hyperlink.
function internalLink(name: string, section: string): string | null {
  const n = name.toLowerCase()
  const sec = section.trim()
  if (n === 'cwe' && /^\d+$/.test(sec)) return `/cwe/CWE-${sec}`
  if (n.startsWith('asvs')) return '/asvs'
  return null
}

export function OpenCrePage() {
  const q = useQuery({ queryKey: ['opencre'], queryFn: () => api.opencre() })
  const [group, setGroup] = useState('')
  const [std, setStd] = useState('')
  const [query, setQuery] = useState('')

  const groups = useMemo(() => Array.from(new Set((q.data?.items ?? []).map((t) => t.group))).sort(), [q.data])
  const standards = useMemo(() => Array.from(new Set((q.data?.items ?? []).flatMap((t) => t.standards.map((s) => s.name)))).sort(), [q.data])

  const shown = useMemo(() => {
    const ql = query.trim().toLowerCase()
    return (q.data?.items ?? []).filter((t) => {
      if (group && t.group !== group) return false
      if (std && !t.standards.some((s) => s.name === std)) return false
      if (ql && !t.name.toLowerCase().includes(ql) && !t.standards.some((s) => s.name.toLowerCase().includes(ql))) return false
      return true
    })
  }, [q.data, group, std, query])

  const byGroup = useMemo(() => {
    const m = new Map<string, OpenCreTopic[]>()
    for (const t of shown) {
      if (!m.has(t.group)) m.set(t.group, [])
      m.get(t.group)!.push(t)
    }
    return m
  }, [shown])

  return (
    <div className="space-y-6">
      <PageHeader
        title="OpenCRE"
        subtitle="OWASP Common Requirement Enumeration — every security topic cross-referenced to where it is covered across standards (OWASP Top 10, ASVS, Cheat Sheets, WSTG, CWE, NIST 800-53, ISO 27001 and more). Follow a topic out to the exact section of each standard."
      />

      <div className="flex flex-wrap items-center gap-2">
        <select value={group} onChange={(e) => setGroup(e.target.value)} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-300">
          <option value="">All groups</option>
          {groups.map((g) => <option key={g} value={g}>{g}</option>)}
        </select>
        <select value={std} onChange={(e) => setStd(e.target.value)} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-300">
          <option value="">Any standard</option>
          {standards.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search topics…" className="ml-auto w-full max-w-xs rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600" />
      </div>

      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : shown.length === 0 ? (
        <Card><p className="py-8 text-center text-sm text-zinc-500">No topics match.</p></Card>
      ) : (
        <>
          <p className="text-xs text-zinc-500">{shown.length} topics</p>
          {[...byGroup.entries()].map(([g, topics]) => (
            <section key={g} className="space-y-2">
              <h2 className="text-sm font-semibold text-zinc-300">{g}</h2>
              <div className="grid gap-3 md:grid-cols-2">
                {topics.map((t) => (
                  <Card key={t.id}>
                    <div className="text-sm font-semibold text-zinc-100">{t.name}</div>
                    <div className="mt-2 flex flex-wrap gap-1">
                      {t.standards.map((s, i) => {
                        const label = s.section ? `${s.name} ${s.section}` : s.name
                        const internal = internalLink(s.name, s.section ?? '')
                        const cls = 'rounded bg-zinc-800 px-1.5 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-700 hover:text-cyan-200'
                        return internal ? (
                          <Link key={i} to={internal} className={cls} title={label}>{label}</Link>
                        ) : s.hyperlink ? (
                          <a key={i} href={s.hyperlink} target="_blank" rel="noreferrer" className={cls} title={label}>{label}</a>
                        ) : (
                          <span key={i} className={cls} title={label}>{label}</span>
                        )
                      })}
                    </div>
                  </Card>
                ))}
              </div>
            </section>
          ))}
        </>
      )}
    </div>
  )
}
