import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { OpenCreTopic } from '../api/types'
import { ErrorBox, PageHeader, Spinner } from '../components/ui'

function internalLink(name: string, section: string): string | null {
  const n = name.toLowerCase()
  const sec = section.trim()
  if (n === 'cwe' && /^\d+$/.test(sec)) return `/cwe/CWE-${sec}`
  if (n.startsWith('asvs')) return '/owasp?tab=asvs'
  return null
}

export function OpenCreContent() {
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
    <div className="space-y-5">
      <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/60 px-4 py-3">
        <p className="text-sm text-zinc-300">OpenCRE (Common Requirement Enumeration) is a Rosetta Stone for security standards — it maps security topics across {standards.length || '20'} standards so you can find where "Session Management" or "Input Validation" is covered in ASVS, CWE, NIST 800-53, ISO 27001 and more. Click a topic's standard badges to jump to that section.</p>
        {q.data && (
          <div className="mt-2.5 flex flex-wrap gap-3 text-xs">
            <span><span className="font-semibold text-zinc-200">{q.data.items.length}</span> <span className="text-zinc-500">topics</span></span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-200">{standards.length}</span> <span className="text-zinc-500">standards linked</span></span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-200">{groups.length}</span> <span className="text-zinc-500">groups</span></span>
          </div>
        )}
      </div>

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
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/30 px-4 py-8 text-center text-sm text-zinc-500">No topics match.</div>
      ) : (
        <>
          <p className="text-xs text-zinc-500">{shown.length} topics</p>
          {[...byGroup.entries()].map(([g, topics]) => (
            <section key={g} className="space-y-2">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-300">
                {g}
                <span className="text-xs font-normal text-zinc-600">{topics.length}</span>
              </h2>
              <div className="grid gap-2 md:grid-cols-2">
                {topics.map((t) => (
                  <div key={t.id} className="rounded-lg border border-zinc-800 bg-zinc-900/30 px-4 py-3 hover:border-zinc-700">
                    <div className="text-sm font-medium text-zinc-100">{t.name}</div>
                    <div className="mt-2 flex flex-wrap gap-1">
                      {t.standards.map((s, i) => {
                        const label = s.section ? `${s.name} ${s.section}` : s.name
                        const internal = internalLink(s.name, s.section ?? '')
                        const cls = 'rounded bg-zinc-800 px-1.5 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-700 hover:text-cyan-200 transition-colors'
                        return internal ? (
                          <Link key={i} to={internal} className={cls} title={label}>{label}</Link>
                        ) : s.hyperlink ? (
                          <a key={i} href={s.hyperlink} target="_blank" rel="noreferrer" className={cls} title={label}>{label}</a>
                        ) : (
                          <span key={i} className={cls} title={label}>{label}</span>
                        )
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          ))}
        </>
      )}
    </div>
  )
}

export function OpenCrePage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="OpenCRE"
        subtitle="Common Requirement Enumeration — security topics cross-referenced across standards."
      />
      <OpenCreContent />
    </div>
  )
}
