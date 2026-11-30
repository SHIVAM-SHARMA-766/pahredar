import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { OWASP_LISTS } from '../lib/owasp'
import { PageHeader } from '../components/ui'
import { AsvsContent } from './AsvsPage'
import { MasvsContent } from './MasvsPage'
import { WstgContent } from './WstgPage'

type Tab = 'top10' | 'asvs' | 'masvs' | 'wstg'
const TABS: { id: Tab; label: string; sub: string }[] = [
  { id: 'top10', label: 'Top 10', sub: 'Risk lists' },
  { id: 'asvs', label: 'ASVS', sub: 'App verification' },
  { id: 'masvs', label: 'MASVS', sub: 'Mobile verification' },
  { id: 'wstg', label: 'WSTG', sub: 'Testing guide' },
]

export function OwaspPage() {
  const [params, setParams] = useSearchParams()
  const tab = (TABS.find((t) => t.id === params.get('tab'))?.id ?? 'top10') as Tab

  const setTab = (t: Tab) => {
    if (t === 'top10') setParams({})
    else setParams({ tab: t })
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="OWASP"
        subtitle="Security standards from the Open Worldwide Application Security Project — risk awareness, verification checklists and testing guidance."
      />

      <div className="flex gap-1.5 border-b border-zinc-800 pb-3">
        {TABS.map((t) => (
          <button key={t.id} onClick={() => setTab(t.id)}
            className={`rounded-lg px-3.5 py-2 text-left transition-colors ${tab === t.id ? 'bg-cyan-500/10 ring-1 ring-cyan-400/30' : 'hover:bg-zinc-800/80'}`}>
            <span className={`block text-sm font-medium ${tab === t.id ? 'text-cyan-200' : 'text-zinc-300'}`}>{t.label}</span>
            <span className="block text-[11px] text-zinc-500">{t.sub}</span>
          </button>
        ))}
      </div>

      {tab === 'top10' && <Top10Content />}
      {tab === 'asvs' && <AsvsContent />}
      {tab === 'masvs' && <MasvsContent />}
      {tab === 'wstg' && <WstgContent />}
    </div>
  )
}

function Top10Content() {
  const [listId, setListId] = useState('web')
  const list = OWASP_LISTS.find((l) => l.id === listId)!

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/60 px-4 py-3">
        <p className="text-sm text-zinc-300">Top 10 risk lists across six domains — the most critical security risks developers and testers should know. Pick a domain, then open any risk for a full explanation with examples, impact and prevention.</p>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {OWASP_LISTS.map((l) => (
          <button key={l.id} onClick={() => setListId(l.id)}
            className={`rounded-lg px-3 py-1.5 text-sm transition-colors ${listId === l.id ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>
            {l.name}{l.year && <span className="ml-1 text-xs opacity-70">{l.year}</span>}
          </button>
        ))}
      </div>

      <div className="flex items-start justify-between gap-3 rounded-lg border border-zinc-800/50 bg-zinc-900/40 px-4 py-2.5">
        <p className="text-sm text-zinc-400">{list.blurb}</p>
        <a href={list.url} target="_blank" rel="noreferrer" className="shrink-0 rounded bg-zinc-800 px-2.5 py-1 text-xs text-cyan-300 hover:bg-zinc-700 hover:text-cyan-200">owasp.org →</a>
      </div>

      <div className="space-y-2">
        {list.risks.map((r, i) => (
          <Link key={r.slug} to={`/owasp/${list.id}/${r.slug}`} className="group block">
            <div className="flex items-start gap-4 rounded-lg border border-zinc-800 bg-zinc-900/40 px-4 py-3.5 transition-colors group-hover:border-cyan-400/30">
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-zinc-800 font-mono text-sm font-bold text-zinc-400 group-hover:bg-cyan-500/15 group-hover:text-cyan-300">{i + 1}</span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-zinc-100 group-hover:text-cyan-200">{r.name}</span>
                  <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-500">{r.code}</span>
                </div>
                <p className="mt-1 text-sm leading-relaxed text-zinc-500">{r.summary}</p>
              </div>
            </div>
          </Link>
        ))}
      </div>
    </div>
  )
}
