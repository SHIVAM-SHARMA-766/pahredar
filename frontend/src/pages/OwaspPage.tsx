import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { OWASP_LISTS } from '../lib/owasp'
import { Card, PageHeader, Tag } from '../components/ui'
import { AsvsContent } from './AsvsPage'
import { MasvsContent } from './MasvsPage'
import { WstgContent } from './WstgPage'

type Tab = 'top10' | 'asvs' | 'masvs' | 'wstg'
const TABS: { id: Tab; label: string }[] = [
  { id: 'top10', label: 'Top 10' },
  { id: 'asvs', label: 'ASVS' },
  { id: 'masvs', label: 'MASVS' },
  { id: 'wstg', label: 'WSTG' },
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
        subtitle="OWASP security standards — Top 10 risk lists, the Application & Mobile Security Verification Standards, and the Web Security Testing Guide."
      />

      <div className="flex gap-1 border-b border-zinc-800 pb-2">
        {TABS.map((t) => (
          <button key={t.id} onClick={() => setTab(t.id)}
            className={`rounded-lg px-3 py-1.5 text-sm ${tab === t.id ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>
            {t.label}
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
    <div className="space-y-4">
      <div className="flex flex-wrap gap-1.5">
        {OWASP_LISTS.map((l) => (
          <button key={l.id} onClick={() => setListId(l.id)}
            className={`rounded-lg px-3 py-1.5 text-sm ${listId === l.id ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>
            {l.name}{l.year && <span className="ml-1 text-xs opacity-70">{l.year}</span>}
          </button>
        ))}
      </div>

      <div className="flex items-start justify-between gap-3">
        <p className="text-sm text-zinc-400">{list.blurb}</p>
        <a href={list.url} target="_blank" rel="noreferrer" className="shrink-0 text-xs text-cyan-300 hover:text-cyan-200">owasp.org →</a>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        {list.risks.map((r, i) => (
          <Link key={r.slug} to={`/owasp/${list.id}/${r.slug}`} className="group">
            <Card className="h-full transition-colors group-hover:border-cyan-400/40">
              <div className="flex items-start gap-3">
                <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-zinc-800 font-mono text-xs text-zinc-400">{i + 1}</span>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-zinc-100 group-hover:text-cyan-200">{r.name}</span>
                    <Tag tone="zinc">{r.code}</Tag>
                  </div>
                  <p className="mt-1 text-sm text-zinc-400">{r.summary}</p>
                </div>
              </div>
            </Card>
          </Link>
        ))}
      </div>
    </div>
  )
}
