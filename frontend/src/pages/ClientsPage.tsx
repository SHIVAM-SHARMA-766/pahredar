import { useQueries, useQuery } from '@tanstack/react-query'
import { Archive, ArrowRight, Building2, Lock, Plus, Search } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { Client, ClientOverview } from '../api/types'
import { Empty, ErrorPanel, Loading } from '../components/AttackKit'
import { CLIENT_STATUS, ClientShell, StepTrack } from '../components/ClientKit'
import { Pill } from '../components/InventoryKit'
import { useAuth } from '../lib/auth'
import { useOrigin } from '../lib/origin'

// Clients: every engagement as a card — where onboarding stands (seven
// steps from details to the first inventory review), what is recorded and
// what needs attention. Each card opens the client's own page.

export function ClientsPage() {
  useOrigin('Clients')
  const { isAuthenticated, openLogin, can } = useAuth()
  const clients = useQuery({ queryKey: ['clients'], queryFn: api.clients, enabled: isAuthenticated })
  const overviews = useQueries({
    queries: (clients.data?.items ?? []).map((c) => ({ queryKey: ['client-overview', c.id], queryFn: () => api.clientOverview(c.id) })),
  })

  if (!isAuthenticated) {
    return (
      <ClientShell title="Clients">
        <section className="flex flex-col items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-6 py-14 text-center">
          <Lock className="h-7 w-7 text-cyan-400" />
          <h2 className="text-lg font-semibold text-white">Sign in to see your clients</h2>
          <button onClick={openLogin} className="mt-1 rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25">Sign in</button>
        </section>
      </ClientShell>
    )
  }

  const [status, setStatus] = useState('')
  const [q, setQ] = useState('')
  const [showOff, setShowOff] = useState(false)
  const all = clients.data?.items ?? []
  const byStatus = (s: string) => all.filter((c) => c.status === s).length
  const match = (c: (typeof all)[number]) => (!status || c.status === status) && (!q || `${c.name} ${c.slug} ${c.engagement} ${c.contact_name} ${c.notes ?? ''}`.toLowerCase().includes(q.toLowerCase()))
  const items = all.filter((c) => match(c) && (status === 'offboarded' || c.status !== 'offboarded'))
  const off = status ? [] : all.filter((c) => c.status === 'offboarded' && match(c))
  const ovOf = (id: number) => overviews[all.findIndex((c) => c.id === id)]?.data
  return (
    <ClientShell title="Clients" subtitle="Each client is an engagement with a workflow: record the details, add their accounts, build the inventory, map relations and SBOMs, give people access, switch on monitoring, then review it regularly.">
      <div className="flex flex-wrap items-center gap-3">
        <div className="inline-flex flex-wrap rounded-lg border border-zinc-800 p-0.5 text-xs">
          <button onClick={() => setStatus('')} className={`rounded-md px-3 py-1.5 ${!status ? 'bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-400/40' : 'text-zinc-400 hover:text-zinc-200'}`}>All {all.length}</button>
          {(['onboarding', 'active', 'paused', 'offboarded'] as const).filter(byStatus).map((s) => <button key={s} onClick={() => setStatus(status === s ? '' : s)} className={`rounded-md px-3 py-1.5 ${status === s ? 'bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-400/40' : 'text-zinc-400 hover:text-zinc-200'}`}>{CLIENT_STATUS[s].label} {byStatus(s)}</button>)}
        </div>
        <div className="relative min-w-[12rem] flex-1 sm:max-w-xs">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search clients…" className="w-full rounded-lg border border-zinc-800 bg-zinc-950 py-1.5 pr-3 pl-8 text-sm text-zinc-100 placeholder:text-zinc-600 focus:outline-none" />
        </div>
        {can('admin') && <Link to="/clients/new" className="ml-auto inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25"><Plus className="h-4 w-4" />New client</Link>}
      </div>
      {clients.isPending ? <Loading /> : clients.isError ? <ErrorPanel error={clients.error} /> : all.length === 0 ? (
        <Empty>No clients yet.{can('admin') && <> <Link to="/clients/new" className="text-cyan-300">Start onboarding one</Link>.</>}</Empty>
      ) : (
        <>
          {items.length === 0 ? <Empty>No clients match.</Empty> : (
            <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
              {items.map((c) => <ClientCard key={c.id} c={c} o={ovOf(c.id)} />)}
            </div>
          )}
          {off.length > 0 && (
            <section className="rounded-xl border border-zinc-800 bg-zinc-900/30">
              <button onClick={() => setShowOff(!showOff)} className="flex w-full items-center gap-2 px-5 py-3 text-left text-sm text-zinc-400 hover:text-zinc-200"><Archive className="h-4 w-4" />Offboarded ({off.length}) <span className="ml-auto text-xs">{showOff ? 'hide' : 'show'}</span></button>
              {showOff && <ul className="divide-y divide-zinc-800/60 border-t border-zinc-800/70">{off.map((c) => <li key={c.id}><Link to={`/clients/${c.slug}`} className="flex items-center gap-3 px-5 py-2.5 text-sm hover:bg-zinc-800/30"><span className="flex-1 text-zinc-300">{c.name}</span><span className="truncate text-xs text-zinc-500">{c.offboard_reason}</span><span className="text-xs text-zinc-600">{c.offboarded_at ? new Date(c.offboarded_at).toLocaleDateString() : ''}</span></Link></li>)}</ul>}
            </section>
          )}
        </>
      )}
    </ClientShell>
  )
}

function ClientCard({ c, o }: { c: Client; o?: ClientOverview }) {
  const st = CLIENT_STATUS[c.status] ?? CLIENT_STATUS.onboarding
  const next = o?.steps.find((s) => !s.done)
  const n = o?.counts
  return (
    <Link to={`/clients/${c.slug}`} className="group flex flex-col rounded-xl border border-zinc-800 bg-zinc-900/40 transition-colors hover:border-zinc-700 hover:bg-zinc-900/70">
      <div className="flex items-start gap-3 p-5 pb-4">
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-cyan-500/10 ring-1 ring-cyan-500/25"><Building2 className="h-5 w-5 text-cyan-400" /></span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold text-white">{c.name}</h2>
            <Pill tone={st.tone}>{st.label}</Pill>
          </div>
          <p className="mt-0.5 line-clamp-2 text-xs text-zinc-500">{c.engagement || c.notes || 'No engagement details yet.'}</p>
        </div>
      </div>
      <div className="px-5">
        <div className="mb-1.5 flex items-baseline justify-between text-[11px]">
          <span className="text-zinc-500">Onboarding</span>
          <span className="text-zinc-300 tabular-nums">{o ? `${o.done} of ${o.steps.length}` : '…'}</span>
        </div>
        {o && <StepTrack steps={o.steps} compact />}
      </div>
      <dl className="mt-4 grid grid-cols-4 gap-px border-y border-zinc-800/70 bg-zinc-800/60 text-center">
        {([['accounts', n?.accounts], ['assets', n?.assets], ['SBOM', n ? `${n.sbom_covered}/${n.sbom_targets}` : undefined], ['incidents', n?.open_incidents]] as [string, number | string | undefined][]).map(([l, v]) => (
          <div key={l} className="bg-zinc-950/60 px-2 py-2"><div className={`text-sm font-semibold tabular-nums ${l === 'incidents' && v ? 'text-red-300' : 'text-zinc-100'}`}>{v ?? '—'}</div><div className="text-[10px] text-zinc-500">{l}</div></div>
        ))}
      </dl>
      <div className="flex items-center gap-2 px-5 py-3 text-xs">
        {next ? <><span className="text-zinc-500">Next:</span><span className="min-w-0 flex-1 truncate text-zinc-300">{next.title} — {next.detail}</span></> : <span className="flex-1 text-emerald-300">Onboarding complete</span>}
        <ArrowRight className="h-3.5 w-3.5 shrink-0 text-zinc-600 group-hover:text-white" />
      </div>
    </Link>
  )
}
