import { useQueries, useQuery } from '@tanstack/react-query'
import { ArrowRight, Building2, Lock, Plus } from 'lucide-react'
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

  const items = clients.data?.items ?? []
  const byStatus = (s: string) => items.filter((c) => c.status === s).length
  return (
    <ClientShell title="Clients" subtitle="Each client is an engagement with a workflow: record the details, add their accounts, build the inventory, map relations and SBOMs, give people access, switch on monitoring, then review it regularly.">
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex flex-wrap gap-2 text-sm">
          {(['onboarding', 'active', 'paused', 'offboarded'] as const).filter(byStatus).map((s) => <Pill key={s} tone={CLIENT_STATUS[s].tone}>{byStatus(s)} {CLIENT_STATUS[s].label.toLowerCase()}</Pill>)}
        </div>
        {can('admin') && <Link to="/clients/new" className="ml-auto inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25"><Plus className="h-4 w-4" />New client</Link>}
      </div>
      {clients.isPending ? <Loading /> : clients.isError ? <ErrorPanel error={clients.error} /> : items.length === 0 ? (
        <Empty>No clients yet.{can('admin') && <> <Link to="/clients/new" className="text-cyan-300">Start onboarding one</Link>.</>}</Empty>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
          {items.map((c, i) => <ClientCard key={c.id} c={c} o={overviews[i]?.data} />)}
        </div>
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
