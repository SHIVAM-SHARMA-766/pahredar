import { useQuery } from '@tanstack/react-query'
import { Bell, Boxes, ShieldAlert } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { Incident } from '../api/types'
import { useAuth } from '../lib/auth'
import { relativeTime } from '../lib/format'

// The operator's own posture, surfaced on the dashboard: what they track, what
// is at risk, and the newest incidents. The CVE landscape below it is "the
// world"; this strip is "what's mine". Composed from the assets + incidents
// endpoints, so it needs no new backend route.

const sevDot: Record<string, string> = { critical: 'bg-red-500', high: 'bg-orange-500', medium: 'bg-amber-500', low: 'bg-sky-500', info: 'bg-zinc-500' }

export function MonitoringStrip() {
  // Monitoring data is private (viewer+). Anonymous visitors on the public
  // dashboard see no strip, and the queries stay disabled so they never 401.
  const { isAuthenticated } = useAuth()
  const assets = useQuery({ queryKey: ['assets'], queryFn: api.assets, refetchInterval: 5 * 60_000, enabled: isAuthenticated })
  const unread = useQuery({ queryKey: ['incidents-unread'], queryFn: api.incidentsUnread, refetchInterval: 60_000, enabled: isAuthenticated })
  const recent = useQuery({ queryKey: ['incidents'], queryFn: api.incidents, refetchInterval: 60_000, enabled: isAuthenticated })

  if (!isAuthenticated) return null

  // Until the first asset exists, this is a one-line nudge, not a wall of zeros.
  if (assets.isSuccess && assets.data.items.length === 0) {
    return (
      <Link to="/inventory" className="flex items-center justify-between gap-3 rounded-xl border border-dashed border-cyan-500/30 bg-cyan-500/[0.04] px-5 py-4 text-sm hover:bg-cyan-500/[0.07]">
        <span className="flex items-center gap-2.5 text-zinc-300">
          <Boxes className="h-5 w-5 text-cyan-300" />
          Track your assets to be alerted when a known-exploited CVE or a threat indicator touches one of them.
        </span>
        <span className="shrink-0 font-medium text-cyan-300">Add an asset →</span>
      </Link>
    )
  }

  const items = assets.data?.items ?? []
  const total = items.length
  const atRisk = items.filter((a) => a.kev_count > 0).length
  const unreadCount = unread.data?.unread ?? 0
  const feed = (recent.data?.items ?? []).filter((i) => i.status !== 'resolved').slice(0, 4)

  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3">
        <ShieldAlert className="h-[18px] w-[18px] text-cyan-400" />
        <h2 className="text-[15px] font-semibold text-zinc-100">Your posture</h2>
        <span className="text-xs text-zinc-500">what you run, and what is at risk</span>
      </div>
      <div className="grid gap-px bg-zinc-800/70 lg:grid-cols-[repeat(3,minmax(0,1fr))_2fr]">
        <StatTile to="/inventory" icon={Boxes} tone="cyan" label="Assets tracked" value={total} />
        <StatTile to="/inventory" icon={ShieldAlert} tone={atRisk > 0 ? 'red' : 'zinc'} label="With KEV exposure" value={atRisk} />
        <StatTile to="/incidents" icon={Bell} tone={unreadCount > 0 ? 'amber' : 'zinc'} label="Unread incidents" value={unreadCount} />
        <div className="flex min-w-0 flex-col bg-zinc-950/60 px-5 py-3">
          <div className="mb-1 flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Open incidents</span>
            <Link to="/incidents" className="text-xs text-cyan-300 hover:text-cyan-200">View all →</Link>
          </div>
          {feed.length === 0 ? (
            <p className="flex flex-1 items-center text-xs text-zinc-500">No open incidents — your tracked assets are clear.</p>
          ) : (
            <ul className="divide-y divide-zinc-800/70 text-sm">
              {feed.map((i) => <IncidentLine key={i.id} inc={i} />)}
            </ul>
          )}
        </div>
      </div>
    </section>
  )
}

function StatTile({ to, icon: Icon, label, value, tone }: { to: string; icon: LucideIcon; label: string; value: number; tone: Tone }) {
  return (
    <Link to={to} className="flex items-center gap-3.5 bg-zinc-950/60 px-5 py-4 transition-colors hover:bg-zinc-900">
      <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ring-1 ${TONE[tone].tile}`}><Icon className={`h-5 w-5 ${TONE[tone].text}`} /></span>
      <span>
        <span className={`block text-2xl font-bold tabular-nums ${tone === 'zinc' || tone === 'cyan' ? 'text-white' : TONE[tone].text}`}>{value}</span>
        <span className="block text-xs text-zinc-500">{label}</span>
      </span>
    </Link>
  )
}

function IncidentLine({ inc }: { inc: Incident }) {
  const unread = !inc.read_at
  return (
    <li className={`flex items-center gap-2 py-1.5 ${unread ? '' : 'opacity-60'}`}>
      <span className={`h-2 w-2 shrink-0 rounded-full ${sevDot[inc.severity] ?? 'bg-zinc-500'}`} />
      <span className="min-w-0 flex-1 truncate font-mono text-zinc-300" title={inc.asset_value}>{inc.asset_value || inc.title}</span>
      <span className="shrink-0 text-xs text-zinc-500">{inc.item_count} issue{inc.item_count === 1 ? '' : 's'}</span>
      <span className="shrink-0 text-xs text-zinc-600">{relativeTime(inc.last_event_at)}</span>
    </li>
  )
}
