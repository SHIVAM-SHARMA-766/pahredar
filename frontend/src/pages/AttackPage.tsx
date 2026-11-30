import { useQuery } from '@tanstack/react-query'
import { useMemo } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { AttackTechnique } from '../api/types'
import { AttackTabs } from '../components/AttackTabs'
import { ErrorBox, PageHeader, Spinner } from '../components/ui'

const TACTIC_ICONS: Record<string, { icon: string; color: string; bg: string }> = {
  reconnaissance:         { icon: '🔍', color: 'text-sky-300',     bg: 'bg-sky-500/10' },
  'resource-development': { icon: '🔧', color: 'text-blue-300',    bg: 'bg-blue-500/10' },
  'initial-access':       { icon: '🚪', color: 'text-violet-300',  bg: 'bg-violet-500/10' },
  execution:              { icon: '▶',  color: 'text-red-300',     bg: 'bg-red-500/10' },
  persistence:            { icon: '📌', color: 'text-orange-300',  bg: 'bg-orange-500/10' },
  'privilege-escalation': { icon: '⬆',  color: 'text-amber-300',   bg: 'bg-amber-500/10' },
  'defense-evasion':      { icon: '🛡',  color: 'text-rose-300',    bg: 'bg-rose-500/10' },
  'credential-access':    { icon: '🔑', color: 'text-yellow-300',  bg: 'bg-yellow-500/10' },
  discovery:              { icon: '🔎', color: 'text-cyan-300',    bg: 'bg-cyan-500/10' },
  'lateral-movement':     { icon: '↔',  color: 'text-indigo-300',  bg: 'bg-indigo-500/10' },
  collection:             { icon: '📦', color: 'text-teal-300',    bg: 'bg-teal-500/10' },
  'command-and-control':  { icon: '📡', color: 'text-purple-300',  bg: 'bg-purple-500/10' },
  exfiltration:           { icon: '📤', color: 'text-emerald-300', bg: 'bg-emerald-500/10' },
  impact:                 { icon: '💥', color: 'text-red-400',     bg: 'bg-red-500/10' },
}

const TACTIC_BLURBS: Record<string, string> = {
  reconnaissance: 'Gather information about victims and infrastructure.',
  'resource-development': 'Acquire tools and infrastructure.',
  'initial-access': 'Gain entry into the target environment.',
  execution: 'Run malicious code.',
  persistence: 'Maintain access over time.',
  'privilege-escalation': 'Obtain higher-level permissions.',
  'defense-evasion': 'Avoid detection.',
  'credential-access': 'Steal credentials.',
  discovery: 'Explore the environment.',
  'lateral-movement': 'Move through the network.',
  collection: 'Gather data of interest.',
  'command-and-control': 'Communicate with adversary infrastructure.',
  exfiltration: 'Steal and transfer data.',
  impact: 'Achieve operational impact.',
}

export function AttackPage() {
  const matrix = useQuery({ queryKey: ['attack-matrix'], queryFn: () => api.attackMatrix() })
  const groups = useQuery({ queryKey: ['attack-groups-list'], queryFn: () => api.attackGroups() })
  const software = useQuery({ queryKey: ['attack-software-list'], queryFn: () => api.attackSoftwareList() })
  const mitigations = useQuery({ queryKey: ['attack-list', 'mitigations'], queryFn: () => api.attackMitigations() })
  const campaigns = useQuery({ queryKey: ['attack-list', 'campaigns'], queryFn: () => api.attackCampaigns() })

  const byTactic = useMemo(() => {
    const m = new Map<string, AttackTechnique[]>()
    for (const t of matrix.data?.techniques ?? []) {
      if (t.is_sub) continue
      for (const tac of t.tactics) {
        if (!m.has(tac)) m.set(tac, [])
        m.get(tac)!.push(t)
      }
    }
    for (const list of m.values()) list.sort((a, b) => a.name.localeCompare(b.name))
    return m
  }, [matrix.data])

  const totalTechniques = matrix.data?.techniques.filter((t) => !t.is_sub).length ?? 0
  const totalSubs = matrix.data?.techniques.filter((t) => t.is_sub).length ?? 0

  if (matrix.isPending) return <div className="space-y-6"><PageHeader title="MITRE ATT&CK" /><Spinner /></div>
  if (matrix.isError) return <div className="space-y-6"><PageHeader title="MITRE ATT&CK" /><ErrorBox error={matrix.error} /></div>

  const tactics = matrix.data!.tactics
  if (tactics.length === 0) {
    return (
      <div className="space-y-6">
        <PageHeader title="MITRE ATT&CK" />
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 px-4 py-12 text-center text-sm text-zinc-500">
          The ATT&CK matrix has not been ingested yet — it syncs with the other knowledge-base sources.
        </div>
      </div>
    )
  }

  const statCards: { label: string; value: string; color: string; bg: string }[] = [
    { label: 'Tactics', value: String(tactics.length), color: 'text-rose-300', bg: 'bg-rose-500/10' },
    { label: 'Techniques', value: `${totalTechniques}+`, color: 'text-cyan-300', bg: 'bg-cyan-500/10' },
    { label: 'Groups', value: `${groups.data?.items.length ?? '...'}+`, color: 'text-violet-300', bg: 'bg-violet-500/10' },
    { label: 'Software', value: `${software.data?.items.length ?? '...'}+`, color: 'text-emerald-300', bg: 'bg-emerald-500/10' },
    { label: 'Mitigations', value: `${mitigations.data?.items.length ?? '...'}+`, color: 'text-amber-300', bg: 'bg-amber-500/10' },
  ]

  return (
    <div className="space-y-6">
      {/* Hero header */}
      <div className="relative overflow-hidden rounded-xl border border-zinc-800 bg-gradient-to-br from-zinc-900 via-zinc-900 to-zinc-950 p-6">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top_right,_var(--tw-gradient-stops))] from-cyan-500/[0.07] via-transparent to-transparent" />
        <div className="relative">
          <div className="flex items-start gap-4">
            <div className="min-w-0 flex-1">
              <h1 className="text-2xl font-bold tracking-tight text-white">MITRE ATT&CK Enterprise</h1>
              <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-zinc-400">
                A comprehensive knowledge base of adversary tactics, techniques, and procedures (TTPs) based on real-world observations. It helps defenders understand how adversaries operate and improve detection and response.
              </p>
              <a href="https://attack.mitre.org/" target="_blank" rel="noreferrer" className="mt-2 inline-flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300">
                attack.mitre.org <span className="text-[10px]">↗</span>
              </a>
            </div>
          </div>
        </div>
      </div>

      <AttackTabs />

      {/* Stats row */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        {statCards.map((s) => (
          <div key={s.label} className="rounded-xl border border-zinc-800 bg-zinc-900/40 px-4 py-3">
            <div className={`flex items-center gap-2`}>
              <span className={`flex h-8 w-8 items-center justify-center rounded-lg ${s.bg}`}>
                <span className={`text-sm font-bold ${s.color}`}>#</span>
              </span>
              <div>
                <div className="font-mono text-xl font-bold text-white tabular-nums">{s.value}</div>
                <div className="text-[11px] text-zinc-500">{s.label}</div>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Overview + Key Highlights */}
      <div className="grid gap-4 lg:grid-cols-[1fr_auto]">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5">
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <span className="h-4 w-1 rounded-full bg-cyan-400" />
            ATT&CK Framework Overview
          </h2>
          <p className="text-sm leading-relaxed text-zinc-400">
            ATT&CK is organized into <strong className="text-zinc-200">tactics</strong> (the adversary's goal), <strong className="text-zinc-200">techniques</strong> (how they achieve it), and <strong className="text-zinc-200">sub-techniques</strong> (specific variations). It covers Enterprise, ICS, and Mobile environments with relationships to groups, software, mitigations, campaigns, and data sources.
          </p>
          <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-zinc-500">
            <span><span className="font-semibold text-zinc-300">{totalTechniques}</span> techniques</span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-300">{totalSubs}</span> sub-techniques</span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-300">{tactics.length}</span> tactics</span>
            <span className="text-zinc-700">·</span>
            <span><span className="font-semibold text-zinc-300">{campaigns.data?.items.length ?? '...'}</span> campaigns</span>
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 lg:w-72">
          <h3 className="mb-3 text-sm font-semibold text-zinc-100">Key Highlights</h3>
          <ul className="space-y-2.5 text-sm text-zinc-400">
            <li className="flex items-start gap-2"><span className="mt-0.5 text-emerald-400">✓</span> Real-world adversary behavior</li>
            <li className="flex items-start gap-2"><span className="mt-0.5 text-emerald-400">✓</span> Detailed technique mappings</li>
            <li className="flex items-start gap-2"><span className="mt-0.5 text-emerald-400">✓</span> Cross-platform coverage</li>
            <li className="flex items-start gap-2"><span className="mt-0.5 text-emerald-400">✓</span> Regular updates by MITRE</li>
          </ul>
          <Link to="/attack/groups" className="mt-4 inline-flex items-center gap-1 rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 transition-colors hover:border-zinc-600 hover:text-cyan-200">
            Browse groups →
          </Link>
        </div>
      </div>

      {/* Tactics overview grid */}
      <div>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <span className="h-4 w-1 rounded-full bg-violet-400" />
            Tactics Overview
          </h2>
          <Link to="/attack" className="text-xs text-zinc-500 hover:text-cyan-300">View full matrix →</Link>
        </div>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {tactics.map((tac) => {
            const techs = byTactic.get(tac.shortname) ?? []
            const meta = TACTIC_ICONS[tac.shortname] ?? { icon: '•', color: 'text-zinc-300', bg: 'bg-zinc-800' }
            const blurb = TACTIC_BLURBS[tac.shortname] ?? ''
            return (
              <Link key={tac.id} to={`/attack/tactics/${tac.id}`} className="group">
                <div className="flex items-start gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-4 py-3.5 transition-colors hover:border-zinc-700">
                  <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg text-lg ${meta.bg}`}>
                    {meta.icon}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-semibold text-zinc-100 group-hover:text-cyan-200">{tac.name}</div>
                    <div className={`text-xs font-semibold tabular-nums ${meta.color}`}>{techs.length} Techniques</div>
                    {blurb && <div className="mt-0.5 text-[11px] leading-relaxed text-zinc-600">{blurb}</div>}
                  </div>
                  <span className="mt-1 text-zinc-700 transition-transform group-hover:translate-x-0.5 group-hover:text-zinc-500">→</span>
                </div>
              </Link>
            )
          })}
        </div>
      </div>

      {/* Full matrix: columns view */}
      <div>
        <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-zinc-100">
          <span className="h-4 w-1 rounded-full bg-amber-400" />
          Enterprise Matrix
        </h2>
        <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/30 p-3 pb-4">
          <div className="flex gap-2" style={{ minWidth: 'max-content' }}>
            {tactics.map((tac) => {
              const techs = byTactic.get(tac.shortname) ?? []
              const meta = TACTIC_ICONS[tac.shortname] ?? { icon: '•', color: 'text-zinc-300', bg: 'bg-zinc-800' }
              return (
                <div key={tac.id} className="w-52 shrink-0">
                  <Link to={`/attack/tactics/${tac.id}`} className="group flex items-center gap-2 rounded-t-lg border border-zinc-700/50 bg-zinc-800/60 px-3 py-2.5 transition-colors hover:bg-zinc-800">
                    <span className={`text-sm ${meta.color}`}>{meta.icon}</span>
                    <div className="min-w-0">
                      <div className="truncate text-xs font-semibold text-zinc-100 group-hover:text-cyan-200">{tac.name}</div>
                      <div className="text-[10px] text-zinc-500">{techs.length} techniques</div>
                    </div>
                  </Link>
                  <div className="max-h-[320px] space-y-px overflow-y-auto rounded-b-lg border border-t-0 border-zinc-700/50 bg-zinc-900/50 p-1">
                    {techs.map((t) => (
                      <Link
                        key={t.id}
                        to={`/attack/techniques/${t.id}`}
                        className="block truncate rounded px-2 py-1 text-[11px] text-zinc-400 transition-colors hover:bg-zinc-800 hover:text-cyan-200"
                        title={`${t.id} — ${t.name}`}
                      >
                        {t.name}
                      </Link>
                    ))}
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      {/* Framework info */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5">
        <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-zinc-100">
          <span className="h-4 w-1 rounded-full bg-emerald-400" />
          Framework Information
        </h2>
        <div className="grid gap-y-2.5 gap-x-8 text-sm sm:grid-cols-2">
          <div className="flex items-center gap-3">
            <span className="w-28 text-xs text-zinc-500">Tactics</span>
            <span className="font-semibold text-zinc-200 tabular-nums">{tactics.length}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="w-28 text-xs text-zinc-500">Techniques</span>
            <span className="font-semibold text-zinc-200 tabular-nums">{totalTechniques}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="w-28 text-xs text-zinc-500">Sub-techniques</span>
            <span className="font-semibold text-zinc-200 tabular-nums">{totalSubs}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="w-28 text-xs text-zinc-500">Groups</span>
            <span className="font-semibold text-zinc-200 tabular-nums">{groups.data?.items.length ?? '...'}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="w-28 text-xs text-zinc-500">Software</span>
            <span className="font-semibold text-zinc-200 tabular-nums">{software.data?.items.length ?? '...'}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="w-28 text-xs text-zinc-500">Mitigations</span>
            <span className="font-semibold text-zinc-200 tabular-nums">{mitigations.data?.items.length ?? '...'}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="w-28 text-xs text-zinc-500">Campaigns</span>
            <span className="font-semibold text-zinc-200 tabular-nums">{campaigns.data?.items.length ?? '...'}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="w-28 text-xs text-zinc-500">Official site</span>
            <a href="https://attack.mitre.org/" target="_blank" rel="noreferrer" className="text-cyan-400 hover:text-cyan-300">attack.mitre.org</a>
          </div>
        </div>
      </div>
    </div>
  )
}
