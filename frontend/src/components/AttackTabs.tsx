import { Link, useLocation } from 'react-router'
import { ATTACK_TABS } from '../lib/attack'

// AttackTabs is the sub-navigation shared across the ATT&CK knowledge-base pages.
export function AttackTabs() {
  const loc = useLocation()
  return (
    <div className="flex flex-wrap gap-1 border-b border-zinc-800 pb-2">
      {ATTACK_TABS.map((t) => {
        const active = t.to === '/attack' ? loc.pathname === '/attack' : loc.pathname.startsWith(t.to)
        return (
          <Link key={t.to} to={t.to} className={`rounded-lg px-3 py-1.5 text-sm ${active ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>
            {t.label}
          </Link>
        )
      })}
    </div>
  )
}
