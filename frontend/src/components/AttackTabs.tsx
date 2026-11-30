import { Grid3x3, Factory, Smartphone, Users, Package, Shield, Megaphone, Database } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { Link, useLocation } from 'react-router'

const TABS: { to: string; label: string; icon: LucideIcon }[] = [
  { to: '/attack', label: 'Enterprise', icon: Grid3x3 },
  { to: '/attack/ics', label: 'ICS', icon: Factory },
  { to: '/attack/mobile', label: 'Mobile', icon: Smartphone },
  { to: '/attack/groups', label: 'Groups', icon: Users },
  { to: '/attack/software', label: 'Software', icon: Package },
  { to: '/attack/mitigations', label: 'Mitigations', icon: Shield },
  { to: '/attack/campaigns', label: 'Campaigns', icon: Megaphone },
  { to: '/attack/datasources', label: 'Data Sources', icon: Database },
]

export function AttackTabs() {
  const loc = useLocation()
  return (
    <div className="flex flex-wrap gap-1.5 border-b border-zinc-800 pb-3">
      {TABS.map((t) => {
        const active = t.to === '/attack' ? loc.pathname === '/attack' : loc.pathname.startsWith(t.to)
        const Icon = t.icon
        return (
          <Link
            key={t.to}
            to={t.to}
            className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm transition-colors ${active ? 'bg-cyan-500/10 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200'}`}
          >
            <Icon className="h-3.5 w-3.5" />
            {t.label}
          </Link>
        )
      })}
    </div>
  )
}
