import { Building2, Check } from 'lucide-react'
import type { ReactNode } from 'react'
import type { ClientOverview } from '../api/types'
import type { Tone } from '../lib/attack'
import { MitreShell } from './AttackKit'
import type { Crumb, NavItem } from './AttackKit'

// Shared pieces of the client workflow pages.

export const CLIENT_STATUS: Record<string, { label: string; tone: Tone }> = {
  onboarding: { label: 'Onboarding', tone: 'sky' },
  active: { label: 'Active', tone: 'emerald' },
  paused: { label: 'Paused', tone: 'amber' },
  offboarded: { label: 'Offboarded', tone: 'zinc' },
}

// Where each onboarding step is worked on, as a client page tab.
export const STEP_TAB: Record<string, string> = {
  details: 'details', accounts: 'accounts', assets: 'inventory', map: 'inventory', access: 'people', monitoring: 'monitoring', review: 'inventory',
}

export function ClientShell({ title, subtitle, nav, crumbs, children }: { title: ReactNode; subtitle?: ReactNode; nav?: NavItem[]; crumbs?: Crumb[]; children: ReactNode }) {
  return (
    <MitreShell
      brand="command"
      art="shield"
      mark={<span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-cyan-500/10 ring-1 ring-cyan-500/30 sm:h-16 sm:w-16"><Building2 className="h-8 w-8 text-cyan-400" /></span>}
      title={title}
      subtitle={subtitle}
      nav={nav}
      root={{ label: 'Clients', to: '/clients' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

// StepTrack: the seven onboarding steps as a connected row of dots.
export function StepTrack({ steps, compact }: { steps: ClientOverview['steps']; compact?: boolean }) {
  return (
    <ol className="flex items-center">
      {steps.map((s, i) => (
        <li key={s.key} className="flex flex-1 items-center last:flex-none" title={`${s.title}: ${s.done ? 'done' : 'to do'} — ${s.detail}`}>
          <span className={`flex shrink-0 items-center justify-center rounded-full ring-1 ${compact ? 'h-4 w-4' : 'h-6 w-6'} ${s.done ? 'bg-emerald-500/20 ring-emerald-400/50' : 'bg-zinc-900 ring-zinc-700'}`}>
            {s.done ? <Check className={`${compact ? 'h-2.5 w-2.5' : 'h-3.5 w-3.5'} text-emerald-300`} /> : <span className={`text-zinc-500 ${compact ? 'text-[8px]' : 'text-[10px]'}`}>{i + 1}</span>}
          </span>
          {i < steps.length - 1 && <span className={`mx-0.5 h-px flex-1 ${s.done && steps[i + 1].done ? 'bg-emerald-500/50' : 'bg-zinc-800'}`} />}
        </li>
      ))}
    </ol>
  )
}
