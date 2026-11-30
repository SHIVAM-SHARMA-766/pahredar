import { House, ListTree, Swords } from 'lucide-react'
import type { ReactNode } from 'react'
import { useLocation } from 'react-router'
import { MitreShell } from './AttackKit'
import type { Crumb } from './AttackKit'

// Section frames for the CWE and CAPEC explorers, on the shared MITRE banner.

type ShellProps = { title: ReactNode; subtitle?: ReactNode; url?: string; crumbs?: Crumb[]; children: ReactNode }

export function CweShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  const onList = pathname.startsWith('/cwe/') // the list and every detail page
  return (
    <MitreShell
      framework="cwe"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://cwe.mitre.org/'}
      nav={[
        { to: '/cwe', label: 'Overview', icon: House, active: pathname === '/cwe' },
        { to: '/cwe/weaknesses', label: 'Weaknesses', icon: ListTree, active: onList },
      ]}
      root={{ label: 'MITRE CWE', to: '/cwe' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function CapecShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  return (
    <MitreShell
      framework="capec"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://capec.mitre.org/'}
      nav={[
        { to: '/capec', label: 'Overview', icon: House, active: pathname === '/capec' },
        { to: '/capec/patterns', label: 'Attack Patterns', icon: Swords, active: pathname.startsWith('/capec/') },
      ]}
      root={{ label: 'MITRE CAPEC', to: '/capec' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}
