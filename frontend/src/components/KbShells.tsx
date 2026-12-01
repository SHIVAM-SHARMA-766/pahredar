import { Activity, BadgeCheck, ClipboardCheck, FlaskConical, House, Layers, ListOrdered, ListTree, Network, ShieldCheck, ShieldPlus, Smartphone, Swords } from 'lucide-react'
import type { ReactNode } from 'react'
import { useLocation } from 'react-router'
import { MitreShell } from './AttackKit'
import type { Crumb } from './AttackKit'

// Section frames for the CWE, CAPEC, D3FEND and CAR explorers, on the shared
// MITRE banner.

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

export function D3fendShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  return (
    <MitreShell
      framework="d3fend"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://d3fend.mitre.org/'}
      nav={[
        { to: '/d3fend', label: 'Overview', icon: House, active: pathname === '/d3fend' },
        { to: '/d3fend/techniques', label: 'Countermeasures', icon: ShieldCheck, active: pathname.startsWith('/d3fend/') },
      ]}
      root={{ label: 'MITRE D3FEND', to: '/d3fend' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function CarShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  return (
    <MitreShell
      framework="car"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://car.mitre.org/'}
      nav={[
        { to: '/car', label: 'Overview', icon: House, active: pathname === '/car' },
        { to: '/car/analytics', label: 'Analytics', icon: Activity, active: pathname.startsWith('/car/') },
      ]}
      root={{ label: 'MITRE CAR', to: '/car' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function OwaspShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  const on = (p: string) => pathname === p || pathname.startsWith(p + '/')
  const inTop10 = on('/owasp/top10') || /^\/owasp\/[^/]+\/[^/]+$/.test(pathname)
  return (
    <MitreShell
      brand="owasp"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://owasp.org/'}
      nav={[
        { to: '/owasp', label: 'Overview', icon: House, active: pathname === '/owasp' },
        { to: '/owasp/top10', label: 'Top 10', icon: ListOrdered, active: inTop10 },
        { to: '/owasp/asvs', label: 'ASVS', icon: ClipboardCheck, active: on('/owasp/asvs') },
        { to: '/owasp/masvs', label: 'MASVS', icon: Smartphone, active: on('/owasp/masvs') },
        { to: '/owasp/wstg', label: 'WSTG', icon: FlaskConical, active: on('/owasp/wstg') },
      ]}
      root={{ label: 'OWASP', to: '/owasp' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function StandardsShell({ title, subtitle, url, crumbs, children, brand = 'nist', brandName }: ShellProps & { brand?: 'nist' | 'opencre'; brandName?: string }) {
  const { pathname } = useLocation()
  const on = (p: string) => pathname === p || pathname.startsWith(p + '/')
  return (
    <MitreShell
      brand={brand}
      brandName={brandName}
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://csrc.nist.gov/'}
      nav={[
        { to: '/compliance', label: 'Overview', icon: House, active: pathname === '/compliance' },
        { to: '/compliance/frameworks', label: 'Frameworks', icon: Layers, active: on('/compliance/frameworks') && !on('/compliance/frameworks/nist-800-53') },
        { to: '/compliance/frameworks/nist-800-53', label: 'NIST 800-53', icon: ShieldPlus, active: on('/compliance/frameworks/nist-800-53') },
        { to: '/compliance/csf', label: 'CSF 2.0', icon: BadgeCheck, active: on('/compliance/csf') },
        { to: '/compliance/opencre', label: 'OpenCRE', icon: Network, active: on('/compliance/opencre') },
      ]}
      root={{ label: 'Standards', to: '/compliance' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}
