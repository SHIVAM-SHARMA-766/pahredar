import { useState } from 'react'
import { Link } from 'react-router'
import { explorerLink } from '../lib/query'
import { Card, PageHeader, Tag } from '../components/ui'

// OwaspPage is a Module 5 knowledge-base explorer: the OWASP Top 10 (web, 2021)
// and OWASP API Security Top 10 (2023), each category explained with prevention
// guidance and its mapped CWEs deep-linked into the CVE explorer. This is stable
// reference content (not live data), so it is curated client-side.

interface Risk {
  id: string
  name: string
  summary: string
  prevent: string[]
  cwes: number[]
}

const WEB_2021: Risk[] = [
  { id: 'A01:2021', name: 'Broken Access Control', summary: 'Users can act outside their intended permissions — accessing other users’ data, elevating privilege, or bypassing authorization checks.', prevent: ['Deny by default; enforce access control server-side', 'Centralise authorization checks and reuse them', 'Log access-control failures and alert on repeats'], cwes: [22, 284, 352, 639, 862] },
  { id: 'A02:2021', name: 'Cryptographic Failures', summary: 'Sensitive data exposed through missing or weak cryptography — plaintext transport, weak algorithms, poor key management.', prevent: ['Encrypt data in transit (TLS) and at rest', 'Use strong, current algorithms; drop MD5/SHA-1/DES', 'Never hard-code keys; use a secret manager'], cwes: [259, 327, 331, 798] },
  { id: 'A03:2021', name: 'Injection', summary: 'Untrusted input is interpreted as a command or query — SQL, NoSQL, OS command, LDAP, or cross-site scripting.', prevent: ['Use parameterised queries / prepared statements', 'Validate and encode output for the target context', 'Use an ORM and allow-list input where possible'], cwes: [79, 89, 77, 94, 917] },
  { id: 'A04:2021', name: 'Insecure Design', summary: 'Flaws rooted in missing or ineffective security design — not an implementation bug but a design that lacks necessary controls.', prevent: ['Threat-model early; use secure design patterns', 'Write abuse/misuse cases alongside user stories', 'Segregate tiers and enforce business-logic limits'], cwes: [209, 256, 501, 522] },
  { id: 'A05:2021', name: 'Security Misconfiguration', summary: 'Insecure defaults, incomplete configs, verbose errors, open cloud storage, or unnecessary features enabled.', prevent: ['Harden and template environments repeatably', 'Remove unused features, accounts and defaults', 'Disable directory listing and verbose error output'], cwes: [16, 611, 776, 1021] },
  { id: 'A06:2021', name: 'Vulnerable and Outdated Components', summary: 'Using components with known vulnerabilities, or failing to track versions and patch them.', prevent: ['Inventory dependencies (SBOM) and scan vs OSV', 'Remove unused dependencies and features', 'Patch promptly; subscribe to security advisories'], cwes: [1104, 1035, 937] },
  { id: 'A07:2021', name: 'Identification & Authentication Failures', summary: 'Weaknesses in confirming identity — credential stuffing, weak passwords, broken session management.', prevent: ['Enforce MFA and block weak/breached passwords', 'Rotate and invalidate sessions correctly', 'Rate-limit and alert on auth failures'], cwes: [287, 384, 307, 613] },
  { id: 'A08:2021', name: 'Software & Data Integrity Failures', summary: 'Code and infrastructure that does not protect against integrity violations — insecure deserialization, unsigned updates, untrusted CI/CD.', prevent: ['Verify signatures on updates and artifacts', 'Avoid untrusted deserialization', 'Secure the CI/CD pipeline and review dependencies'], cwes: [502, 829, 494, 345] },
  { id: 'A09:2021', name: 'Security Logging & Monitoring Failures', summary: 'Insufficient logging, detection, monitoring and response lets breaches go unnoticed.', prevent: ['Log auth, access-control and server-side failures', 'Ship logs centrally with integrity and retention', 'Alert and have an incident-response plan'], cwes: [117, 223, 532, 778] },
  { id: 'A10:2021', name: 'Server-Side Request Forgery (SSRF)', summary: 'The server fetches a remote resource from a user-supplied URL without validating it — reaching internal services or cloud metadata.', prevent: ['Allow-list destinations; block internal ranges', 'Disable unused URL schemes and redirects', 'Enforce network segmentation and egress rules'], cwes: [918] },
]

const API_2023: Risk[] = [
  { id: 'API1:2023', name: 'Broken Object Level Authorization (BOLA)', summary: 'An endpoint exposes an object id but does not verify the caller may access that specific object.', prevent: ['Check per-object ownership on every request', 'Use random, unguessable object identifiers'], cwes: [639, 285] },
  { id: 'API2:2023', name: 'Broken Authentication', summary: 'Authentication mechanisms are implemented incorrectly, letting attackers assume identities.', prevent: ['Harden token issuance/validation; short lifetimes', 'MFA and credential-stuffing protection'], cwes: [287, 307] },
  { id: 'API3:2023', name: 'Broken Object Property Level Authorization', summary: 'Excessive data exposure or mass assignment — the API returns or accepts properties the caller should not.', prevent: ['Return only the fields the caller needs', 'Allow-list writable properties'], cwes: [213, 915] },
  { id: 'API4:2023', name: 'Unrestricted Resource Consumption', summary: 'Missing rate/size limits allow denial-of-service or runaway cost.', prevent: ['Enforce rate limits, timeouts and payload caps', 'Limit page sizes and expensive operations'], cwes: [770, 400] },
  { id: 'API5:2023', name: 'Broken Function Level Authorization', summary: 'Different roles/functions share endpoints without proper authorization separation.', prevent: ['Deny by default; enforce role checks per function', 'Separate admin routes and verify privilege'], cwes: [285, 862] },
  { id: 'API6:2023', name: 'Unrestricted Access to Sensitive Business Flows', summary: 'Business flows (purchase, signup) are exposed without protection against automated abuse.', prevent: ['Detect and throttle automated/bot access', 'Add device/behaviour-based protections'], cwes: [799, 837] },
  { id: 'API7:2023', name: 'Server-Side Request Forgery', summary: 'The API fetches a user-supplied URL without validation, reaching internal resources.', prevent: ['Allow-list hosts; block internal/metadata ranges', 'Disable redirects and unused schemes'], cwes: [918] },
  { id: 'API8:2023', name: 'Security Misconfiguration', summary: 'Missing hardening, permissive CORS, verbose errors or unnecessary features on the API surface.', prevent: ['Harden configs; restrict CORS and methods', 'Suppress stack traces; keep stacks patched'], cwes: [16, 942] },
  { id: 'API9:2023', name: 'Improper Inventory Management', summary: 'Undocumented, deprecated (shadow/zombie) API versions and hosts widen the attack surface.', prevent: ['Maintain an API inventory and retire old versions', 'Separate prod/non-prod and document endpoints'], cwes: [1059] },
  { id: 'API10:2023', name: 'Unsafe Consumption of APIs', summary: 'Trusting data from third-party APIs too much, applying weaker checks than to user input.', prevent: ['Validate and sanitise data from upstream APIs', 'Use TLS and verify the integrity of responses'], cwes: [20, 400] },
]

export function OwaspPage() {
  const [tab, setTab] = useState<'web' | 'api'>('web')
  const risks = tab === 'web' ? WEB_2021 : API_2023
  return (
    <div className="space-y-6">
      <PageHeader
        title="OWASP Top 10"
        subtitle="The most critical web-application and API security risks, with prevention guidance and the CWE weaknesses each maps to — click a CWE to see matching CVEs. Reference content from OWASP; these are risk categories, not findings against any system."
      />
      <div className="flex gap-1">
        <TabBtn active={tab === 'web'} onClick={() => setTab('web')}>Web — Top 10 (2021)</TabBtn>
        <TabBtn active={tab === 'api'} onClick={() => setTab('api')}>API Security — Top 10 (2023)</TabBtn>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        {risks.map((r, i) => (
          <Card key={r.id} title={<span className="flex items-center gap-2"><span className="font-mono text-xs text-zinc-500">{tab === 'web' ? `#${i + 1}` : r.id.split(':')[0]}</span><span>{r.name}</span></span>}>
            <p className="mb-3 text-sm text-zinc-400">{r.summary}</p>
            <div className="mb-3">
              <div className="mb-1 text-[11px] tracking-wider text-zinc-500 uppercase">Prevention</div>
              <ul className="space-y-0.5 text-sm text-zinc-300">
                {r.prevent.map((p) => <li key={p} className="flex gap-2"><span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-cyan-400" />{p}</li>)}
              </ul>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] tracking-wider text-zinc-500 uppercase">CWEs</span>
              {r.cwes.map((c) => (
                <Link key={c} to={explorerLink(`cwe:CWE-${c}`)} title={`See CVEs classified CWE-${c}`} className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-xs text-cyan-300 hover:bg-zinc-700">CWE-{c}</Link>
              ))}
            </div>
          </Card>
        ))}
      </div>
      <p className="text-xs text-zinc-600">Source: OWASP Top 10 (2021) and OWASP API Security Top 10 (2023), owasp.org. <Tag tone="zinc">reference</Tag></p>
    </div>
  )
}

function TabBtn({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button onClick={onClick} className={`rounded-lg px-3 py-1.5 text-sm ${active ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>{children}</button>
  )
}
