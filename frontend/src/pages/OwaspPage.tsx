import { useState } from 'react'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { Link } from 'react-router'
import { explorerLink } from '../lib/query'
import { Card, PageHeader, Tag } from '../components/ui'

// OwaspPage is a Module 5 knowledge-base explorer: the OWASP Top 10 (web, 2021)
// and OWASP API Security Top 10 (2023). Each risk expands to a full explanation
// — what it is, a concrete attack example, the impact, how to prevent it, and
// the mapped CWEs deep-linked into the CVE explorer. Curated reference content.

interface Risk {
  id: string
  name: string
  summary: string
  detail: string
  example: string
  impact: string
  prevent: string[]
  cwes: number[]
}

const WEB_2021: Risk[] = [
  { id: 'A01:2021', name: 'Broken Access Control', summary: 'Users can act outside their intended permissions.', detail: 'Access control enforces that users can only act within their granted permissions. Failures let attackers access other users’ accounts, view sensitive files, modify data, or change access rights — the most common serious web weakness.', example: 'Changing the id in /account?id=123 to another user’s id and seeing their data (an insecure direct object reference / IDOR), or reaching /admin without being an admin.', impact: 'Unauthorized disclosure, modification or destruction of data, and privilege escalation up to full account/admin takeover.', prevent: ['Deny by default; enforce access control server-side on every request', 'Check per-object ownership, not just authentication', 'Centralise authorization logic and reuse it', 'Log access-control failures and alert on repeats'], cwes: [22, 284, 352, 639, 862] },
  { id: 'A02:2021', name: 'Cryptographic Failures', summary: 'Sensitive data exposed through missing or weak cryptography.', detail: 'Previously “Sensitive Data Exposure”. Covers failures to protect data in transit and at rest — no encryption, weak/old algorithms, bad key management, or weak password hashing — leading to exposure of passwords, payment data or personal information.', example: 'A login form posted over plain HTTP, or passwords stored with unsalted MD5, letting an attacker who dumps the database crack them instantly.', impact: 'Theft of credentials, payment and personal data; regulatory breaches (GDPR/PCI).', prevent: ['Encrypt data in transit (TLS) and at rest', 'Use strong, current algorithms; drop MD5/SHA-1/DES', 'Hash passwords with bcrypt/scrypt/Argon2 + salt', 'Never hard-code keys; use a secret manager'], cwes: [259, 327, 331, 798] },
  { id: 'A03:2021', name: 'Injection', summary: 'Untrusted input is interpreted as a command or query.', detail: 'User-supplied data is sent to an interpreter as part of a command or query without separation — SQL, NoSQL, OS command, LDAP, or cross-site scripting (now folded in here). The interpreter executes attacker-controlled instructions.', example: 'Entering `\' OR \'1\'=\'1` into a login field so the SQL query returns every row, or posting `<script>…</script>` that runs in another user’s browser (XSS).', impact: 'Data theft or loss, authentication bypass, remote code execution, session hijacking.', prevent: ['Use parameterised queries / prepared statements', 'Validate input and encode output for its target context', 'Use an ORM and allow-list input where possible'], cwes: [79, 89, 77, 94, 917] },
  { id: 'A04:2021', name: 'Insecure Design', summary: 'Flaws rooted in missing or ineffective security design.', detail: 'A new 2021 category: weaknesses that come from the design itself, not the implementation. No amount of perfect coding fixes a design that never included the necessary security control or threat model.', example: 'A “security question” password-recovery flow that any attacker can answer from public information, or no limit on how many times a coupon can be redeemed.', impact: 'Business-logic abuse that functions “as designed” but was never safe.', prevent: ['Threat-model early; use secure design patterns', 'Write abuse/misuse cases alongside user stories', 'Enforce business-logic and rate limits by design'], cwes: [209, 256, 501, 522] },
  { id: 'A05:2021', name: 'Security Misconfiguration', summary: 'Insecure defaults, incomplete configs, verbose errors, open storage.', detail: 'The application, server, framework or cloud is not hardened: default accounts left on, unnecessary features enabled, open cloud buckets, verbose error messages, or missing security headers.', example: 'A cloud storage bucket left public, default admin:admin credentials on an appliance, or a stack trace that reveals internal paths and versions.', impact: 'Exposure of data and internals; a foothold for deeper compromise.', prevent: ['Harden and template environments repeatably', 'Remove unused features, accounts and defaults', 'Disable directory listing and verbose errors', 'Review cloud storage/permissions'], cwes: [16, 611, 776, 1021] },
  { id: 'A06:2021', name: 'Vulnerable and Outdated Components', summary: 'Using components with known vulnerabilities.', detail: 'Running libraries, frameworks or runtimes with known CVEs, or not knowing the versions you run. Attackers scan for these and use public exploits — this is where a dependency scanner (and Pahredar’s SBOM/OSV analysis) pays off.', example: 'Shipping Log4j 2.14 (Log4Shell) or an old jQuery with a known XSS, then being hit by an automated exploit.', impact: 'From data exposure to full remote code execution, depending on the component.', prevent: ['Inventory dependencies (SBOM) and scan vs OSV', 'Remove unused dependencies and features', 'Patch promptly; subscribe to advisories'], cwes: [1104, 1035, 937] },
  { id: 'A07:2021', name: 'Identification & Authentication Failures', summary: 'Weaknesses in confirming who the user is.', detail: 'Previously “Broken Authentication”. Covers credential stuffing, brute force, weak/default passwords, exposed session ids and broken session lifecycle — anything that lets an attacker become another user.', example: 'No lockout on login lets an attacker try millions of leaked password pairs (credential stuffing); or a session id that never expires and travels in the URL.', impact: 'Account takeover, identity theft, and with admin accounts, full compromise.', prevent: ['Enforce MFA and block weak/breached passwords', 'Rotate and invalidate sessions correctly', 'Rate-limit and alert on auth failures'], cwes: [287, 384, 307, 613] },
  { id: 'A08:2021', name: 'Software & Data Integrity Failures', summary: 'Code/infrastructure that does not verify integrity.', detail: 'A new 2021 category: trusting code, updates or data without verifying integrity — insecure deserialization, auto-updates without signature checks, or a compromised CI/CD pipeline pulling untrusted dependencies.', example: 'An app that deserializes attacker-controlled objects (leading to RCE), or an update mechanism that installs an unsigned, tampered package.', impact: 'Remote code execution, supply-chain compromise.', prevent: ['Verify signatures on updates and artifacts', 'Avoid untrusted deserialization', 'Secure the CI/CD pipeline and review dependencies'], cwes: [502, 829, 494, 345] },
  { id: 'A09:2021', name: 'Security Logging & Monitoring Failures', summary: 'Breaches go unnoticed due to weak logging/monitoring.', detail: 'Without sufficient logging, detection and response, attackers operate undetected. Most breaches take months to detect; this category is about losing that visibility.', example: 'Failed logins, access-control denials and server errors are not logged, so a slow brute-force or data exfiltration raises no alert.', impact: 'Delayed detection turns a small incident into a major breach.', prevent: ['Log auth, access-control and server-side failures', 'Ship logs centrally with integrity and retention', 'Alert and keep an incident-response plan'], cwes: [117, 223, 532, 778] },
  { id: 'A10:2021', name: 'Server-Side Request Forgery (SSRF)', summary: 'The server fetches an attacker-supplied URL unsafely.', detail: 'The app fetches a remote resource from a user-supplied URL without validating it, so an attacker makes the server request internal services or cloud metadata it should never reach.', example: 'An “import from URL” feature pointed at http://169.254.169.254/… to steal cloud credentials from the instance metadata endpoint.', impact: 'Access to internal services, cloud credential theft, internal network scanning.', prevent: ['Allow-list destinations; block internal/metadata ranges', 'Disable unused URL schemes and redirects', 'Enforce network segmentation and egress rules'], cwes: [918] },
]

const API_2023: Risk[] = [
  { id: 'API1:2023', name: 'Broken Object Level Authorization (BOLA)', summary: 'Object id exposed without checking the caller may access it.', detail: 'The API endpoint receives an object id and returns the object without verifying the caller owns it — the API equivalent of IDOR, and the most common API flaw.', example: 'GET /api/orders/1337 returns another customer’s order because the server only checks you are logged in, not that the order is yours.', impact: 'Mass disclosure or modification of other users’ data by iterating ids.', prevent: ['Check per-object ownership on every request', 'Use random, unguessable object identifiers'], cwes: [639, 285] },
  { id: 'API2:2023', name: 'Broken Authentication', summary: 'Auth mechanisms implemented incorrectly.', detail: 'Weak token issuance/validation, missing rate limits on login, or accepting weak credentials let attackers assume identities against the API.', example: 'A JWT accepted with alg:none, or no throttling on /login enabling credential stuffing.', impact: 'Account and API-key takeover.', prevent: ['Harden token issuance/validation; short lifetimes', 'MFA and credential-stuffing protection'], cwes: [287, 307] },
  { id: 'API3:2023', name: 'Broken Object Property Level Authorization', summary: 'Excessive data exposure or mass assignment.', detail: 'The API returns more object properties than the caller should see, or accepts and binds properties the caller should not set (mass assignment).', example: 'A profile-update call accepts "role":"admin" and the server blindly saves it; or the user object returns a password hash.', impact: 'Privilege escalation and data leakage.', prevent: ['Return only the fields the caller needs', 'Allow-list writable properties'], cwes: [213, 915] },
  { id: 'API4:2023', name: 'Unrestricted Resource Consumption', summary: 'Missing rate/size limits enable DoS or cost blow-ups.', detail: 'No limits on request rate, payload size, or expensive operations lets an attacker exhaust CPU, memory, bandwidth or third-party API budget.', example: 'A GraphQL query with deeply nested fields, or a bulk endpoint called in a tight loop, overwhelming the backend.', impact: 'Denial of service and runaway cloud/third-party costs.', prevent: ['Enforce rate limits, timeouts and payload caps', 'Limit page sizes and expensive operations'], cwes: [770, 400] },
  { id: 'API5:2023', name: 'Broken Function Level Authorization', summary: 'Roles/functions share endpoints without proper separation.', detail: 'Administrative or privileged functions are reachable by regular users because authorization is not enforced per function/role.', example: 'A normal user calls DELETE /api/users/42 — an admin-only action that the API never gates by role.', impact: 'Privilege escalation and unauthorized administrative actions.', prevent: ['Deny by default; enforce role checks per function', 'Separate admin routes and verify privilege'], cwes: [285, 862] },
  { id: 'API6:2023', name: 'Unrestricted Access to Sensitive Business Flows', summary: 'Business flows exposed to automated abuse.', detail: 'A flow (buy, sign-up, comment) is exposed without protection against automation, letting attackers abuse it at scale even though each request is “valid”.', example: 'Bots buying all concert tickets in seconds to resell, or mass-creating fake accounts.', impact: 'Business harm, inventory hoarding, spam and fraud.', prevent: ['Detect and throttle automated/bot access', 'Add device/behaviour-based protections'], cwes: [799, 837] },
  { id: 'API7:2023', name: 'Server-Side Request Forgery', summary: 'The API fetches a user-supplied URL unsafely.', detail: 'As with web SSRF, the API fetches a client-supplied URL without validation, reaching internal services or cloud metadata.', example: 'A webhook-registration endpoint pointed at an internal admin service or the cloud metadata IP.', impact: 'Internal access and cloud credential theft.', prevent: ['Allow-list hosts; block internal/metadata ranges', 'Disable redirects and unused schemes'], cwes: [918] },
  { id: 'API8:2023', name: 'Security Misconfiguration', summary: 'Missing hardening, permissive CORS, verbose errors.', detail: 'The API or its platform is not hardened: permissive CORS, unnecessary HTTP methods, missing security headers, or verbose error output.', example: 'Access-Control-Allow-Origin: * on an authenticated API, letting any site make credentialed calls.', impact: 'Data exposure and cross-origin attacks.', prevent: ['Harden configs; restrict CORS and methods', 'Suppress stack traces; keep stacks patched'], cwes: [16, 942] },
  { id: 'API9:2023', name: 'Improper Inventory Management', summary: 'Undocumented, deprecated shadow/zombie APIs.', detail: 'Old API versions, debug/staging hosts and undocumented endpoints stay exposed and unpatched, widening the attack surface — you can’t secure what you don’t know exists.', example: 'An old /v1 API, retired from the docs but still live and lacking the fixes added in /v2.', impact: 'Attackers target the forgotten, unpatched surface.', prevent: ['Maintain an API inventory and retire old versions', 'Separate prod/non-prod and document endpoints'], cwes: [1059] },
  { id: 'API10:2023', name: 'Unsafe Consumption of APIs', summary: 'Trusting third-party API data too much.', detail: 'Developers trust data from integrated third-party APIs more than user input, applying weaker validation — so a compromised or malicious upstream can inject bad data.', example: 'Blindly storing/rendering a partner API’s response that contains a malicious payload.', impact: 'Injection and data-integrity issues propagated from upstream.', prevent: ['Validate and sanitise data from upstream APIs', 'Use TLS and verify response integrity'], cwes: [20, 400] },
]

export function OwaspPage() {
  const [tab, setTab] = useState<'web' | 'api'>('web')
  const [open, setOpen] = useState<string | null>('A01:2021')
  const risks = tab === 'web' ? WEB_2021 : API_2023
  return (
    <div className="space-y-6">
      <PageHeader
        title="OWASP Top 10"
        subtitle="The most critical web-application and API security risks. Expand a risk for what it is, a concrete attack example, its impact, how to prevent it, and the CWE weaknesses it maps to (click a CWE to see matching CVEs). These are risk categories, not findings against any system."
      />
      <div className="flex gap-1">
        <TabBtn active={tab === 'web'} onClick={() => { setTab('web'); setOpen('A01:2021') }}>Web — Top 10 (2021)</TabBtn>
        <TabBtn active={tab === 'api'} onClick={() => { setTab('api'); setOpen('API1:2023') }}>API Security — Top 10 (2023)</TabBtn>
      </div>
      <div className="space-y-3">
        {risks.map((r, i) => (
          <Card key={r.id} className="!p-0">
            <button onClick={() => setOpen(open === r.id ? null : r.id)} className="flex w-full items-start gap-3 p-4 text-left">
              {open === r.id ? <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-zinc-500" /> : <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-zinc-500" />}
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-zinc-500">{tab === 'web' ? `#${i + 1}` : r.id.split(':')[0]}</span>
                  <span className="text-sm font-semibold text-zinc-100">{r.name}</span>
                </div>
                <p className="mt-0.5 text-sm text-zinc-400">{r.summary}</p>
              </div>
            </button>
            {open === r.id && (
              <div className="space-y-4 border-t border-zinc-800 p-4 pt-4 text-sm">
                <p className="text-zinc-300">{r.detail}</p>
                <Block label="Example attack" tone="text-rose-300/80"><p className="text-zinc-300">{r.example}</p></Block>
                <Block label="Impact" tone="text-amber-300/80"><p className="text-zinc-300">{r.impact}</p></Block>
                <Block label="How to prevent" tone="text-emerald-300/80">
                  <ul className="space-y-1 text-zinc-300">
                    {r.prevent.map((p) => <li key={p} className="flex gap-2"><span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-emerald-400" />{p}</li>)}
                  </ul>
                </Block>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] tracking-wider text-zinc-500 uppercase">Maps to</span>
                  {r.cwes.map((c) => (
                    <Link key={c} to={explorerLink(`cwe:CWE-${c}`)} title={`See CVEs classified CWE-${c}`} className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-xs text-cyan-300 hover:bg-zinc-700">CWE-{c}</Link>
                  ))}
                </div>
              </div>
            )}
          </Card>
        ))}
      </div>
      <p className="text-xs text-zinc-600">Source: OWASP Top 10 (2021) and OWASP API Security Top 10 (2023), owasp.org. <Tag tone="zinc">reference</Tag></p>
    </div>
  )
}

function Block({ label, tone, children }: { label: string; tone: string; children: React.ReactNode }) {
  return (
    <div>
      <div className={`mb-1 text-[11px] font-semibold tracking-wider uppercase ${tone}`}>{label}</div>
      {children}
    </div>
  )
}

function TabBtn({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button onClick={onClick} className={`rounded-lg px-3 py-1.5 text-sm ${active ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>{children}</button>
  )
}
