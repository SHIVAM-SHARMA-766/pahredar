import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, ArrowRight, BellRing, Check, Circle, Cloud, FileText, LayoutDashboard, Loader2, Pencil, Plus, Radar, Users } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { api } from '../api/client'
import type { Account, Asset, ClientOverview, ClientProfile } from '../api/types'
import { Empty, ErrorPanel, IconTile, Loading, Panel, SectionTabs, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { CLIENT_STATUS, ClientShell, STEP_TAB, StepTrack } from '../components/ClientKit'
import { AddAccountDialog, AddAssetDialog, Field, INPUT, Pill } from '../components/InventoryKit'
import { TONE } from '../lib/attack'
import { useAuth } from '../lib/auth'
import { fmtDateTime, relativeTime } from '../lib/format'
import { ACCOUNT_KIND, kindMeta, LAYERS, providerMeta } from '../lib/inventory'
import { useOrigin } from '../lib/origin'

// A client's home: the onboarding workflow as a checklist that points at
// the tab where each step is done, and the tabs themselves — accounts,
// inventory, people and access, monitoring, activity and the engagement
// details.

const TABS: SectionTab[] = [
  { key: 'overview', label: 'Overview', icon: LayoutDashboard },
  { key: 'accounts', label: 'Accounts & assets', icon: Cloud },
  { key: 'people', label: 'People & access', icon: Users },
  { key: 'monitoring', label: 'Monitoring', icon: Radar },
  { key: 'activity', label: 'Activity', icon: Activity },
  { key: 'details', label: 'Details', icon: Pencil },
]

export function ClientDetailPage() {
  const { slug = '' } = useParams()
  const clients = useQuery({ queryKey: ['clients'], queryFn: api.clients })
  const client = clients.data?.items.find((c) => c.slug === slug)
  const ov = useQuery({ queryKey: ['client-overview', client?.id], queryFn: () => api.clientOverview(client!.id), enabled: !!client })
  useOrigin(client?.name)
  const [tab, setTab] = useTab(TABS)

  if (clients.isPending || (client && ov.isPending)) return <ClientShell title="Client"><Loading /></ClientShell>
  if (clients.isError) return <ClientShell title="Client"><ErrorPanel error={clients.error} /></ClientShell>
  if (!client) return <ClientShell title="Client"><Empty>No client “{slug}”, or you do not have access to it.</Empty></ClientShell>
  if (ov.isError) return <ClientShell title={client.name}><ErrorPanel error={ov.error} /></ClientShell>
  const o = ov.data!
  const st = CLIENT_STATUS[client.status] ?? CLIENT_STATUS.onboarding
  const tabs = TABS.map((t) => ({ ...t, count: t.key === 'accounts' ? o.counts.assets : t.key === 'people' ? o.users.length : undefined }))

  return (
    <ClientShell title={<span className="flex flex-wrap items-center gap-2.5">{client.name}<Pill tone={st.tone}>{st.label}</Pill></span>} subtitle={client.engagement || client.notes} crumbs={[{ label: client.name }]}>
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5">
        <div className="mb-3 flex flex-wrap items-baseline gap-3">
          <h2 className="text-[15px] font-semibold text-zinc-100">Onboarding</h2>
          <span className="text-sm text-zinc-400 tabular-nums">{o.done} of {o.steps.length} steps done</span>
          {client.started_on && <span className="ml-auto text-xs text-zinc-500">started {client.started_on}</span>}
        </div>
        <StepTrack steps={o.steps} />
        <div className="mt-1.5 hidden grid-cols-7 gap-1 text-center text-[10px] text-zinc-500 md:grid">{o.steps.map((s) => <span key={s.key} className={s.done ? 'text-emerald-300/80' : ''}>{s.title}</span>)}</div>
      </section>

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && <Overview o={o} go={setTab} />}
      {tab === 'accounts' && <Accounts o={o} />}
      {tab === 'people' && <People o={o} />}
      {tab === 'monitoring' && <Monitoring o={o} />}
      {tab === 'activity' && <ActivityList o={o} />}
      {tab === 'details' && <Details o={o} />}
    </ClientShell>
  )
}

function useRefresh(id: number) {
  const qc = useQueryClient()
  return () => { qc.invalidateQueries({ queryKey: ['client-overview', id] }); qc.invalidateQueries({ queryKey: ['clients'] }) }
}

// --- overview: the checklist --------------------------------------------------

function Overview({ o, go }: { o: ClientOverview; go: (t: string) => void }) {
  const n = o.counts
  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
      <Panel title="Workflow" icon={Check} flush>
        <ol className="divide-y divide-zinc-800/60">
          {o.steps.map((s, i) => (
            <li key={s.key} className="flex items-start gap-4 px-5 py-3.5">
              <span className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full ring-1 ${s.done ? 'bg-emerald-500/15 ring-emerald-400/40' : 'bg-zinc-900 ring-zinc-700'}`}>
                {s.done ? <Check className="h-4 w-4 text-emerald-300" /> : <span className="text-xs text-zinc-400">{i + 1}</span>}
              </span>
              <div className="min-w-0 flex-1">
                <div className={`text-sm font-medium ${s.done ? 'text-zinc-300' : 'text-white'}`}>{s.title}</div>
                <p className="mt-0.5 text-xs text-zinc-500">{s.detail}</p>
              </div>
              <button onClick={() => go(STEP_TAB[s.key] ?? 'overview')} className={`inline-flex shrink-0 items-center gap-1 rounded-md px-2.5 py-1 text-xs ${s.done ? 'text-zinc-500 hover:text-zinc-200' : 'bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25'}`}>{s.done ? 'Open' : 'Do this'}<ArrowRight className="h-3 w-3" /></button>
            </li>
          ))}
        </ol>
      </Panel>
      <div className="space-y-3">
        {([
          ['Accounts', n.accounts, 'cyan', 'accounts'],
          ['Assets', n.assets, 'violet', 'accounts'],
          ['SBOM coverage', `${n.sbom_covered} of ${n.sbom_targets}`, n.sbom_covered === n.sbom_targets && n.sbom_targets ? 'emerald' : 'amber', 'accounts'],
          ['Scanned endpoints', `${n.scanned} of ${n.scannable}`, n.scanned === n.scannable && n.scannable ? 'emerald' : 'amber', 'monitoring'],
          ['Matched CVEs', n.kevs ? `${n.matched_cves} (${n.kevs} KEV)` : n.matched_cves, n.kevs ? 'red' : n.matched_cves ? 'amber' : 'zinc', 'monitoring'],
          ['Open incidents', n.open_incidents, n.open_incidents ? 'red' : 'zinc', 'monitoring'],
          ['Assets to review', n.review_due, n.review_due ? 'amber' : 'zinc', 'accounts'],
        ] as [string, string | number, keyof typeof TONE, string][]).map(([l, v, tone, t]) => (
          <button key={l} onClick={() => go(t)} className="flex w-full items-center justify-between rounded-xl border border-zinc-800 bg-zinc-900/50 px-4 py-3 text-left hover:border-zinc-700">
            <span className="text-sm text-zinc-400">{l}</span>
            <span className={`text-lg font-semibold tabular-nums ${TONE[tone].text}`}>{v}</span>
          </button>
        ))}
      </div>
    </div>
  )
}

// --- accounts & assets ------------------------------------------------------------

// Accounts: the client's accounts as cards; each opens the account page with
// every asset in it. Assets not placed in an account get a card of their own.
export function Accounts({ o }: { o: ClientOverview }) {
  const { can } = useAuth()
  const refresh = useRefresh(o.client.id)
  const accounts = useQuery({ queryKey: ['accounts'], queryFn: api.accounts })
  const assets = useQuery({ queryKey: ['assets'], queryFn: api.assets })
  const clients = useQuery({ queryKey: ['clients'], queryFn: api.clients })
  const [dialog, setDialog] = useState<'' | 'account' | 'asset'>('')
  const list = (accounts.data?.items ?? []).filter((a) => a.client_id === o.client.id)
  const mine = (assets.data?.items ?? []).filter((a) => a.client_id === o.client.id)
  const loose = mine.filter((a) => !a.account_id)
  const n = o.counts
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <p className="mr-auto max-w-2xl text-sm text-zinc-400">Where this client’s assets live — cloud accounts, on-prem sites and SaaS such as the DNS host. Open an account to see everything recorded in it.</p>
        {can('operator') && <>
          <button onClick={() => setDialog('account')} className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm text-zinc-300 ring-1 ring-zinc-700 hover:text-white"><Plus className="h-4 w-4" />Account</button>
          <button onClick={() => setDialog('asset')} className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-3 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25"><Plus className="h-4 w-4" />Asset</button>
        </>}
      </div>
      {accounts.isPending || assets.isPending ? <Loading /> : list.length === 0 && loose.length === 0 ? <Empty>No accounts or assets yet. Add the client’s cloud accounts, on-prem sites and DNS host first.</Empty> : (
        <div className="grid gap-4 lg:grid-cols-2">
          {list.map((a) => <AccountCard key={a.id} slug={o.client.slug} to={`/clients/${o.client.slug}/accounts/${a.id}`} name={a.name} account={a} assets={mine.filter((x) => x.account_id === a.id)} />)}
          {loose.length > 0 && <AccountCard slug={o.client.slug} to={`/clients/${o.client.slug}/accounts/none`} name="Not in an account" assets={loose} />}
        </div>
      )}
      <div className="grid gap-3 sm:grid-cols-3">
        <Fact label="Relations mapped" value={n.relations} hint="Links such as app runs on VM, domain resolves to IP" />
        <Fact label="SBOM coverage" value={`${n.sbom_covered} / ${n.sbom_targets}`} hint="Active applications and servers with an SBOM" warn={n.sbom_covered < n.sbom_targets} />
        <Fact label="To review" value={n.review_due} hint="Not verified in the last 90 days — open each and mark verified" warn={n.review_due > 0} />
      </div>
      <p className="text-xs text-zinc-500">Bulk: <code className="text-zinc-400">pahredar inventory import file.json</code> loads accounts, assets, relations and SBOMs in one go.</p>
      {dialog === 'account' && clients.data && <AddAccountDialog clients={clients.data.items} defaultClient={o.client.id} onClose={() => { setDialog(''); refresh() }} />}
      {dialog === 'asset' && clients.data && <AddAssetDialog clients={clients.data.items} accounts={accounts.data?.items ?? []} defaultClient={o.client.id} onClose={() => { setDialog(''); refresh() }} />}
    </div>
  )
}

function AccountCard({ to, name, account, assets }: { slug: string; to: string; name: string; account?: Account; assets: Asset[] }) {
  const pm = account ? providerMeta(account.provider, account.kind) : null
  const byLayer = LAYERS.map((l) => ({ l, n: assets.filter((a) => kindMeta(a.kind).layer === l.key).length })).filter((x) => x.n)
  const targets = assets.filter((a) => (a.kind === 'application' || a.kind === 'compute') && a.status === 'active')
  const scannable = assets.filter((a) => ['domain', 'url', 'ip'].includes(a.kind) && a.status === 'active')
  const cves = assets.reduce((n, a) => n + a.cve_count, 0)
  return (
    <Link to={to} className="group flex flex-col rounded-xl border border-zinc-800 bg-zinc-900/40 transition-colors hover:border-zinc-700 hover:bg-zinc-900/70">
      <div className="flex items-start gap-3 p-4">
        <IconTile icon={pm?.icon ?? FileText} tone={!account ? 'zinc' : account.kind === 'saas' ? 'fuchsia' : account.kind === 'onprem' ? 'amber' : 'sky'} size="sm" />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2"><h3 className="text-sm font-semibold text-zinc-100 group-hover:text-white">{name}</h3>{account && <Pill tone="zinc">{ACCOUNT_KIND[account.kind]} · {pm!.label}</Pill>}</div>
          {account?.description && <p className="mt-1 line-clamp-2 text-xs text-zinc-500">{account.description}</p>}
          {account?.region && <p className="mt-0.5 text-[11px] text-zinc-600">{account.region}</p>}
        </div>
        <ArrowRight className="h-4 w-4 shrink-0 text-zinc-600 group-hover:text-white" />
      </div>
      <div className="flex flex-wrap gap-1.5 px-4 pb-3">
        {byLayer.map(({ l, n }) => <span key={l.key} className="rounded-md bg-zinc-800/80 px-2 py-0.5 text-[11px] text-zinc-300">{l.label} <span className="text-zinc-500">{n}</span></span>)}
      </div>
      <dl className="mt-auto grid grid-cols-4 gap-px border-t border-zinc-800/70 bg-zinc-800/60 text-center">
        {([['assets', assets.length, false], ['SBOM', `${targets.filter((a) => a.sbom_count).length}/${targets.length}`, targets.some((a) => !a.sbom_count)], ['scanned', `${scannable.filter((a) => a.last_scanned_at).length}/${scannable.length}`, scannable.some((a) => !a.last_scanned_at)], ['CVEs', cves, cves > 0]] as [string, string | number, boolean][]).map(([l, v, warn]) => (
          <div key={l} className="bg-zinc-950/60 px-2 py-2"><div className={`text-sm font-semibold tabular-nums ${warn ? 'text-amber-300' : 'text-zinc-100'}`}>{v}</div><div className="text-[10px] text-zinc-500">{l}</div></div>
        ))}
      </dl>
    </Link>
  )
}

function Fact({ label, value, hint, warn }: { label: string; value: string | number; hint: string; warn?: boolean }) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
      <div className={`text-xl font-semibold tabular-nums ${warn ? 'text-amber-300' : 'text-white'}`}>{value}</div>
      <div className="text-sm text-zinc-300">{label}</div>
      <div className="mt-0.5 text-[11px] text-zinc-500">{hint}</div>
    </div>
  )
}

// --- people & access ------------------------------------------------------------

export function People({ o }: { o: ClientOverview }) {
  const { can } = useAuth()
  const admin = can('admin')
  const refresh = useRefresh(o.client.id)
  const users = useQuery({ queryKey: ['users'], queryFn: api.users, enabled: admin })
  const toggle = useMutation({ mutationFn: ({ id, on }: { id: number; on: boolean }) => api.setClientUser(o.client.id, id, on), onSuccess: refresh })
  const confirm = useMutation({ mutationFn: (done: boolean) => api.setClientStep(o.client.id, 'access', done), onSuccess: refresh })
  const assigned = new Set(o.users.map((u) => u.id))
  const confirmed = !!o.client.steps?.access
  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
      <Panel title="Who can see this client" icon={Users} flush>
        <p className="border-b border-zinc-800/70 px-5 py-3 text-xs text-zinc-500">Admins see every client. Operators and viewers see only the clients they are assigned to here.</p>
        {admin ? (
          users.isPending ? <div className="p-5"><Loading /></div> : (
            <ul className="divide-y divide-zinc-800/60">
              {(users.data?.items ?? []).filter((u) => !u.disabled_at).map((u) => (
                <li key={u.id} className="flex items-center gap-3 px-5 py-2.5">
                  <span className="min-w-0 flex-1 truncate text-sm text-zinc-200">{u.email}</span>
                  <Pill tone={u.role === 'admin' ? 'violet' : u.role === 'operator' ? 'sky' : 'zinc'}>{u.role}</Pill>
                  {u.role === 'admin' ? <span className="w-24 text-right text-xs text-zinc-500">all clients</span> : (
                    <button onClick={() => toggle.mutate({ id: u.id, on: !assigned.has(u.id) })} disabled={toggle.isPending} className={`w-24 rounded-md px-2 py-1 text-xs ring-1 ${assigned.has(u.id) ? 'bg-emerald-500/15 text-emerald-200 ring-emerald-400/40' : 'text-zinc-400 ring-zinc-700 hover:text-white'}`}>{assigned.has(u.id) ? 'Has access' : 'Give access'}</button>
                  )}
                </li>
              ))}
            </ul>
          )
        ) : o.users.length === 0 ? <p className="px-5 py-4 text-sm text-zinc-500">No users assigned.</p> : (
          <ul className="divide-y divide-zinc-800/60">{o.users.map((u) => <li key={u.id} className="flex items-center gap-3 px-5 py-2.5"><span className="flex-1 text-sm text-zinc-200">{u.email}</span><Pill tone="zinc">{u.role}</Pill></li>)}</ul>
        )}
      </Panel>
      <div className="space-y-3">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 text-sm">
          <div className="font-medium text-zinc-100">Asset owners</div>
          <p className="mt-1 text-xs text-zinc-500">{o.counts.without_owner ? `${o.counts.without_owner} assets have no owner. Set one on each asset’s page.` : 'Every asset has an owner.'}</p>
          {o.counts.without_owner > 0 && <Link to={`/clients/${o.client.slug}?tab=accounts`} className="mt-2 inline-flex items-center gap-1 text-xs text-cyan-300">Open accounts & assets<ArrowRight className="h-3 w-3" /></Link>}
        </div>
        {can('operator') && (
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 text-sm">
            <div className="font-medium text-zinc-100">Only you work on it?</div>
            <p className="mt-1 text-xs text-zinc-500">If no one else needs access, confirm it so the step counts as done.</p>
            <button onClick={() => confirm.mutate(!confirmed)} className={`mt-2 inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs ring-1 ${confirmed ? 'bg-emerald-500/15 text-emerald-200 ring-emerald-400/40' : 'text-zinc-300 ring-zinc-700 hover:text-white'}`}>{confirmed ? <Check className="h-3.5 w-3.5" /> : <Circle className="h-3.5 w-3.5" />}{confirmed ? `Confirmed ${relativeTime(o.client.steps.access.at)}` : 'Confirm access is set'}</button>
          </div>
        )}
      </div>
    </div>
  )
}

// --- monitoring -----------------------------------------------------------------

export function Monitoring({ o }: { o: ClientOverview }) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { can } = useAuth()
  const refresh = useRefresh(o.client.id)
  const assets = useQuery({ queryKey: ['assets'], queryFn: api.assets })
  const channels = useQuery({ queryKey: ['channels'], queryFn: api.channels })
  const scan = useMutation({ mutationFn: (id: number) => api.scanAsset(id), onSuccess: () => setTimeout(() => { qc.invalidateQueries({ queryKey: ['assets'] }); refresh() }, 4000) })
  const [type, setType] = useState<'webhook' | 'email'>('webhook')
  const [name, setName] = useState('')
  const [target, setTarget] = useState('')
  const addCh = useMutation({ mutationFn: () => api.createChannel({ client_id: o.client.id, type, name: name.trim(), target: target.trim() }), onSuccess: () => { setName(''); setTarget(''); qc.invalidateQueries({ queryKey: ['channels'] }); refresh() } })
  const confirm = useMutation({ mutationFn: (done: boolean) => api.setClientStep(o.client.id, 'monitoring', done), onSuccess: refresh })
  const scannable = (assets.data?.items ?? []).filter((a) => a.client_id === o.client.id && ['domain', 'url', 'ip'].includes(a.kind) && a.status === 'active')
  const chs = (channels.data?.items ?? []).filter((c) => c.client_id === o.client.id)
  const confirmed = !!o.client.steps?.monitoring
  return (
    <div className="grid gap-5 xl:grid-cols-2">
      <Panel title={`Scanned endpoints (${o.counts.scanned} of ${o.counts.scannable})`} icon={Radar} flush>
        <p className="border-b border-zinc-800/70 px-5 py-3 text-xs text-zinc-500">Domains, URLs and IPs get a passive scan (TLS, headers, DNS, exposed technology) and are rescanned on a schedule. Findings and matched CVEs raise alerts.</p>
        {scannable.length === 0 ? <p className="px-5 py-4 text-sm text-zinc-500">No domains, URLs or IPs in the inventory yet.</p> : (
          <ul className="divide-y divide-zinc-800/60">
            {scannable.map((a) => {
              const m = kindMeta(a.kind)
              return (
                <li key={a.id} className="flex items-center gap-3 px-5 py-2.5">
                  <m.icon className={`h-4 w-4 shrink-0 ${TONE[m.tone].text}`} />
                  <Link to={`/inventory/${a.id}?tab=security`} className="min-w-0 flex-1 truncate font-mono text-xs text-zinc-200 hover:text-white">{a.value}</Link>
                  {a.last_grade ? <span className="text-sm font-bold text-zinc-200">{a.last_grade}</span> : <span className="text-[11px] text-amber-300/80">not scanned</span>}
                  <span className="w-20 text-right text-[11px] text-zinc-500">{a.last_scanned_at ? relativeTime(a.last_scanned_at) : ''}</span>
                  {can('operator') && <button onClick={() => scan.mutate(a.id)} disabled={scan.isPending} title="Scan now" className="text-zinc-500 hover:text-cyan-300">{scan.isPending && scan.variables === a.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />}</button>}
                </li>
              )
            })}
          </ul>
        )}
        {scan.isSuccess && <p className="border-t border-zinc-800/70 px-5 py-2 text-xs text-zinc-500">Scan queued. <button onClick={() => navigate('/scan')} className="text-cyan-300">Watch it</button></p>}
      </Panel>
      <div className="space-y-5">
        <Panel title={`Alert channels (${chs.length})`} icon={BellRing} flush>
          <p className="border-b border-zinc-800/70 px-5 py-3 text-xs text-zinc-500">Where this client’s alerts and incidents are sent. Global channels on the <Link to="/notifications" className="text-cyan-300">Notifications</Link> page also receive them.</p>
          {chs.length > 0 && <ul className="divide-y divide-zinc-800/60">{chs.map((c) => <li key={c.id} className="flex items-center gap-3 px-5 py-2.5 text-sm"><Pill tone={c.enabled ? 'emerald' : 'zinc'}>{c.type}</Pill><span className="flex-1 text-zinc-200">{c.name}</span><span className="max-w-[12rem] truncate font-mono text-[11px] text-zinc-500">{c.target}</span></li>)}</ul>}
          {can('operator') && (
            <form onSubmit={(e) => { e.preventDefault(); if (name.trim() && target.trim()) addCh.mutate() }} className="flex flex-wrap gap-2 border-t border-zinc-800/70 px-5 py-3">
              <select value={type} onChange={(e) => setType(e.target.value as 'webhook' | 'email')} className={`${INPUT} w-28`}><option value="webhook">Webhook</option><option value="email">Email</option></select>
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name" className={`${INPUT} w-36`} />
              <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder={type === 'email' ? 'ops@example.com' : 'https://hooks…'} className={`${INPUT} min-w-[12rem] flex-1`} />
              <button disabled={addCh.isPending} className="rounded-lg bg-cyan-500/15 px-3 py-2 text-sm text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25 disabled:opacity-40">Add</button>
              {addCh.isError && <span className="w-full text-xs text-red-300">{(addCh.error as Error).message}</span>}
            </form>
          )}
        </Panel>
        {can('operator') && (
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 text-sm">
            <div className="font-medium text-zinc-100">Alerts are watched another way?</div>
            <p className="mt-1 text-xs text-zinc-500">If you check alerts in Pahredar itself and need no channel, confirm it so the step counts as done.</p>
            <button onClick={() => confirm.mutate(!confirmed)} className={`mt-2 inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs ring-1 ${confirmed ? 'bg-emerald-500/15 text-emerald-200 ring-emerald-400/40' : 'text-zinc-300 ring-zinc-700 hover:text-white'}`}>{confirmed ? <Check className="h-3.5 w-3.5" /> : <Circle className="h-3.5 w-3.5" />}{confirmed ? `Confirmed ${relativeTime(o.client.steps.monitoring.at)}` : 'Confirm alerting is set'}</button>
          </div>
        )}
        <div className="grid grid-cols-2 gap-3">
          <Link to="/incidents" className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 hover:border-zinc-700"><div className={`text-xl font-semibold ${o.counts.open_incidents ? 'text-red-300' : 'text-white'}`}>{o.counts.open_incidents}</div><div className="text-xs text-zinc-500">open incidents</div></Link>
          <Link to="/notifications" className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 hover:border-zinc-700"><div className="text-xl font-semibold text-white">{o.counts.unread_alerts}</div><div className="text-xs text-zinc-500">unread alerts</div></Link>
        </div>
      </div>
    </div>
  )
}

// --- activity -------------------------------------------------------------------

function ActivityList({ o }: { o: ClientOverview }) {
  if (o.activity.length === 0) return <Empty>No activity yet.</Empty>
  const text = (f: string, nw: string) => f === 'created' ? `created (${nw || 'manual'})` : f === 'verified' ? 'marked verified' : f === 'link' ? (nw ? `linked ${nw.replace(/_/g, ' ')}` : 'unlinked') : `changed ${f}`
  return (
    <Panel title="Recent changes" icon={Activity} flush>
      <ol className="divide-y divide-zinc-800/60">
        {o.activity.map((x, i) => {
          const m = kindMeta(x.kind)
          return (
            <li key={i} className="flex items-center gap-3 px-5 py-2.5 text-sm">
              <span className="w-28 shrink-0 text-xs text-zinc-500" title={fmtDateTime(x.at)}>{relativeTime(x.at)}</span>
              <m.icon className={`h-4 w-4 shrink-0 ${TONE[m.tone].text}`} />
              <Link to={`/inventory/${x.asset_id}?tab=history`} className="min-w-0 truncate text-zinc-200 hover:text-white">{x.asset}</Link>
              <span className="min-w-0 flex-1 truncate text-zinc-500">{text(x.field, x.new)}</span>
              <span className="shrink-0 text-xs text-zinc-500">{x.actor}</span>
            </li>
          )
        })}
      </ol>
    </Panel>
  )
}

// --- engagement details -----------------------------------------------------------

function Details({ o }: { o: ClientOverview }) {
  const { can } = useAuth()
  const refresh = useRefresh(o.client.id)
  const c = o.client
  const [p, setP] = useState<ClientProfile>({ name: c.name, notes: c.notes ?? '', engagement: c.engagement, contact_name: c.contact_name, contact_email: c.contact_email, scope: c.scope, started_on: c.started_on ?? '', status: c.status })
  const save = useMutation({ mutationFn: () => api.updateClientProfile(c.id, p), onSuccess: refresh })
  const up = (k: keyof ClientProfile) => (e: { target: { value: string } }) => setP({ ...p, [k]: e.target.value })
  const admin = can('admin')
  return (
    <Panel title="Engagement" icon={Pencil}>
      <form onSubmit={(e) => { e.preventDefault(); save.mutate() }} className="space-y-3">
        <fieldset disabled={!admin} className="space-y-3">
          <div className="grid gap-3 md:grid-cols-3">
            <Field label="Name"><input value={p.name} onChange={up('name')} className={INPUT} /></Field>
            <Field label="Status"><select value={p.status} onChange={up('status')} className={INPUT}>{Object.entries(CLIENT_STATUS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select></Field>
            <Field label="Started on"><input type="date" value={p.started_on ?? ''} onChange={up('started_on')} className={INPUT} /></Field>
          </div>
          <Field label="Engagement" hint="What the work is, e.g. infra security review, managed devops"><input value={p.engagement} onChange={up('engagement')} className={INPUT} /></Field>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Contact person"><input value={p.contact_name} onChange={up('contact_name')} className={INPUT} /></Field>
            <Field label="Contact email"><input type="email" value={p.contact_email} onChange={up('contact_email')} className={INPUT} /></Field>
          </div>
          <Field label="Scope" hint="What is in scope (and out of it)"><textarea value={p.scope} onChange={up('scope')} rows={3} className={INPUT} /></Field>
          <Field label="Notes"><textarea value={p.notes} onChange={up('notes')} rows={3} className={INPUT} /></Field>
        </fieldset>
        {save.isError && <p className="text-sm text-red-300">{(save.error as Error).message}</p>}
        {admin ? (
          <div className="flex items-center justify-end gap-3">
            {save.isSuccess && <span className="text-xs text-emerald-300">Saved</span>}
            <button disabled={save.isPending || !p.name.trim()} className="rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25 disabled:opacity-40">Save</button>
          </div>
        ) : <p className="text-xs text-zinc-500">Only admins can edit the engagement.</p>}
      </form>
    </Panel>
  )
}
