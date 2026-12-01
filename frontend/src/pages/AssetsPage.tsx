import { useQuery } from '@tanstack/react-query'
import { Building2, Cloud, Layers, Link2, Lock, Package, Plus, Search, ShieldAlert } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { Account, Asset } from '../api/types'
import { Empty, ErrorPanel, IconTile, Loading } from '../components/AttackKit'
import type { NavItem } from '../components/AttackKit'
import { AddAccountDialog, AddAssetDialog, InventoryShell, Pill } from '../components/InventoryKit'
import { TONE } from '../lib/attack'
import { useAuth } from '../lib/auth'
import { relativeTime } from '../lib/format'
import { ACCOUNT_KIND, CRIT_TONE, ENV_TONE, kindMeta, KINDS, LAYERS, providerMeta, STATUS_TONE, verifiedState } from '../lib/inventory'
import { useOrigin } from '../lib/origin'

// The inventory: every client's accounts (cloud, on-prem, SaaS) and the
// assets in them, laid out by layer — applications and APIs, compute, data,
// network, DNS, code. Each asset opens as a document. ?client= picks one
// client; filters narrow by type, environment and text.

export function AssetsPage() {
  useOrigin('Inventory')
  const { isAuthenticated, openLogin, can } = useAuth()
  const canEdit = can('operator')
  const [params, setParams] = useSearchParams()
  const assets = useQuery({ queryKey: ['assets'], queryFn: api.assets, enabled: isAuthenticated })
  const accounts = useQuery({ queryKey: ['accounts'], queryFn: api.accounts, enabled: isAuthenticated })
  const clients = useQuery({ queryKey: ['clients'], queryFn: api.clients, enabled: isAuthenticated })
  const [dialog, setDialog] = useState<'' | 'asset' | 'account'>('')

  const slug = params.get('client') ?? ''
  const kind = params.get('kind') ?? ''
  const env = params.get('env') ?? ''
  const q = (params.get('q') ?? '').toLowerCase()
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const clientList = clients.data?.items ?? []
  const client = clientList.find((c) => c.slug === slug)
  const nav: NavItem[] = [
    { to: '/inventory', label: 'All clients', icon: Layers, active: !client },
    ...clientList.map((c) => ({ to: `/inventory?client=${c.slug}`, label: c.name, icon: Building2, active: client?.id === c.id })),
  ]

  const all = useMemo(() => (assets.data?.items ?? []).filter((a) => !client || a.client_id === client.id), [assets.data, client])
  const shown = all.filter((a) => (!kind || a.kind === kind) && (!env || a.environment === env) &&
    (!q || `${a.label} ${a.value} ${a.description} ${a.tags.join(' ')} ${a.owner}`.toLowerCase().includes(q)))

  if (!isAuthenticated) {
    return (
      <InventoryShell title="Inventory" subtitle="Your clients’ accounts and everything in them.">
        <section className="flex flex-col items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-6 py-14 text-center">
          <Lock className="h-7 w-7 text-cyan-400" />
          <h2 className="text-lg font-semibold text-white">Sign in to open the inventory</h2>
          <button onClick={openLogin} className="mt-1 rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25">Sign in</button>
        </section>
      </InventoryShell>
    )
  }

  const loading = assets.isPending || accounts.isPending || clients.isPending
  const err = assets.error ?? accounts.error ?? clients.error
  const accs = (accounts.data?.items ?? []).filter((a) => !client || a.client_id === client.id)
  const kindCounts = all.reduce<Record<string, number>>((m, a) => ((m[a.kind] = (m[a.kind] ?? 0) + 1), m), {})
  const sboms = all.reduce((n, a) => n + a.sbom_count, 0)
  const exposed = all.filter((a) => a.kev_count > 0 || a.cve_count > 0).length
  const review = all.filter((a) => verifiedState(a.verified_at).tone !== 'emerald').length

  return (
    <InventoryShell
      title={client ? client.name : 'Inventory'}
      subtitle={client ? <>{client.engagement || client.notes || 'Accounts, applications and infrastructure of this client.'} <Link to={`/clients/${client.slug}`} className="whitespace-nowrap text-cyan-300 hover:text-cyan-200">Client workflow →</Link></> : 'Every client’s accounts — cloud, on-prem and SaaS — and what runs in them: applications, APIs, servers, data, networks, DNS and code, with owners, relations and SBOMs.'}
      nav={nav}
      crumbs={client ? [{ label: client.name }] : undefined}
    >
      {loading ? <Loading /> : err ? <ErrorPanel error={err} /> : (
        <>
          {/* Summary */}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <Summary icon={Building2} tone="cyan" value={client ? 1 : clientList.length} label={client ? 'client' : 'clients'} />
            <Summary icon={Cloud} tone="sky" value={accs.length} label="accounts" />
            <Summary icon={Layers} tone="violet" value={all.length} label="assets" />
            <Summary icon={Package} tone="emerald" value={sboms} label="SBOMs" />
            <Summary icon={ShieldAlert} tone={exposed ? 'red' : 'zinc'} value={exposed} label="with matched CVEs" sub={review ? `${review} to review` : undefined} />
          </div>

          {/* Filters */}
          <div className="flex flex-wrap items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900/40 p-3">
            <div className="relative min-w-[14rem] flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input value={params.get('q') ?? ''} onChange={(e) => set('q', e.target.value)} placeholder="Search name, identifier, owner, tag…" className="w-full rounded-lg border border-zinc-800 bg-zinc-950 py-2 pr-3 pl-9 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none" />
            </div>
            <select value={env} onChange={(e) => set('env', e.target.value)} className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-200">
              <option value="">All environments</option>{['production', 'staging', 'development', 'shared'].map((x) => <option key={x}>{x}</option>)}
            </select>
            {canEdit && <>
              <button onClick={() => setDialog('account')} className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm text-zinc-300 ring-1 ring-zinc-700 hover:text-white"><Plus className="h-4 w-4" />Account</button>
              <button onClick={() => setDialog('asset')} disabled={!clientList.length} className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-3 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25 disabled:opacity-40"><Plus className="h-4 w-4" />Asset</button>
            </>}
            <div className="flex w-full flex-wrap gap-1.5">
              <KindChip label="All types" n={all.length} on={!kind} onClick={() => set('kind', '')} />
              {Object.entries(KINDS).filter(([k]) => kindCounts[k]).map(([k, m]) => <KindChip key={k} label={m.plural} icon={m.icon} n={kindCounts[k]} on={kind === k} onClick={() => set('kind', kind === k ? '' : k)} />)}
            </div>
          </div>

          {clientList.length === 0 ? <Empty>No clients yet. {can('admin') ? <Link to="/clients" className="text-cyan-300">Create one</Link> : 'Ask an admin to add one.'}</Empty> :
            shown.length === 0 ? <Empty>No assets match.</Empty> :
              (client ? [client] : clientList).map((c) => {
                const cAssets = shown.filter((a) => a.client_id === c.id)
                if (!cAssets.length) return null
                const cAccs = (accounts.data?.items ?? []).filter((a) => a.client_id === c.id)
                return (
                  <section key={c.id} className="space-y-3">
                    {!client && (
                      <Link to={`/inventory?client=${c.slug}`} className="flex items-baseline gap-3 pt-2">
                        <h2 className="text-lg font-semibold text-white hover:text-cyan-200">{c.name}</h2>
                        <span className="text-xs text-zinc-500">{cAccs.length} accounts · {cAssets.length} assets</span>
                      </Link>
                    )}
                    {cAccs.map((acc) => <AccountBlock key={acc.id} account={acc} assets={cAssets.filter((a) => a.account_id === acc.id)} />)}
                    {cAssets.some((a) => !a.account_id) && <AccountBlock assets={cAssets.filter((a) => !a.account_id)} />}
                  </section>
                )
              })}
        </>
      )}
      {dialog === 'asset' && <AddAssetDialog clients={clientList} accounts={accounts.data?.items ?? []} defaultClient={client?.id} onClose={() => setDialog('')} />}
      {dialog === 'account' && <AddAccountDialog clients={clientList} defaultClient={client?.id} onClose={() => setDialog('')} />}
    </InventoryShell>
  )
}

function Summary({ icon, tone, value, label, sub }: { icon: typeof Layers; tone: Parameters<typeof IconTile>[0]['tone']; value: number; label: string; sub?: string }) {
  return (
    <div className="flex items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/50 px-4 py-3">
      <IconTile icon={icon} tone={tone} size="sm" />
      <div className="min-w-0">
        <div className="text-xl font-bold text-white tabular-nums">{value}</div>
        <div className="truncate text-xs text-zinc-500">{label}{sub && <span className="text-amber-300/80"> · {sub}</span>}</div>
      </div>
    </div>
  )
}

function KindChip({ label, n, on, onClick, icon: Icon }: { label: string; n: number; on: boolean; onClick: () => void; icon?: typeof Layers }) {
  return (
    <button onClick={onClick} className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs transition-colors ${on ? 'bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-400/40' : 'text-zinc-400 ring-1 ring-zinc-800 hover:text-zinc-200'}`}>
      {Icon && <Icon className="h-3.5 w-3.5" />}{label}<span className="text-zinc-500 tabular-nums">{n}</span>
    </button>
  )
}

// AccountBlock: one account's header and its assets grouped by layer.
function AccountBlock({ account, assets }: { account?: Account; assets: Asset[] }) {
  const pm = account ? providerMeta(account.provider, account.kind) : null
  return (
    <div className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex flex-wrap items-center gap-3 border-b border-zinc-800/70 bg-zinc-950/40 px-5 py-3">
        {pm ? <IconTile icon={pm.icon} tone={account!.kind === 'saas' ? 'fuchsia' : account!.kind === 'onprem' ? 'amber' : 'sky'} size="sm" /> : <IconTile icon={Layers} tone="zinc" size="sm" />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-zinc-100">{account?.name ?? 'Not in an account'}</h3>
            {account && <Pill tone="zinc">{ACCOUNT_KIND[account.kind] ?? account.kind} · {pm!.label}</Pill>}
            {account?.region && <span className="text-[11px] text-zinc-500">{account.region}</span>}
          </div>
          {account?.description && <p className="mt-0.5 line-clamp-1 text-xs text-zinc-500">{account.description}</p>}
        </div>
        {account?.external_id && <code className="hidden max-w-[16rem] truncate font-mono text-[11px] text-zinc-600 lg:block" title={account.external_id}>{account.external_id}</code>}
        <span className="text-xs text-zinc-500">{assets.length} assets</span>
      </div>
      {assets.length === 0 ? <p className="px-5 py-4 text-sm text-zinc-600">No assets match in this account.</p> : (
        <div className="divide-y divide-zinc-800/60">
          {LAYERS.map((l) => {
            const list = assets.filter((a) => kindMeta(a.kind).layer === l.key)
            if (!list.length) return null
            return (
              <div key={l.key} className="px-5 py-3">
                <div className="mb-1.5 flex items-baseline gap-2"><span className="text-[11px] font-semibold tracking-[0.14em] text-zinc-500 uppercase">{l.label}</span><span className="text-[11px] text-zinc-600">{list.length}</span></div>
                <ul className="space-y-1">{list.map((a) => <AssetRow key={a.id} a={a} />)}</ul>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

function AssetRow({ a }: { a: Asset }) {
  const m = kindMeta(a.kind)
  const v = verifiedState(a.verified_at)
  return (
    <li>
      <Link to={`/inventory/${a.id}`} className="group -mx-2 flex items-center gap-3 rounded-lg px-2 py-2 hover:bg-zinc-800/40">
        <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ring-1 ${TONE[m.tone].tile}`}><m.icon className={`h-4 w-4 ${TONE[m.tone].text}`} /></span>
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2">
            <span className="truncate text-sm font-medium text-zinc-100 group-hover:text-white">{a.label || a.value}</span>
            <span className="text-[11px] text-zinc-600">{m.label}</span>
            {a.status !== 'active' && <Pill tone={STATUS_TONE[a.status] ?? 'zinc'}>{a.status}</Pill>}
          </span>
          <span className="block truncate font-mono text-[11px] text-zinc-500">{a.value}</span>
        </span>
        <span className="hidden shrink-0 items-center gap-1.5 md:flex">
          {a.environment && <Pill tone={ENV_TONE[a.environment] ?? 'zinc'}>{a.environment}</Pill>}
          {a.criticality && <Pill tone={CRIT_TONE[a.criticality] ?? 'zinc'}>{a.criticality}</Pill>}
        </span>
        <span className="hidden w-40 shrink-0 items-center justify-end gap-3 text-[11px] text-zinc-500 sm:flex">
          {a.kev_count > 0 ? <span className="font-semibold text-red-300">{a.kev_count} KEV</span> : a.cve_count > 0 ? <span className="text-amber-300">{a.cve_count} CVEs</span> : null}
          {a.last_grade && <span className="font-bold text-zinc-300" title="Latest scan grade">{a.last_grade}</span>}
          {a.sbom_count > 0 && <span className="inline-flex items-center gap-0.5" title="SBOMs"><Package className="h-3 w-3" />{a.sbom_count}</span>}
          {a.link_count > 0 && <span className="inline-flex items-center gap-0.5" title="Relations"><Link2 className="h-3 w-3" />{a.link_count}</span>}
        </span>
        <span className="hidden w-24 shrink-0 text-right text-[11px] lg:block" title={a.verified_at ? `Verified ${relativeTime(a.verified_at)}` : 'Never verified'}>
          <span className={TONE[v.tone].text}>{v.label}</span>
        </span>
      </Link>
    </li>
  )
}
