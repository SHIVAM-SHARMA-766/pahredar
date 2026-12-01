import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Layers, Package, Plus, Radar, Search, ShieldAlert, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import { api } from '../api/client'
import { Empty, ErrorPanel, IconTile, Loading, Panel } from '../components/AttackKit'
import { ClientShell } from '../components/ClientKit'
import { AddAssetDialog, AssetList, Pill } from '../components/InventoryKit'
import { useAuth } from '../lib/auth'
import { ACCOUNT_KIND, humanKey, KINDS, providerMeta } from '../lib/inventory'
import { useOrigin } from '../lib/origin'

// One account of a client (a cloud account, an on-prem site or a SaaS such
// as the DNS host): what it is, and everything recorded in it, by layer.
// /clients/:slug/accounts/none lists the client's assets with no account.

export function AccountPage() {
  const { slug = '', accountId = '' } = useParams()
  const { can } = useAuth()
  const clients = useQuery({ queryKey: ['clients'], queryFn: api.clients })
  const accounts = useQuery({ queryKey: ['accounts'], queryFn: api.accounts })
  const assets = useQuery({ queryKey: ['assets'], queryFn: api.assets })
  const [q, setQ] = useState('')
  const [kind, setKind] = useState('')
  const [adding, setAdding] = useState(false)
  const navigate = useNavigate()
  const qc = useQueryClient()
  const del = useMutation({ mutationFn: (id: number) => api.deleteAccount(id), onSuccess: () => { qc.invalidateQueries({ queryKey: ['accounts'] }); qc.invalidateQueries({ queryKey: ['assets'] }); navigate(`/clients/${slug}?tab=accounts`) } })
  const client = clients.data?.items.find((c) => c.slug === slug)
  const none = accountId === 'none'
  const account = accounts.data?.items.find((a) => a.id === Number(accountId) && a.client_id === client?.id)
  useOrigin(account?.name ?? client?.name)

  if (clients.isPending || accounts.isPending || assets.isPending) return <ClientShell title="Account"><Loading /></ClientShell>
  const err = clients.error ?? accounts.error ?? assets.error
  if (err) return <ClientShell title="Account"><ErrorPanel error={err} /></ClientShell>
  if (!client || (!none && !account)) return <ClientShell title="Account"><Empty>No such account, or you do not have access to it.</Empty></ClientShell>

  const all = (assets.data?.items ?? []).filter((a) => a.client_id === client.id && (none ? !a.account_id : a.account_id === account!.id))
  const shown = all.filter((a) => (!kind || a.kind === kind) && (!q || `${a.label} ${a.value} ${a.description} ${a.tags.join(' ')} ${a.owner}`.toLowerCase().includes(q.toLowerCase())))
  const kinds = all.reduce<Record<string, number>>((m, a) => ((m[a.kind] = (m[a.kind] ?? 0) + 1), m), {})
  const sbomTargets = all.filter((a) => (a.kind === 'application' || a.kind === 'compute') && a.status === 'active')
  const scannable = all.filter((a) => ['domain', 'url', 'ip'].includes(a.kind) && a.status === 'active')
  const pm = account ? providerMeta(account.provider, account.kind) : null
  const attrs = Object.entries(account?.attrs ?? {})

  return (
    <ClientShell
      title={account?.name ?? 'Assets without an account'}
      subtitle={account ? `${ACCOUNT_KIND[account.kind] ?? account.kind} · ${pm!.label}${account.region ? ` · ${account.region}` : ''}` : `Assets of ${client.name} not placed in an account yet.`}
      crumbs={[{ label: client.name, to: `/clients/${client.slug}?tab=accounts` }, { label: account?.name ?? 'No account' }]}
    >
      {account && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
          <div className="flex gap-4 rounded-xl border border-zinc-800 bg-gradient-to-br from-zinc-900/80 to-zinc-950 p-5">
            <IconTile icon={pm!.icon} tone={account.kind === 'saas' ? 'fuchsia' : account.kind === 'onprem' ? 'amber' : 'sky'} size="lg" />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2"><h2 className="text-lg font-semibold text-white">{account.name}</h2><Pill tone="zinc">{ACCOUNT_KIND[account.kind]} · {pm!.label}</Pill>
                {can('operator') && <button onClick={() => { if (confirm(`Delete account ${account.name}? Its assets stay, without an account.`)) del.mutate(account.id) }} title="Delete account" className="ml-auto text-zinc-600 hover:text-red-300"><Trash2 className="h-4 w-4" /></button>}</div>
              {account.description && <p className="mt-1 text-sm text-zinc-400">{account.description}</p>}
              <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-5 gap-y-1.5 text-sm">
                {account.external_id && <><dt className="text-zinc-500">{account.kind === 'onprem' ? 'Site ID' : 'Account ID'}</dt><dd className="min-w-0 font-mono text-xs break-all text-zinc-300">{account.external_id}</dd></>}
                {account.region && <><dt className="text-zinc-500">{account.kind === 'onprem' ? 'Location' : 'Region'}</dt><dd className="text-zinc-300">{account.region}</dd></>}
                {attrs.map(([k, v]) => <div key={k} className="contents"><dt className="text-zinc-500">{humanKey(k)}</dt><dd className="min-w-0 text-zinc-300">{Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd></div>)}
              </dl>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3 self-start">
            <Stat icon={Layers} label="assets" value={all.length} />
            <Stat icon={Package} label="SBOM coverage" value={`${sbomTargets.filter((a) => a.sbom_count > 0).length}/${sbomTargets.length}`} warn={sbomTargets.some((a) => !a.sbom_count)} />
            <Stat icon={Radar} label="endpoints scanned" value={`${scannable.filter((a) => a.last_scanned_at).length}/${scannable.length}`} warn={scannable.some((a) => !a.last_scanned_at)} />
            <Stat icon={ShieldAlert} label="matched CVEs" value={all.reduce((n, a) => n + a.cve_count, 0)} warn={all.some((a) => a.kev_count > 0)} />
          </div>
        </div>
      )}

      <Panel title={`Assets (${all.length})`} icon={Layers} flush action={can('operator') ? <button onClick={() => setAdding(true)} className="inline-flex items-center gap-1 rounded-md bg-cyan-500/15 px-2.5 py-1 text-xs font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25"><Plus className="h-3.5 w-3.5" />Add asset</button> : undefined}>
        <div className="flex flex-wrap items-center gap-2 border-b border-zinc-800/70 px-5 py-3">
          <div className="relative min-w-[12rem] flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name, identifier, owner, tag…" className="w-full rounded-lg border border-zinc-800 bg-zinc-950 py-1.5 pr-3 pl-8 text-sm text-zinc-100 placeholder:text-zinc-600 focus:outline-none" />
          </div>
          <div className="flex flex-wrap gap-1.5">
            <Chip on={!kind} onClick={() => setKind('')}>All {all.length}</Chip>
            {Object.entries(KINDS).filter(([k]) => kinds[k]).map(([k, m]) => <Chip key={k} on={kind === k} onClick={() => setKind(kind === k ? '' : k)}><m.icon className="h-3.5 w-3.5" />{m.plural} {kinds[k]}</Chip>)}
          </div>
        </div>
        <AssetList assets={shown} empty={all.length ? 'No assets match.' : 'Nothing recorded in this account yet.'} />
      </Panel>
      {adding && <AddAssetDialog clients={clients.data!.items} accounts={accounts.data!.items} defaultClient={client.id} defaultAccount={account?.id} onClose={() => setAdding(false)} />}
    </ClientShell>
  )
}

function Stat({ icon: Icon, label, value, warn }: { icon: typeof Layers; label: string; value: string | number; warn?: boolean }) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
      <Icon className="h-4 w-4 text-zinc-500" />
      <div className={`mt-2 text-xl font-semibold tabular-nums ${warn ? 'text-amber-300' : 'text-white'}`}>{value}</div>
      <div className="text-xs text-zinc-500">{label}</div>
    </div>
  )
}

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: React.ReactNode }) {
  return <button onClick={onClick} className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs ${on ? 'bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-400/40' : 'text-zinc-400 ring-1 ring-zinc-800 hover:text-zinc-200'}`}>{children}</button>
}
