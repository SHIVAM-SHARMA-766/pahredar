import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Link2, Package, X } from 'lucide-react'
import type { ReactNode } from 'react'
import { useState } from 'react'
import { api } from '../api/client'
import { Link } from 'react-router'
import type { Account, Asset, Client } from '../api/types'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { relativeTime } from '../lib/format'
import { CRIT_TONE, CRITICALITY, ENV_TONE, ENVIRONMENTS, kindMeta, KINDS, LAYERS, STATUS_TONE, verifiedState } from '../lib/inventory'

// Shared pieces of the inventory views (client, account and asset pages):
// pills, the asset list and the forms that add an asset or an account.

export function Pill({ tone, children, title }: { tone: Tone; children: ReactNode; title?: string }) {
  return <span title={title} className={`inline-flex items-center gap-1 rounded-full px-2 py-px text-[11px] font-medium whitespace-nowrap ring-1 ring-inset ${TONE[tone].pill}`}>{children}</span>
}

function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-4 pt-[8vh] backdrop-blur-sm" onClick={onClose}>
      <div className="w-full max-w-xl rounded-xl border border-zinc-700 bg-zinc-900 shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center border-b border-zinc-800 px-5 py-3.5">
          <h2 className="flex-1 text-[15px] font-semibold text-white">{title}</h2>
          <button onClick={onClose} aria-label="Close" className="text-zinc-500 hover:text-white"><X className="h-4 w-4" /></button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  )
}

export const INPUT = 'w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/60 focus:outline-none'
export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-zinc-400">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[11px] text-zinc-600">{hint}</span>}
    </label>
  )
}

export function AddAssetDialog({ clients, accounts, defaultClient, defaultAccount, onClose }: { clients: Client[]; accounts: Account[]; defaultClient?: number; defaultAccount?: number; onClose: () => void }) {
  const qc = useQueryClient()
  const [clientId, setClientId] = useState(defaultClient ?? clients[0]?.id ?? 0)
  const [accountId, setAccountId] = useState(defaultAccount ?? 0)
  const [kind, setKind] = useState('application')
  const [value, setValue] = useState('')
  const [label, setLabel] = useState('')
  const [description, setDescription] = useState('')
  const [environment, setEnvironment] = useState('production')
  const [owner, setOwner] = useState('')
  const [criticality, setCriticality] = useState('medium')
  const accs = accounts.filter((a) => a.client_id === clientId)
  const save = useMutation({
    mutationFn: () => api.createAsset({ client_id: clientId, kind, value: value.trim(), label: label.trim(), description, environment, owner, criticality, account_id: accountId || null, status: 'active' }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['assets'] }); qc.invalidateQueries({ queryKey: ['accounts'] }); qc.invalidateQueries({ queryKey: ['client-overview'] }); onClose() },
  })
  return (
    <Modal title="Add an asset" onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); if (value.trim() && clientId) save.mutate() }} className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Client"><select value={clientId} onChange={(e) => { setClientId(Number(e.target.value)); setAccountId(0) }} className={INPUT}>{clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></Field>
          <Field label="Account"><select value={accountId} onChange={(e) => setAccountId(Number(e.target.value))} className={INPUT}><option value={0}>— none —</option>{accs.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></Field>
          <Field label="Type"><select value={kind} onChange={(e) => setKind(e.target.value)} className={INPUT}>{Object.entries(KINDS).map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}</select></Field>
          <Field label="Identifier" hint="Unique within the client and type"><input value={value} onChange={(e) => setValue(e.target.value)} placeholder={KINDS[kind]?.placeholder} className={INPUT} required /></Field>
        </div>
        <Field label="Name"><input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="A short human name" className={INPUT} /></Field>
        <Field label="Description"><textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={2} className={INPUT} /></Field>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Environment"><select value={environment} onChange={(e) => setEnvironment(e.target.value)} className={INPUT}>{ENVIRONMENTS.map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Criticality"><select value={criticality} onChange={(e) => setCriticality(e.target.value)} className={INPUT}>{CRITICALITY.map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Owner"><input value={owner} onChange={(e) => setOwner(e.target.value)} className={INPUT} /></Field>
        </div>
        {save.isError && <p className="text-sm text-red-300">{(save.error as Error).message}</p>}
        <div className="flex justify-end gap-2 pt-1">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-sm text-zinc-400 hover:text-white">Cancel</button>
          <button disabled={save.isPending || !value.trim() || !clientId} className="rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25 disabled:opacity-40">Add asset</button>
        </div>
      </form>
    </Modal>
  )
}

export function AddAccountDialog({ clients, defaultClient, onClose }: { clients: Client[]; defaultClient?: number; onClose: () => void }) {
  const qc = useQueryClient()
  const [clientId, setClientId] = useState(defaultClient ?? clients[0]?.id ?? 0)
  const [kind, setKind] = useState('cloud')
  const [provider, setProvider] = useState('aws')
  const [name, setName] = useState('')
  const [externalId, setExternalId] = useState('')
  const [region, setRegion] = useState('')
  const [description, setDescription] = useState('')
  const save = useMutation({
    mutationFn: () => api.createAccount({ client_id: clientId, name: name.trim(), kind, provider: kind === 'onprem' ? 'onprem' : provider, external_id: externalId.trim(), region: region.trim(), description }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['accounts'] }); onClose() },
  })
  return (
    <Modal title="Add an account" onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); if (name.trim()) save.mutate() }} className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Client"><select value={clientId} onChange={(e) => setClientId(Number(e.target.value))} className={INPUT}>{clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></Field>
          <Field label="Type"><select value={kind} onChange={(e) => setKind(e.target.value)} className={INPUT}><option value="cloud">Cloud account</option><option value="onprem">On-prem site</option><option value="saas">SaaS (DNS, CDN…)</option></select></Field>
          {kind !== 'onprem' && <Field label="Provider"><select value={provider} onChange={(e) => setProvider(e.target.value)} className={INPUT}>{['aws', 'oci', 'gcp', 'azure', 'cloudflare', 'hostinger', 'other'].map((p) => <option key={p}>{p}</option>)}</select></Field>}
          <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} placeholder={kind === 'onprem' ? 'Delhi DC' : 'AWS prod (ap-south-1)'} className={INPUT} required /></Field>
          <Field label={kind === 'onprem' ? 'Site ID' : 'Account / tenancy ID'}><input value={externalId} onChange={(e) => setExternalId(e.target.value)} className={INPUT} /></Field>
          <Field label={kind === 'onprem' ? 'Location' : 'Region'}><input value={region} onChange={(e) => setRegion(e.target.value)} className={INPUT} /></Field>
        </div>
        <Field label="Description"><textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={2} className={INPUT} /></Field>
        {save.isError && <p className="text-sm text-red-300">{(save.error as Error).message}</p>}
        <div className="flex justify-end gap-2 pt-1">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-sm text-zinc-400 hover:text-white">Cancel</button>
          <button disabled={save.isPending || !name.trim()} className="rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25 disabled:opacity-40">Add account</button>
        </div>
      </form>
    </Modal>
  )
}

// AssetList: assets grouped by layer (applications & APIs, compute, data,
// network, DNS, code), each row opening the asset's page.
export function AssetList({ assets, empty = 'No assets.' }: { assets: Asset[]; empty?: string }) {
  if (assets.length === 0) return <p className="px-5 py-4 text-sm text-zinc-500">{empty}</p>
  return (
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
  )
}

export function AssetRow({ a }: { a: Asset }) {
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
