import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, BadgeCheck, ExternalLink, FileText, History, Link2, Loader2, Package, Pencil, Radar, ShieldAlert, Trash2, Upload } from 'lucide-react'
import type { ReactNode } from 'react'
import { useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { api } from '../api/client'
import type { Asset, AssetDoc, AssetLink, ScanTech } from '../api/types'
import { ErrorPanel, IconTile, Loading, Panel, SectionTabs, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { AttackSurface } from '../components/AttackSurface'
import { Dependencies } from '../components/Dependencies'
import { Gauge } from '../components/Gauge'
import { ClientShell } from '../components/ClientKit'
import { Field, INPUT, Pill } from '../components/InventoryKit'
import { Tag } from '../components/ui'
import { TONE } from '../lib/attack'
import { useAuth } from '../lib/auth'
import { fmtDateTime, productPath, relativeTime } from '../lib/format'
import { CRIT_TONE, CRITICALITY, ENV_TONE, ENVIRONMENTS, humanKey, kindMeta, providerMeta, relationLabel, RELATIONS, STATUS_TONE, STATUSES, verifiedState } from '../lib/inventory'
import { useOrigin } from '../lib/origin'

// Asset detail: the asset as a document — what it is, who owns it, its
// details, what it is connected to, its SBOMs, its security posture and
// every change made to it.

const SCANNABLE = new Set(['domain', 'url', 'ip'])

export function AssetDetailPage() {
  const { id = '' } = useParams()
  const assetId = Number(id)
  const qc = useQueryClient()
  const canEdit = useAuth().can('operator')
  const asset = useQuery({ queryKey: ['asset', assetId], queryFn: () => api.getAsset(assetId) })
  const accounts = useQuery({ queryKey: ['accounts'], queryFn: api.accounts })
  const clients = useQuery({ queryKey: ['clients'], queryFn: api.clients })
  const links = useQuery({ queryKey: ['asset-links', assetId], queryFn: () => api.assetLinks(assetId) })
  const sboms = useQuery({ queryKey: ['asset-sboms', assetId], queryFn: () => api.assetSboms(assetId) })
  const history = useQuery({ queryKey: ['asset-history', assetId], queryFn: () => api.assetHistory(assetId) })
  useOrigin(asset.data?.label || asset.data?.value)
  const [editing, setEditing] = useState(false)
  const verify = useMutation({ mutationFn: () => api.verifyAsset(assetId), onSuccess: () => { qc.invalidateQueries({ queryKey: ['asset', assetId] }); qc.invalidateQueries({ queryKey: ['asset-history', assetId] }) } })

  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: FileText },
    { key: 'relations', label: 'Relations', icon: Link2, count: links.data?.items.length },
    { key: 'sbom', label: 'SBOM', icon: Package, count: sboms.data?.items.length },
    { key: 'security', label: 'Security', icon: ShieldAlert, count: asset.data ? asset.data.cve_count : undefined },
    { key: 'history', label: 'History', icon: History, count: history.data?.items.length },
  ]
  const [tab, setTab] = useTab(tabs)

  if (asset.isPending) return <ClientShell title="Asset"><Loading /></ClientShell>
  if (asset.isError) return <ClientShell title="Asset"><ErrorPanel error={asset.error} /></ClientShell>
  const a = asset.data
  const m = kindMeta(a.kind)
  const client = clients.data?.items.find((c) => c.id === a.client_id)
  const account = accounts.data?.items.find((x) => x.id === a.account_id)
  const v = verifiedState(a.verified_at)

  return (
    <ClientShell
      title={client?.name ?? 'Asset'}
      subtitle={account ? `${account.name} — ${providerMeta(account.provider, account.kind).label}` : client?.engagement}
      crumbs={[
        ...(client ? [{ label: client.name, to: `/clients/${client.slug}` }] : []),
        ...(client ? [account ? { label: account.name, to: `/clients/${client.slug}/accounts/${account.id}` } : { label: 'No account', to: `/clients/${client.slug}/accounts/none` }] : []),
        { label: a.label || a.value },
      ]}
    >
      {/* Header */}
      <div className="flex flex-col gap-5 rounded-xl border border-zinc-800 bg-gradient-to-br from-zinc-900/80 to-zinc-950 p-5 sm:flex-row">
        <IconTile icon={m.icon} tone={m.tone} size="xl" />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-2xl font-bold tracking-tight text-white">{a.label || a.value}</h1>
            <Pill tone={m.tone}>{m.label}</Pill>
            {a.environment && <Pill tone={ENV_TONE[a.environment] ?? 'zinc'}>{a.environment}</Pill>}
            {a.criticality && <Pill tone={CRIT_TONE[a.criticality] ?? 'zinc'}>{a.criticality} criticality</Pill>}
            <Pill tone={STATUS_TONE[a.status] ?? 'zinc'}>{a.status}</Pill>
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs break-all text-zinc-400">
            {a.value}
            {/^https?:\/\//.test(a.value) && <a href={a.value} target="_blank" rel="noreferrer" className="text-zinc-500 hover:text-white"><ExternalLink className="h-3.5 w-3.5" /></a>}
          </div>
          {a.description && <p className="mt-2 max-w-3xl text-sm leading-relaxed text-zinc-300">{a.description}</p>}
          <div className="mt-3 flex flex-wrap gap-1.5">{a.tags.map((t) => <span key={t} className="rounded-md bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-300">{t}</span>)}</div>
        </div>
        <div className="flex shrink-0 flex-row gap-2 sm:flex-col sm:items-end">
          <span className={`text-xs ${TONE[v.tone].text}`} title={a.verified_at ? fmtDateTime(a.verified_at) : undefined}>{a.verified_at ? `Verified ${relativeTime(a.verified_at)}` : 'Never verified'}</span>
          {canEdit && (
            <div className="flex gap-2">
              <button onClick={() => verify.mutate()} disabled={verify.isPending} className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs text-emerald-200 ring-1 ring-emerald-500/30 hover:bg-emerald-500/10 disabled:opacity-40"><BadgeCheck className="h-3.5 w-3.5" />Mark verified</button>
              <button onClick={() => { setEditing(true); setTab('overview') }} className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25"><Pencil className="h-3.5 w-3.5" />Edit</button>
            </div>
          )}
        </div>
      </div>

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (editing ? <EditDoc a={a} onDone={() => setEditing(false)} /> : <Overview a={a} accountName={account?.name} accountProvider={account ? providerMeta(account.provider, account.kind).label : undefined} links={links.data?.items ?? []} />)}
      {tab === 'relations' && <Relations a={a} links={links.data?.items ?? []} canEdit={canEdit} />}
      {tab === 'sbom' && <Sboms a={a} canEdit={canEdit} />}
      {tab === 'security' && <Security a={a} canEdit={canEdit} />}
      {tab === 'history' && (
        <Panel title="Change history" icon={History} flush>
          {(history.data?.items.length ?? 0) === 0 ? <p className="px-5 py-4 text-sm text-zinc-500">No changes recorded.</p> : (
            <ol className="divide-y divide-zinc-800/60">
              {history.data!.items.map((c, i) => (
                <li key={i} className="flex gap-4 px-5 py-2.5 text-sm">
                  <span className="w-36 shrink-0 text-xs text-zinc-500" title={fmtDateTime(c.at)}>{relativeTime(c.at)}</span>
                  <span className="w-24 shrink-0 truncate text-xs text-zinc-400">{c.actor || '—'}</span>
                  <span className="min-w-0 flex-1 text-zinc-300">{changeText(c.field, c.old, c.new)}</span>
                </li>
              ))}
            </ol>
          )}
        </Panel>
      )}
    </ClientShell>
  )
}

function changeText(field: string, old: string, nw: string): ReactNode {
  if (field === 'created') return <>Created <span className="text-zinc-500">({nw || 'manual'})</span></>
  if (field === 'verified') return 'Marked verified'
  if (field === 'link') return nw ? <>Linked: <code className="text-xs text-zinc-400">{nw}</code></> : <>Unlinked: <code className="text-xs text-zinc-400">{old}</code></>
  const short = (s: string) => (s.length > 80 ? `${s.slice(0, 80)}…` : s || '∅')
  return <>Changed <b className="font-medium text-zinc-100">{field}</b>: <span className="text-zinc-500 line-through">{short(old)}</span> → <span className="text-zinc-200">{short(nw)}</span></>
}

// --- overview -----------------------------------------------------------------

function Overview({ a, accountName, accountProvider, links }: { a: Asset; accountName?: string; accountProvider?: string; links: AssetLink[] }) {
  const attrs = a.attrs ?? {}
  const endpoints = Array.isArray(attrs.endpoints) ? (attrs.endpoints as string[]) : null
  const groups = attrs.endpoint_groups && typeof attrs.endpoint_groups === 'object' ? (attrs.endpoint_groups as Record<string, number>) : null
  const rest = Object.entries(attrs).filter(([k]) => k !== 'endpoints' && k !== 'endpoint_groups')
  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
      <div className="min-w-0 space-y-5">
        <Panel title="Details" icon={FileText} flush>
          {rest.length === 0 ? <p className="px-5 py-4 text-sm text-zinc-500">No details recorded. Edit the asset to add some.</p> : (
            <dl className="divide-y divide-zinc-800/60">
              {rest.map(([k, val]) => (
                <div key={k} className="grid gap-1 px-5 py-2.5 sm:grid-cols-[12rem_minmax(0,1fr)] sm:gap-4">
                  <dt className="text-xs text-zinc-500">{humanKey(k)}</dt>
                  <dd className="min-w-0 text-sm text-zinc-200"><Value v={val} /></dd>
                </div>
              ))}
            </dl>
          )}
        </Panel>
        {endpoints && <Endpoints endpoints={endpoints} groups={groups} />}
        {a.notes && (
          <Panel title="Notes" icon={Pencil}><p className="text-sm leading-relaxed whitespace-pre-line text-zinc-300">{a.notes}</p></Panel>
        )}
      </div>
      <div className="min-w-0 space-y-5">
        <Panel title="Ownership & lifecycle" icon={BadgeCheck}>
          <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 text-sm">
            {([
              ['Owner', a.owner || '—'],
              ['Environment', a.environment || '—'],
              ['Criticality', a.criticality || '—'],
              ['Status', a.status],
              ['Account', accountName ? `${accountName}${accountProvider ? ` (${accountProvider})` : ''}` : '—'],
              ['Recorded by', a.source],
              ['Created', relativeTime(a.created_at)],
              ['Last changed', relativeTime(a.updated_at)],
              ['Verified', a.verified_at ? relativeTime(a.verified_at) : 'never'],
            ] as [string, string][]).map(([k, v]) => <div key={k} className="contents"><dt className="text-zinc-500">{k}</dt><dd className="min-w-0 text-zinc-200">{v}</dd></div>)}
          </dl>
        </Panel>
        <Panel title="Connected to" icon={Link2} flush>
          {links.length === 0 ? <p className="px-5 py-4 text-sm text-zinc-500">No relations yet.</p> : (
            <ul className="divide-y divide-zinc-800/60">
              {links.slice(0, 10).map((l, i) => <LinkRow key={i} l={l} />)}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  )
}

function Value({ v }: { v: unknown }): ReactNode {
  if (v === null || v === undefined || v === '') return <span className="text-zinc-600">—</span>
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (typeof v === 'number') return <span className="tabular-nums">{v}</span>
  if (typeof v === 'string') return /^https?:\/\//.test(v) ? <a href={v} target="_blank" rel="noreferrer" className="break-all text-sky-300 hover:text-sky-200">{v}</a> : <span className="break-words">{v}</span>
  if (Array.isArray(v)) {
    if (v.every((x) => typeof x !== 'object')) return <span className="flex flex-wrap gap-1">{v.map((x, i) => <span key={i} className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-300">{String(x)}</span>)}</span>
    return <span className="space-y-1">{v.map((x, i) => <span key={i} className="block"><Value v={x} /></span>)}</span>
  }
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 rounded-lg bg-zinc-950/50 p-2 ring-1 ring-zinc-800">
      {Object.entries(v as Record<string, unknown>).map(([k, x]) => <div key={k} className="contents"><dt className="font-mono text-xs text-zinc-500">{k}</dt><dd className="min-w-0 text-xs"><Value v={x} /></dd></div>)}
    </dl>
  )
}

function Endpoints({ endpoints, groups }: { endpoints: string[]; groups: Record<string, number> | null }) {
  const [q, setQ] = useState('')
  const [g, setG] = useState('')
  const list = endpoints.filter((e) => (!g || e.split(' ')[1].startsWith(g + '/') || e.split(' ')[1] === g) && (!q || e.toLowerCase().includes(q.toLowerCase())))
  const methodTone: Record<string, string> = { GET: 'bg-emerald-500/15 text-emerald-300', POST: 'bg-amber-500/15 text-amber-300', PUT: 'bg-sky-500/15 text-sky-300', PATCH: 'bg-violet-500/15 text-violet-300', DELETE: 'bg-red-500/15 text-red-300' }
  return (
    <Panel title={`Endpoints (${endpoints.length})`} icon={Link2} flush action={<input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter…" className="w-40 rounded-md border border-zinc-800 bg-zinc-950 px-2 py-1 text-xs text-zinc-200 focus:outline-none" />}>
      {groups && (
        <div className="flex flex-wrap gap-1.5 border-b border-zinc-800/70 px-5 py-2.5">
          <button onClick={() => setG('')} className={`rounded-md px-2 py-0.5 text-[11px] ${!g ? 'bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-400/40' : 'text-zinc-400 ring-1 ring-zinc-800'}`}>all</button>
          {Object.entries(groups).sort((x, y) => y[1] - x[1]).map(([k, n]) => (
            <button key={k} onClick={() => setG(g === k ? '' : k)} className={`rounded-md px-2 py-0.5 font-mono text-[11px] ${g === k ? 'bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-400/40' : 'text-zinc-400 ring-1 ring-zinc-800 hover:text-zinc-200'}`}>{k} <span className="text-zinc-600">{n}</span></button>
          ))}
        </div>
      )}
      <ul className="max-h-96 divide-y divide-zinc-800/50 overflow-y-auto">
        {list.map((e) => {
          const [method, path] = e.split(' ')
          return <li key={e} className="flex items-center gap-3 px-5 py-1.5"><span className={`w-14 shrink-0 rounded px-1.5 py-px text-center font-mono text-[10px] font-bold ${methodTone[method] ?? 'bg-zinc-800 text-zinc-300'}`}>{method}</span><code className="min-w-0 truncate font-mono text-xs text-zinc-300">{path}</code></li>
        })}
      </ul>
    </Panel>
  )
}

// --- edit ---------------------------------------------------------------------

function EditDoc({ a, onDone }: { a: Asset; onDone: () => void }) {
  const qc = useQueryClient()
  const accounts = useQuery({ queryKey: ['accounts'], queryFn: api.accounts })
  const [doc, setDoc] = useState<AssetDoc>({ account_id: a.account_id ?? null, label: a.label, description: a.description, environment: a.environment, owner: a.owner, criticality: a.criticality, status: a.status, tags: a.tags, attrs: a.attrs ?? {}, notes: a.notes })
  const [attrsText, setAttrsText] = useState(JSON.stringify(a.attrs ?? {}, null, 2))
  const [tags, setTags] = useState(a.tags.join(', '))
  const attrsErr = useMemo(() => { try { const v = JSON.parse(attrsText || '{}'); return typeof v === 'object' && !Array.isArray(v) ? '' : 'Must be a JSON object' } catch (e) { return (e as Error).message } }, [attrsText])
  const save = useMutation({
    mutationFn: () => api.updateAsset(a.id, { ...doc, tags: tags.split(',').map((t) => t.trim()).filter(Boolean), attrs: JSON.parse(attrsText || '{}') }),
    onSuccess: () => { for (const k of ['asset', 'asset-history']) qc.invalidateQueries({ queryKey: [k, a.id] }); qc.invalidateQueries({ queryKey: ['assets'] }); onDone() },
  })
  const up = (k: keyof AssetDoc) => (e: { target: { value: string } }) => setDoc({ ...doc, [k]: e.target.value })
  return (
    <Panel title="Edit asset" icon={Pencil}>
      <form onSubmit={(e) => { e.preventDefault(); if (!attrsErr) save.mutate() }} className="space-y-4">
        <div className="grid gap-3 md:grid-cols-2">
          <Field label="Name"><input value={doc.label} onChange={up('label')} className={INPUT} /></Field>
          <Field label="Account"><select value={doc.account_id ?? 0} onChange={(e) => setDoc({ ...doc, account_id: Number(e.target.value) || null })} className={INPUT}><option value={0}>— none —</option>{(accounts.data?.items ?? []).filter((x) => x.client_id === a.client_id).map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</select></Field>
        </div>
        <Field label="Description"><textarea value={doc.description} onChange={up('description')} rows={3} className={INPUT} /></Field>
        <div className="grid gap-3 md:grid-cols-4">
          <Field label="Environment"><select value={doc.environment} onChange={up('environment')} className={INPUT}><option value="">—</option>{ENVIRONMENTS.map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Criticality"><select value={doc.criticality} onChange={up('criticality')} className={INPUT}><option value="">—</option>{CRITICALITY.map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Status"><select value={doc.status} onChange={up('status')} className={INPUT}>{STATUSES.map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Owner"><input value={doc.owner} onChange={up('owner')} className={INPUT} /></Field>
        </div>
        <Field label="Tags" hint="Comma-separated"><input value={tags} onChange={(e) => setTags(e.target.value)} className={INPUT} /></Field>
        <Field label="Details (JSON)" hint={attrsErr || 'Type-specific details: shape, IPs, stack, endpoints…'}><textarea value={attrsText} onChange={(e) => setAttrsText(e.target.value)} rows={12} spellCheck={false} className={`${INPUT} font-mono text-xs ${attrsErr ? 'border-red-500/60' : ''}`} /></Field>
        <Field label="Notes"><textarea value={doc.notes} onChange={up('notes')} rows={4} className={INPUT} /></Field>
        {save.isError && <p className="text-sm text-red-300">{(save.error as Error).message}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onDone} className="rounded-lg px-4 py-2 text-sm text-zinc-400 hover:text-white">Cancel</button>
          <button disabled={save.isPending || !!attrsErr} className="rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25 disabled:opacity-40">Save changes</button>
        </div>
      </form>
    </Panel>
  )
}

// --- relations ----------------------------------------------------------------

function LinkRow({ l, onDelete }: { l: AssetLink; onDelete?: () => void }) {
  const m = kindMeta(l.other_kind)
  return (
    <li className="flex items-center gap-3 px-5 py-2">
      <span className="w-28 shrink-0 text-xs text-zinc-500">{relationLabel(l.kind, l.direction)}</span>
      <Link to={`/inventory/${l.other_id}`} className="flex min-w-0 flex-1 items-center gap-2 hover:text-white">
        <m.icon className={`h-4 w-4 shrink-0 ${TONE[m.tone].text}`} />
        <span className="min-w-0">
          <span className="block truncate text-sm text-zinc-200">{l.label || l.value}</span>
          {l.label && <span className="block truncate font-mono text-[11px] text-zinc-600">{l.value}</span>}
        </span>
      </Link>
      {onDelete && l.direction === 'out' && <button onClick={onDelete} title="Remove link" className="text-zinc-600 hover:text-red-300"><Trash2 className="h-3.5 w-3.5" /></button>}
    </li>
  )
}

function Relations({ a, links, canEdit }: { a: Asset; links: AssetLink[]; canEdit: boolean }) {
  const qc = useQueryClient()
  const assets = useQuery({ queryKey: ['assets'], queryFn: api.assets, enabled: canEdit })
  const [kind, setKind] = useState('runs_on')
  const [to, setTo] = useState(0)
  const refresh = () => { qc.invalidateQueries({ queryKey: ['asset-links', a.id] }); qc.invalidateQueries({ queryKey: ['asset-history', a.id] }) }
  const add = useMutation({ mutationFn: () => api.addAssetLink(a.id, { to_id: to, kind }), onSuccess: () => { setTo(0); refresh() } })
  const del = useMutation({ mutationFn: (l: AssetLink) => api.deleteAssetLink(a.id, l.other_id, l.kind), onSuccess: refresh })
  const groups = links.reduce<Record<string, AssetLink[]>>((m, l) => { const k = relationLabel(l.kind, l.direction); (m[k] ??= []).push(l); return m }, {})
  const candidates = (assets.data?.items ?? []).filter((x) => x.client_id === a.client_id && x.id !== a.id)
  return (
    <div className="space-y-5">
      {canEdit && (
        <form onSubmit={(e) => { e.preventDefault(); if (to) add.mutate() }} className="flex flex-wrap items-end gap-2 rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
          <span className="self-center text-sm text-zinc-300">{a.label || a.value}</span>
          <select value={kind} onChange={(e) => setKind(e.target.value)} className={`${INPUT} w-auto`}>{Object.entries(RELATIONS).map(([k, r]) => <option key={k} value={k}>{r.out.toLowerCase()}</option>)}</select>
          <select value={to} onChange={(e) => setTo(Number(e.target.value))} className={`${INPUT} min-w-[16rem] flex-1`}>
            <option value={0}>Choose an asset…</option>
            {candidates.map((x) => <option key={x.id} value={x.id}>{kindMeta(x.kind).label}: {x.label || x.value}</option>)}
          </select>
          <button disabled={!to || add.isPending} className="rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25 disabled:opacity-40">Link</button>
        </form>
      )}
      {links.length === 0 ? <p className="rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-6 text-center text-sm text-zinc-500">Not connected to anything yet.</p> : (
        <div className="grid gap-4 lg:grid-cols-2">
          {Object.entries(groups).map(([label, ls]) => (
            <Panel key={label} title={label} icon={ArrowRight} flush>
              <ul className="divide-y divide-zinc-800/60">{ls.map((l, i) => <LinkRow key={i} l={l} onDelete={canEdit ? () => del.mutate(l) : undefined} />)}</ul>
            </Panel>
          ))}
        </div>
      )}
    </div>
  )
}

// --- SBOM ---------------------------------------------------------------------

function Sboms({ a, canEdit }: { a: Asset; canEdit: boolean }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['asset-sboms', a.id], queryFn: () => api.assetSboms(a.id) })
  const [version, setVersion] = useState('')
  const upload = useMutation({
    mutationFn: async (f: File) => api.uploadSbom(await f.text(), `${a.label || a.value} SBOM`, a.client_id, a.id, version || new Date().toISOString().slice(0, 10)),
    onSuccess: () => { setVersion(''); qc.invalidateQueries({ queryKey: ['asset-sboms', a.id] }); qc.invalidateQueries({ queryKey: ['asset', a.id] }) },
  })
  const items = q.data?.items ?? []
  return (
    <div className="space-y-5">
      {canEdit && (
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 text-sm">
          <Upload className="h-4 w-4 text-cyan-400" />
          <span className="text-zinc-300">Add an SBOM (CycloneDX JSON)</span>
          <input value={version} onChange={(e) => setVersion(e.target.value)} placeholder="version / commit" className={`${INPUT} w-44`} />
          <label className="cursor-pointer rounded-lg bg-cyan-500/15 px-3 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25">
            {upload.isPending ? <Loader2 className="inline h-4 w-4 animate-spin" /> : 'Choose file'}
            <input type="file" accept=".json,application/json" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = '' }} />
          </label>
          <span className="text-xs text-zinc-500">Make one with <code className="text-zinc-400">trivy fs --format cyclonedx .</code> for an app, or <code className="text-zinc-400">trivy rootfs --format cyclonedx /</code> on a server.</span>
          {upload.isError && <span className="w-full text-red-300">{(upload.error as Error).message}</span>}
        </div>
      )}
      {items.length === 0 ? <p className="rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-6 text-center text-sm text-zinc-500">No SBOM for this asset yet.</p> : (
        <Panel title="SBOM versions" icon={Package} flush>
          <ul className="divide-y divide-zinc-800/60">
            {items.map((b, i) => (
              <li key={b.id}>
                <Link to={`/sbom/${b.id}`} className="flex flex-wrap items-center gap-4 px-5 py-3 hover:bg-zinc-800/30">
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-2 text-sm text-zinc-100">{b.name}{i === 0 && <Pill tone="emerald">latest</Pill>}</span>
                    <span className="text-xs text-zinc-500">{b.version ? <>version <code className="text-zinc-400">{b.version}</code> · </> : ''}{b.source || 'upload'} · {relativeTime(b.created_at)}</span>
                  </span>
                  <span className="text-sm text-zinc-300 tabular-nums">{b.component_count} <span className="text-xs text-zinc-500">components</span></span>
                  <span className={`text-sm tabular-nums ${b.vulnerable_count ? 'text-red-300' : 'text-emerald-300'}`}>{b.vulnerable_count ? `${b.vulnerable_count} vulnerable · ${b.vuln_count} advisories` : 'no known vulnerabilities'}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  )
}

// --- security (scans, matched CVEs, attack surface) ----------------------------

function Security({ a, canEdit }: { a: Asset; canEdit: boolean }) {
  const navigate = useNavigate()
  const history = useQuery({ queryKey: ['asset-scans', a.id], queryFn: () => api.assetScans(a.id) })
  const cves = useQuery({ queryKey: ['asset-cves', a.id], queryFn: () => api.assetCves(a.id) })
  const report = useQuery({ queryKey: ['scan-report', a.last_scan_id], queryFn: () => api.getScan(a.last_scan_id as number), enabled: !!a.last_scan_id })
  const scan = useMutation({ mutationFn: () => api.scanAsset(a.id), onSuccess: (r) => navigate(`/scan?job=${r.job_id}&target=${encodeURIComponent(a.value)}`) })
  const rep = report.data
  const findings = (rep?.findings ?? []).filter((f) => f.severity !== 'good')
  const scannable = SCANNABLE.has(a.kind)
  return (
    <div className="space-y-5">
      {scannable && canEdit && (
        <div className="flex items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 text-sm">
          <Radar className="h-4 w-4 text-cyan-400" />
          <span className="flex-1 text-zinc-300">{a.last_scanned_at ? `Last scanned ${relativeTime(a.last_scanned_at)}` : 'Not scanned yet'} — passive scan of TLS, headers, DNS and exposed technology.</span>
          <button onClick={() => scan.mutate()} disabled={scan.isPending} className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-3 py-1.5 text-sm text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25 disabled:opacity-40">{scan.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />}Scan now</button>
        </div>
      )}
      {!scannable && <p className="rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-4 text-sm text-zinc-500">This type is not scanned directly. Its exposure shows on the domains, URLs and IPs it is linked to, and its dependencies on the SBOM tab.</p>}
      {(a.kind === 'domain' || a.kind === 'url') && <AttackSurface assetId={a.id} canEdit={canEdit} />}
      {(a.kind === 'domain' || a.kind === 'url' || a.kind === 'repo') && <Dependencies assetId={a.id} canEdit={canEdit} />}
      {rep && (
        <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_20rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Technology & matched CVEs" icon={ShieldAlert}>
              {(rep.tech?.length ?? 0) === 0 ? <p className="text-sm text-zinc-500">No technology fingerprinted on the last scan.</p> : <ul className="space-y-3">{rep.tech.map((t) => <TechRow key={t.name + t.version} t={t} />)}</ul>}
            </Panel>
            <Panel title={`Security issues (${findings.length})`} icon={ShieldAlert}>
              {findings.length === 0 ? <p className="text-sm text-zinc-500">No issues on the last scan.</p> : (
                <ul className="space-y-1.5 text-sm">{findings.slice(0, 25).map((f, i) => <li key={i} className="flex gap-2"><span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${sevDot[f.severity] ?? 'bg-zinc-500'}`} /><span className="text-zinc-300">{f.title} <span className="text-xs text-zinc-600">· {f.category}</span></span></li>)}</ul>
              )}
            </Panel>
          </div>
          <div className="space-y-5">
            <Panel title="Latest scan"><Gauge value={rep.score} max={100} display={String(rep.score)} caption="score" color={gaugeStroke[rep.grade] ?? '#f87171'} risk={`Grade ${rep.grade}`} /></Panel>
            <Panel title={`Scan history (${history.data?.items.length ?? 0})`} flush>
              <ul className="divide-y divide-zinc-800/60 text-sm">{(history.data?.items ?? []).map((sc) => <li key={sc.id} className="flex justify-between px-5 py-2"><span className="text-zinc-500">{relativeTime(sc.created_at)}</span><span className="text-zinc-300">Grade {sc.grade} · {sc.score}</span></li>)}</ul>
            </Panel>
          </div>
        </div>
      )}
      {(cves.data?.items.length ?? 0) > 0 && (
        <Panel title={`Tracked CVEs (${cves.data!.items.length})`} icon={ShieldAlert}>
          <div className="flex flex-wrap gap-1.5">{cves.data!.items.map((c) => <Link key={c.cve_id} to={`/cves/${c.cve_id}`} className={`rounded px-1.5 py-0.5 font-mono text-xs ${c.kev ? 'bg-red-500/15 text-red-300 ring-1 ring-red-400/30 ring-inset' : 'bg-zinc-800 text-cyan-300'}`}>{c.cve_id}{c.kev && ' ⚠'}</Link>)}</div>
        </Panel>
      )}
    </div>
  )
}

function TechRow({ t }: { t: ScanTech }) {
  return (
    <li>
      <div className="flex flex-wrap items-baseline gap-2"><span className="font-medium text-zinc-100">{t.name}</span>{t.version && <span className="font-mono text-xs text-zinc-400">{t.version}</span>}<span className="text-xs text-zinc-600">{t.from}</span></div>
      {t.cves && (
        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">
          <Link to={productPath(t.cves.vendor, t.cves.product)} className="text-cyan-300 hover:text-cyan-200">{t.cves.total} CVEs for {t.cves.product}</Link>
          {t.cves.kev > 0 && <Tag tone="red">{t.cves.kev} in KEV</Tag>}
        </div>
      )}
    </li>
  )
}

const sevDot: Record<string, string> = { critical: 'bg-red-400', high: 'bg-orange-400', medium: 'bg-amber-400', low: 'bg-sky-400', info: 'bg-zinc-500' }
const gaugeStroke: Record<string, string> = { A: '#34d399', B: '#22d3ee', C: '#fbbf24', D: '#fb923c', F: '#f87171' }
