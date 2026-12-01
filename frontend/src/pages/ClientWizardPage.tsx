import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, ArrowRight, Check } from 'lucide-react'
import { useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { Empty, Loading } from '../components/AttackKit'
import { ClientShell } from '../components/ClientKit'
import { Field, INPUT } from '../components/InventoryKit'
import { useAuth } from '../lib/auth'
import { useOrigin } from '../lib/origin'
import { Accounts, Inventory, Monitoring, People } from './ClientDetailPage'

// New client wizard: details → accounts → inventory → access → monitoring.
// The client is created on the first step, so leaving half-way loses
// nothing: the client page's checklist picks up where it stopped. ?id and
// ?step keep the place.

const STEPS = [
  { key: 'details', title: 'Details', hint: 'Who the client is and what the work covers.' },
  { key: 'accounts', title: 'Accounts', hint: 'Cloud accounts, on-prem sites and SaaS (DNS, CDN) the client uses.' },
  { key: 'inventory', title: 'Inventory', hint: 'Add the first assets now, or later in bulk with an import.' },
  { key: 'access', title: 'Access', hint: 'Who on your team works on this client.' },
  { key: 'monitoring', title: 'Monitoring', hint: 'Scan the endpoints and decide where alerts go.' },
]

export function ClientWizardPage() {
  useOrigin('New client')
  const { can } = useAuth()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [params, setParams] = useSearchParams()
  const id = Number(params.get('id') ?? 0)
  const step = Math.min(STEPS.length - 1, Math.max(0, Number(params.get('step') ?? 0)))
  const go = (s: number, cid = id) => setParams({ ...(cid ? { id: String(cid) } : {}), step: String(s) })
  const ov = useQuery({ queryKey: ['client-overview', id], queryFn: () => api.clientOverview(id), enabled: id > 0 })

  const [name, setName] = useState('')
  const [engagement, setEngagement] = useState('')
  const [contactName, setContactName] = useState('')
  const [contactEmail, setContactEmail] = useState('')
  const [scope, setScope] = useState('')
  const [startedOn, setStartedOn] = useState(new Date().toISOString().slice(0, 10))
  const create = useMutation({
    mutationFn: () => api.createClientFull({ name: name.trim(), engagement, contact_name: contactName, contact_email: contactEmail, scope, started_on: startedOn || null, status: 'onboarding' }),
    onSuccess: (c) => { qc.invalidateQueries({ queryKey: ['clients'] }); go(1, c.id) },
  })

  if (!can('admin')) return <ClientShell title="New client"><Empty>Only admins can create clients.</Empty></ClientShell>
  const o = ov.data
  const finish = () => navigate(o ? `/clients/${o.client.slug}` : '/clients')

  return (
    <ClientShell title={o ? `Onboarding ${o.client.name}` : 'New client'} subtitle={STEPS[step].hint} crumbs={[{ label: 'New client' }]}>
      <ol className="flex flex-wrap gap-2">
        {STEPS.map((s, i) => (
          <li key={s.key}>
            <button disabled={!id && i > 0} onClick={() => go(i)} className={`inline-flex items-center gap-2 rounded-lg px-3 py-2 text-sm ring-1 disabled:opacity-40 ${i === step ? 'bg-cyan-500/15 text-white ring-cyan-400/50' : i < step || (id && i === 0) ? 'text-emerald-200 ring-emerald-500/30' : 'text-zinc-400 ring-zinc-800'}`}>
              <span className={`flex h-5 w-5 items-center justify-center rounded-full text-[11px] ${i < step || (id && i === 0) ? 'bg-emerald-500/20' : 'bg-zinc-800'}`}>{i < step || (id && i === 0) ? <Check className="h-3 w-3" /> : i + 1}</span>
              {s.title}
            </button>
          </li>
        ))}
      </ol>

      {step === 0 && (
        id && o ? <Empty>{o.client.name} is created. Edit its details on the client page, or continue.</Empty> : (
          <form onSubmit={(e) => { e.preventDefault(); if (name.trim()) create.mutate() }} className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-900/40 p-5">
            <div className="grid gap-3 md:grid-cols-2">
              <Field label="Client name"><input value={name} onChange={(e) => setName(e.target.value)} placeholder="Suzuki Digital" className={INPUT} required autoFocus /></Field>
              <Field label="Started on"><input type="date" value={startedOn} onChange={(e) => setStartedOn(e.target.value)} className={INPUT} /></Field>
            </div>
            <Field label="Engagement" hint="What the work is"><input value={engagement} onChange={(e) => setEngagement(e.target.value)} placeholder="Infrastructure security" className={INPUT} /></Field>
            <div className="grid gap-3 md:grid-cols-2">
              <Field label="Contact person"><input value={contactName} onChange={(e) => setContactName(e.target.value)} className={INPUT} /></Field>
              <Field label="Contact email"><input type="email" value={contactEmail} onChange={(e) => setContactEmail(e.target.value)} className={INPUT} /></Field>
            </div>
            <Field label="Scope" hint="What is in scope (and out of it)"><textarea value={scope} onChange={(e) => setScope(e.target.value)} rows={3} className={INPUT} /></Field>
            {create.isError && <p className="text-sm text-red-300">{(create.error as Error).message}</p>}
            <div className="flex justify-end"><button disabled={create.isPending || !name.trim()} className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25 disabled:opacity-40">Create and continue<ArrowRight className="h-4 w-4" /></button></div>
          </form>
        )
      )}

      {step > 0 && (!o ? <Loading /> : (
        <>
          {step === 1 && <Accounts o={o} />}
          {step === 2 && <Inventory o={o} />}
          {step === 3 && <People o={o} />}
          {step === 4 && <Monitoring o={o} />}
        </>
      ))}

      {id > 0 && (
        <div className="flex items-center justify-between border-t border-zinc-800 pt-4">
          <button onClick={() => go(step - 1)} disabled={step === 0} className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm text-zinc-400 hover:text-white disabled:opacity-30"><ArrowLeft className="h-4 w-4" />Back</button>
          <div className="flex gap-2">
            <button onClick={finish} className="rounded-lg px-3 py-2 text-sm text-zinc-400 hover:text-white">Finish later</button>
            {step < STEPS.length - 1
              ? <button onClick={() => go(step + 1)} className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25">Next<ArrowRight className="h-4 w-4" /></button>
              : <button onClick={finish} className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/15 px-4 py-2 text-sm font-medium text-emerald-100 ring-1 ring-emerald-400/40 hover:bg-emerald-500/25"><Check className="h-4 w-4" />Open client</button>}
          </div>
        </div>
      )}
    </ClientShell>
  )
}
