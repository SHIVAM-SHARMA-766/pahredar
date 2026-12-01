import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { UploadCloud } from 'lucide-react'
import { useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { api, ApiError } from '../api/client'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// SbomPage is the supply-chain module: upload a CycloneDX SBOM to scan its
// components against OSV, and review previously scanned SBOMs.

export function SbomPage() {
  const qc = useQueryClient()
  const nav = useNavigate()
  const list = useQuery({ queryKey: ['sboms'], queryFn: () => api.sboms() })
  const clients = useQuery({ queryKey: ['clients-for-sbom'], queryFn: () => api.clients(), retry: false })

  const fileRef = useRef<HTMLInputElement>(null)
  const [content, setContent] = useState('')
  const [name, setName] = useState('')
  const [clientId, setClientId] = useState('')
  const [fileErr, setFileErr] = useState('')

  const upload = useMutation({
    mutationFn: () => api.uploadSbom(content, name || 'SBOM', clientId ? Number(clientId) : undefined),
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ['sboms'] })
      nav(`/sbom/${d.id}`)
    },
  })

  function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    setFileErr('')
    const f = e.target.files?.[0]
    if (!f) return
    if (!name) setName(f.name.replace(/\.json$/i, ''))
    const reader = new FileReader()
    reader.onload = () => setContent(String(reader.result ?? ''))
    reader.onerror = () => setFileErr('Could not read the file.')
    reader.readAsText(f)
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="SBOM scanner"
        subtitle="Upload a CycloneDX SBOM to scan every component against the OSV database of open-source vulnerabilities. Results are stored so a client's dependency risk can be reviewed over time."
      />

      <Card title="Scan a new SBOM">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <input ref={fileRef} type="file" accept=".json,application/json" onChange={onFile} className="hidden" />
            <button onClick={() => fileRef.current?.click()} className="inline-flex items-center gap-2 rounded-lg border border-zinc-700 px-3 py-1.5 text-sm text-zinc-200 hover:bg-zinc-800">
              <UploadCloud className="h-4 w-4" /> Choose CycloneDX file…
            </button>
            {content && <span className="text-xs text-emerald-300">{(content.length / 1024).toFixed(0)} KB loaded</span>}
          </div>
          <div className="flex flex-wrap gap-3">
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name (e.g. web-app prod)" className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600" />
            {clients.data && clients.data.items.length > 0 && (
              <select value={clientId} onChange={(e) => setClientId(e.target.value)} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-300">
                <option value="">No client</option>
                {clients.data.items.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
              </select>
            )}
            <button
              disabled={!content || upload.isPending}
              onClick={() => upload.mutate()}
              className="rounded-lg bg-cyan-500/15 px-4 py-1.5 text-sm font-medium text-cyan-200 ring-1 ring-cyan-400/30 hover:bg-cyan-500/25 disabled:opacity-40"
            >
              {upload.isPending ? 'Scanning…' : 'Scan'}
            </button>
          </div>
          {fileErr && <p className="text-xs text-red-300">{fileErr}</p>}
          {upload.isError && <p className="text-xs text-red-300">{upload.error instanceof ApiError ? upload.error.message : 'Upload failed'}</p>}
          <p className="text-xs text-zinc-500">Export a CycloneDX JSON SBOM with Syft, Trivy, cdxgen or your build tool, then upload it here.</p>
        </div>
      </Card>

      <Card title={list.data ? `Scanned SBOMs (${list.data.items.length})` : 'Scanned SBOMs'}>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : list.data!.items.length === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">No SBOMs scanned yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-zinc-800 text-left text-xs text-zinc-500">
                  <th className="py-2 pr-3 font-medium">Name</th>
                  <th className="py-2 pr-3 font-medium">Client</th>
                  <th className="py-2 pr-3 font-medium">Components</th>
                  <th className="py-2 pr-3 font-medium">Vulnerable</th>
                  <th className="py-2 pr-3 font-medium">Vulns</th>
                  <th className="py-2 font-medium">Scanned</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800">
                {list.data!.items.map((b) => (
                  <tr key={b.id} className="hover:bg-zinc-900/50">
                    <td className="py-2 pr-3"><Link to={`/sbom/${b.id}`} className="font-medium text-cyan-300 hover:text-cyan-200">{b.name}</Link></td>
                    <td className="py-2 pr-3 text-zinc-400">{b.client_name ?? '—'}{b.asset_id && <> · <Link to={`/inventory/${b.asset_id}`} className="text-cyan-300 hover:text-cyan-200">{b.asset_label ?? 'asset'}</Link></>}{b.version && <span className="ml-1 font-mono text-xs text-zinc-600">{b.version}</span>}</td>
                    <td className="py-2 pr-3 text-zinc-300">{b.component_count}</td>
                    <td className="py-2 pr-3">{b.vulnerable_count > 0 ? <Tag tone="red">{b.vulnerable_count}</Tag> : <span className="text-zinc-500">0</span>}</td>
                    <td className="py-2 pr-3 text-zinc-300">{b.vuln_count}</td>
                    <td className="py-2 text-xs text-zinc-500">{new Date(b.created_at).toLocaleDateString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}
