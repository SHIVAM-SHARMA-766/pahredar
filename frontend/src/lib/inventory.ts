import { AppWindow, Box, Boxes, Cable, Cloud, Container, Database, FileBadge, FolderGit2, Globe, HardDrive, Network, Package, Server, Webhook } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { Tone } from './attack'

// Inventory vocabulary: asset kinds grouped into layers, how relations read
// from either end, and the colours of environment, criticality and status.

export type Layer = 'apps' | 'compute' | 'data' | 'network' | 'dns' | 'code' | 'other'

export const LAYERS: { key: Layer; label: string; hint: string }[] = [
  { key: 'apps', label: 'Applications & APIs', hint: 'What users and clients reach' },
  { key: 'compute', label: 'Compute', hint: 'Where the software runs' },
  { key: 'data', label: 'Data & storage', hint: 'Databases and buckets' },
  { key: 'network', label: 'Network', hint: 'Networks, IPs and firewalls' },
  { key: 'dns', label: 'DNS & domains', hint: 'Names and records' },
  { key: 'code', label: 'Code', hint: 'Repositories the apps are built from' },
  { key: 'other', label: 'Other', hint: '' },
]

export const KINDS: Record<string, { label: string; plural: string; icon: LucideIcon; tone: Tone; layer: Layer; placeholder: string }> = {
  application: { label: 'Application', plural: 'Applications', icon: AppWindow, tone: 'sky', layer: 'apps', placeholder: 'https://app.example.com' },
  api: { label: 'API', plural: 'APIs', icon: Webhook, tone: 'violet', layer: 'apps', placeholder: 'https://example.com/api' },
  url: { label: 'URL', plural: 'URLs', icon: Cable, tone: 'indigo', layer: 'apps', placeholder: 'https://example.com/login' },
  compute: { label: 'Compute', plural: 'VMs & servers', icon: Server, tone: 'amber', layer: 'compute', placeholder: 'instance ID or hostname' },
  container: { label: 'Container', plural: 'Containers', icon: Container, tone: 'orange', layer: 'compute', placeholder: 'cluster/namespace/workload' },
  database: { label: 'Database', plural: 'Databases', icon: Database, tone: 'emerald', layer: 'data', placeholder: 'database ID or DSN (no password)' },
  storage: { label: 'Storage', plural: 'Buckets & storage', icon: HardDrive, tone: 'teal', layer: 'data', placeholder: 's3://bucket or oci://bucket' },
  network: { label: 'Network', plural: 'Networks', icon: Network, tone: 'cyan', layer: 'network', placeholder: 'VPC / VCN ID' },
  ip: { label: 'IP address', plural: 'IP addresses', icon: Boxes, tone: 'red', layer: 'network', placeholder: '203.0.113.10' },
  domain: { label: 'Domain', plural: 'Domains', icon: Globe, tone: 'blue', layer: 'dns', placeholder: 'app.example.com' },
  dns_record: { label: 'DNS record', plural: 'DNS records', icon: FileBadge, tone: 'fuchsia', layer: 'dns', placeholder: 'app.example.com A' },
  certificate: { label: 'Certificate', plural: 'Certificates', icon: FileBadge, tone: 'pink', layer: 'dns', placeholder: 'CN / serial' },
  repo: { label: 'Repository', plural: 'Repositories', icon: FolderGit2, tone: 'zinc', layer: 'code', placeholder: 'github.com/org/repo' },
  product: { label: 'Product', plural: 'Products', icon: Package, tone: 'zinc', layer: 'other', placeholder: 'vendor product version' },
  other: { label: 'Other', plural: 'Other', icon: Box, tone: 'zinc', layer: 'other', placeholder: '' },
}
export const kindMeta = (k: string) => KINDS[k] ?? KINDS.other

// How a relation reads from its source ("out") and from its target ("in").
export const RELATIONS: Record<string, { out: string; in: string }> = {
  runs_on: { out: 'Runs on', in: 'Hosts' },
  resolves_to: { out: 'Resolves to', in: 'Resolved from' },
  served_at: { out: 'Served at', in: 'Serves' },
  exposes: { out: 'Exposes', in: 'Exposed by' },
  part_of: { out: 'Part of', in: 'Includes' },
  uses: { out: 'Uses', in: 'Used by' },
  stores_data_in: { out: 'Stores data in', in: 'Holds data for' },
  backs_up_to: { out: 'Backs up to', in: 'Holds backups of' },
  in_network: { out: 'In network', in: 'Contains' },
  built_from: { out: 'Built from', in: 'Builds' },
  depends_on: { out: 'Depends on', in: 'Needed by' },
  attached_to: { out: 'Attached to', in: 'Has' },
  deploys_from: { out: 'Deploys from', in: 'Deploy source for' },
}
export const relationLabel = (kind: string, dir: 'out' | 'in') => RELATIONS[kind]?.[dir] ?? kind.replace(/_/g, ' ')

export const ENVIRONMENTS = ['production', 'staging', 'development', 'shared']
export const CRITICALITY = ['critical', 'high', 'medium', 'low']
export const STATUSES = ['active', 'planned', 'deprecated', 'retired']

export const ENV_TONE: Record<string, Tone> = { production: 'red', staging: 'amber', development: 'sky', shared: 'violet' }
export const CRIT_TONE: Record<string, Tone> = { critical: 'red', high: 'orange', medium: 'amber', low: 'zinc' }
export const STATUS_TONE: Record<string, Tone> = { active: 'emerald', planned: 'sky', deprecated: 'amber', retired: 'zinc' }

export const PROVIDERS: Record<string, { label: string; icon: LucideIcon }> = {
  oci: { label: 'Oracle Cloud', icon: Cloud },
  aws: { label: 'AWS', icon: Cloud },
  gcp: { label: 'Google Cloud', icon: Cloud },
  azure: { label: 'Azure', icon: Cloud },
  hostinger: { label: 'Hostinger', icon: Globe },
  cloudflare: { label: 'Cloudflare', icon: Globe },
  onprem: { label: 'On-prem', icon: Server },
}
export const providerMeta = (p: string, kind?: string) => PROVIDERS[p] ?? { label: p || (kind === 'onprem' ? 'On-prem' : 'Other'), icon: kind === 'onprem' ? Server : Cloud }

export const ACCOUNT_KIND: Record<string, string> = { cloud: 'Cloud account', onprem: 'On-prem', saas: 'SaaS' }

// verifiedState: when the record was last confirmed true; older than 90
// days is due for review.
export function verifiedState(at?: string): { label: string; tone: Tone } {
  if (!at) return { label: 'never verified', tone: 'zinc' }
  const days = (Date.now() - new Date(at).getTime()) / 86_400_000
  return days > 90 ? { label: 'review due', tone: 'amber' } : { label: 'verified', tone: 'emerald' }
}

// humanKey turns an attribute key into a label: "memory_gb" → "Memory (GB)".
export function humanKey(k: string) {
  const unit = k.match(/_(gb|mb|ms|ip)$/)
  const base = k.replace(/_(gb|mb|ms)$/, '').replace(/_/g, ' ')
  const label = base.charAt(0).toUpperCase() + base.slice(1)
  return unit && unit[1] !== 'ip' ? `${label} (${unit[1].toUpperCase()})` : label.replace(/\bip\b/i, 'IP').replace(/\bocpus\b/i, 'OCPUs').replace(/\bapi\b/i, 'API').replace(/\btls\b/i, 'TLS').replace(/\bcaa\b/i, 'CAA').replace(/\bspf\b/i, 'SPF').replace(/\bdmarc\b/i, 'DMARC').replace(/\bhsts\b/i, 'HSTS')
}
