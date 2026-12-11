import type {
  Alert,
  Account,
  Asset,
  AssetChange,
  AssetCVE,
  AssetDoc,
  AssetLink,
  AssetRelation,
  AttackMapping,
  CapecPattern,
  CapecItem,
  ASVSRequirement,
  OpenCreTopic,
  CSFElement,
  FrameworkControl,
  FrameworkControlDetail,
  FrameworkDocument,
  FrameworkGuide,
  FrameworkMeta,
  MASVSControl,
  WSTGTest,
  CARAnalytic,
  KBStats,
  KBHit,
  ControlRef,
  ControlEntry,
  SbomSummary,
  SbomDetail,
  D3fendTechnique,
  D3fendDetail,
  Channel,
  Client,
  ClientOverview,
  OffboardResult,
  ClientProfile,
  CveDetail,
  CveLibrary,
  EscalationPolicy,
  EscalationStep,
  EasmSummary,
  EasmRecord,
  EasmRun,
  EasmChangeSet,
  IOCPage,
  IOCStats,
  IOCDetail,
  IOCFacets,
  AdvisoryPage,
  CWEItem,
  CWEDetail,
  AttackMatrix,
  AttackTechniqueDetail,
  AttackDomain,
  AttackEntityRow,
  AttackTechniqueRow,
  AttackGroup,
  AttackSoftware,
  AttackMitigationEntity,
  AttackCampaign,
  AttackDataSource,
  CveFacets,
  CveList,
  CveReports,
  DetectionRule,
  FeedArticle,
  FeedInfo,
  Incident,
  Me,
  NewsPage,
  ArticleFacets,
  ArticleDetail,
  OnCallSchedule,
  OnCallShift,
  NewsQuery,
  IPScanReport,
  ScanConfig,
  ScanJob,
  ScanReport,
  ScanSummary,
  Dashboard,
  ProductDetail,
  ProductSummary,
  RelatedGroup,
  Series,
  TrendingItem,
  Suppression,
  SyncStatus,
  SourceHealth,
  User,
  VendorDetail,
  VendorSummary,
} from './types'

export class ApiError extends Error {
  status: number

  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

import { requireAuth } from '../lib/auth'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json', ...(init?.headers as Record<string, string>) }
  // Send the session cookie; the SPA authenticates by account, not API key.
  const res = await fetch(path, { ...init, headers, credentials: 'include' })
  const body = await res.json().catch(() => null)
  if (res.status === 401) {
    requireAuth()
    throw new ApiError(401, body?.error ?? 'unauthorized')
  }
  if (!res.ok) {
    throw new ApiError(res.status, body?.error ?? res.statusText)
  }
  return body as T
}

const enc = encodeURIComponent

export const api = {
  dashboard: () => request<Dashboard>('/api/v1/stats/dashboard'),
  listCves: (params: URLSearchParams) => request<CveList>(`/api/v1/cves?${params}`),
  cveFacets: (params: URLSearchParams) => request<CveFacets>(`/api/v1/cves/facets?${params}`),
  getCve: (id: string) => request<CveDetail>(`/api/v1/cves/${enc(id)}`),
  getCveLibrary: (id: string) => request<CveLibrary>(`/api/v1/cves/${enc(id)}/library`),
  getCveReports: (id: string, sources: string[]) =>
    request<CveReports>(`/api/v1/cves/${enc(id)}/reports?${new URLSearchParams({ sources: sources.join(',') })}`),
  getAttack: (id: string) => request<{ mappings: AttackMapping[]; capec: CapecPattern[]; controls: ControlRef[] }>(`/api/v1/cves/${enc(id)}/attack`),
  compliance: () => request<{ items: ControlEntry[] }>('/api/v1/compliance/controls'),
  techniqueControls: (id: string) => request<{ items: ControlRef[] }>(`/api/v1/attack/techniques/${encodeURIComponent(id)}/controls`),
  techniqueD3fend: (id: string) => request<{ items: ControlRef[] }>(`/api/v1/attack/techniques/${encodeURIComponent(id)}/d3fend`),
  d3fendAttack: (id: string) => request<{ items: ControlRef[] }>(`/api/v1/d3fend/${encodeURIComponent(id)}/attack`),
  getDetection: (id: string) => request<{ rules: DetectionRule[] }>(`/api/v1/cves/${enc(id)}/detection`),
  getArticles: (id: string) => request<{ items: FeedArticle[] }>(`/api/v1/cves/${enc(id)}/articles`),
  trending: (days = 7, limit = 10) =>
    request<{ days: number; items: TrendingItem[] }>(`/api/v1/stats/trending?${new URLSearchParams({ days: String(days), limit: String(limit) })}`),
  latestAdvisories: (limit = 10) => request<{ items: FeedArticle[] }>(`/api/v1/feeds/advisories?limit=${limit}`),
  feeds: () => request<{ items: FeedInfo[] }>('/api/v1/feeds'),
  news: (q: NewsQuery) => {
    const p = new URLSearchParams()
    for (const [k, v] of Object.entries(q)) {
      if (v === undefined || v === '' || v === false) continue
      p.set(k, v === true ? '1' : String(v))
    }
    return request<NewsPage>(`/api/v1/news?${p}`)
  },
  newsFacets: (kind: string, days = 7) => request<ArticleFacets>(`/api/v1/news/facets?kind=${kind}&days=${days}`),
  article: (id: string) => request<ArticleDetail>(`/api/v1/articles/${enc(id)}`),
  scan: (target: string, opts: { fresh?: boolean; active?: boolean; authorized?: boolean; templates?: { tags?: string[]; severity?: string[]; ids?: string[] } } = {}) =>
    request<{ id: number }>('/api/v1/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, ...opts }),
    }),
  scanJob: (id: number) => request<ScanJob>(`/api/v1/scan/jobs/${id}`),
  scanConfig: () => request<ScanConfig>('/api/v1/scan/config'),
  ipScan: (ip: string) => request<IPScanReport>(`/api/v1/ipscan?ip=${encodeURIComponent(ip)}`),
  assets: () => request<{ items: Asset[] }>('/api/v1/assets'),
  getAsset: (id: number) => request<Asset>(`/api/v1/assets/${id}`),
  createAsset: (body: { client_id: number; kind: string; value: string } & Partial<AssetDoc>) =>
    request<{ id: number }>('/api/v1/assets', { method: 'POST', body: JSON.stringify(body) }),
  updateAsset: (id: number, doc: AssetDoc) =>
    request<{ id: number; changes: number }>(`/api/v1/assets/${id}`, { method: 'PUT', body: JSON.stringify(doc) }),
  verifyAsset: (id: number) => request<{ id: number }>(`/api/v1/assets/${id}/verify`, { method: 'POST' }),
  assetLinks: (id: number) => request<{ items: AssetLink[] }>(`/api/v1/assets/${id}/links`),
  addAssetLink: (id: number, body: { to_id: number; kind: string; note?: string }) =>
    request<{ ok: boolean }>(`/api/v1/assets/${id}/links`, { method: 'POST', body: JSON.stringify(body) }),
  deleteAssetLink: (id: number, to: number, kind: string) =>
    request<{ ok: boolean }>(`/api/v1/assets/${id}/links?to=${to}&kind=${encodeURIComponent(kind)}`, { method: 'DELETE' }),
  assetHistory: (id: number) => request<{ items: AssetChange[] }>(`/api/v1/assets/${id}/history`),
  assetSboms: (id: number) => request<{ items: SbomSummary[] }>(`/api/v1/assets/${id}/sboms`),
  inventoryRelations: () => request<{ items: AssetRelation[] }>('/api/v1/inventory/relations'),
  accounts: () => request<{ items: Account[] }>('/api/v1/accounts'),
  createAccount: (body: { client_id: number; name: string; kind: string; provider?: string; external_id?: string; region?: string; description?: string }) =>
    request<{ id: number }>('/api/v1/accounts', { method: 'POST', body: JSON.stringify(body) }),
  deleteAccount: (id: number) => request<{ deleted: number }>(`/api/v1/accounts/${id}`, { method: 'DELETE' }),
  deleteAsset: (id: number) => request<{ deleted: number }>(`/api/v1/assets/${id}`, { method: 'DELETE' }),
  scanAsset: (id: number) => request<{ job_id: number }>(`/api/v1/assets/${id}/scan`, { method: 'POST' }),
  assetScans: (id: number) => request<{ items: ScanSummary[] }>(`/api/v1/assets/${id}/scans`),
  assetCves: (id: number) => request<{ items: AssetCVE[] }>(`/api/v1/assets/${id}/cves`),

  // Incidents (per-asset rollups).
  incidents: () => request<{ items: Incident[] }>('/api/v1/incidents'),
  incidentsUnread: () => request<{ unread: number }>('/api/v1/incidents/unread-count'),
  getIncident: (id: number) => request<Incident>(`/api/v1/incidents/${id}`),
  incidentItems: (id: number) => request<{ items: Alert[] }>(`/api/v1/incidents/${id}/items`),
  markIncidentRead: (id: number) => request<{ ok: boolean }>(`/api/v1/incidents/${id}/read`, { method: 'PUT' }),
  markAllIncidentsRead: () => request<{ ok: boolean }>('/api/v1/incidents/read-all', { method: 'PUT' }),
  acknowledgeIncident: (id: number) => request<{ ok: boolean }>(`/api/v1/incidents/${id}/acknowledge`, { method: 'PUT' }),
  resolveIncident: (id: number) => request<{ ok: boolean }>(`/api/v1/incidents/${id}/resolve`, { method: 'PUT' }),
  acceptFinding: (alertId: number, reason: string) => request<{ ok: boolean }>(`/api/v1/incidents/items/${alertId}/accept`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ reason }) }),
  unacceptFinding: (alertId: number) => request<{ ok: boolean }>(`/api/v1/incidents/items/${alertId}/unaccept`, { method: 'PUT' }),
  recentScans: () => request<{ items: ScanSummary[] }>('/api/v1/scans'),
  getScan: (id: number) => request<ScanReport>(`/api/v1/scans/${id}`),
  setBookmark: (url: string, bookmarked: boolean) =>
    request<{ url: string; bookmarked: boolean }>('/api/v1/news/bookmark', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, bookmarked }),
    }),
  getRelated: (id: string) => request<{ groups: RelatedGroup[] }>(`/api/v1/cves/${enc(id)}/related`),
  series: (metric: string, from: string, to: string) =>
    request<Series>(`/api/v1/stats/series?${new URLSearchParams({ metric, from, to })}`),
  listVendors: (q: string, pageSize = 50) =>
    request<{ items: VendorSummary[] }>(`/api/v1/vendors?${new URLSearchParams({ q, page_size: String(pageSize) })}`),
  listProducts: (q: string, pageSize = 50) =>
    request<{ items: ProductSummary[] }>(`/api/v1/products?${new URLSearchParams({ q, page_size: String(pageSize) })}`),
  getVendor: (vendor: string) => request<VendorDetail>(`/api/v1/vendors/${enc(vendor)}`),
  getProduct: (vendor: string, product: string) =>
    request<ProductDetail>(`/api/v1/vendors/${enc(vendor)}/products/${enc(product)}`),
  syncStatus: () => request<SyncStatus>('/api/v1/sync/status'),
  syncSources: () => request<{ scheduler_enabled: boolean; sources: SourceHealth[] }>('/api/v1/sync/sources'),
  setSyncSchedule: (source: string, intervalSeconds: number, paused: boolean) =>
    request<{ source: string }>(`/api/v1/sync/${enc(source)}/schedule`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ interval_seconds: intervalSeconds, paused }) }),
  resetSync: (source: string) => request<{ status: string }>(`/api/v1/sync/${enc(source)}/reset`, { method: 'POST' }),
  triggerSync: (source: string) =>
    request<{ status: string; source: string }>(`/api/v1/sync/${enc(source)}`, { method: 'POST' }),

  // Auth + accounts.
  me: () => request<Me>('/api/v1/auth/me'),
  login: (email: string, password: string) =>
    request<{ user: User }>('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    }),
  logout: () => request<{ ok: boolean }>('/api/v1/auth/logout', { method: 'POST' }),
  users: () => request<{ items: User[] }>('/api/v1/users'),
  clientOverview: (id: number) => request<ClientOverview>(`/api/v1/clients/${id}/overview`),
  exportClient: (id: number) => request<unknown>(`/api/v1/clients/${id}/export`),
  importClient: (id: number, doc: string) =>
    request<{ accounts: number; assets: number; new: number; relations: number }>(`/api/v1/clients/${id}/import`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: doc }),
  offboardClient: (id: number, body: { reason: string; revoke_access: boolean; disable_channels: boolean; retire_assets: boolean }) =>
    request<OffboardResult>(`/api/v1/clients/${id}/offboard`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  reactivateClient: (id: number, restore: boolean) =>
    request<{ ok: boolean }>(`/api/v1/clients/${id}/reactivate`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ restore }) }),
  updateClientProfile: (id: number, body: Partial<ClientProfile>) =>
    request<Client>(`/api/v1/clients/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  createClientFull: (body: { slug?: string } & Partial<ClientProfile>) =>
    request<Client>('/api/v1/clients', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  setClientStep: (id: number, step: string, done: boolean) =>
    request<{ ok: boolean }>(`/api/v1/clients/${id}/steps/${step}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ done }) }),
  setClientUser: (id: number, userId: number, on: boolean) =>
    request<{ ok: boolean }>(`/api/v1/clients/${id}/users/${userId}`, { method: on ? 'PUT' : 'DELETE' }),
  createUser: (body: { email: string; password: string; role: string }) =>
    request<User>('/api/v1/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  updateUser: (id: number, body: { role?: string; disabled?: boolean }) =>
    request<User>(`/api/v1/users/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  resetUserPassword: (id: number, password: string) =>
    request<{ ok: boolean }>(`/api/v1/users/${id}/password`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password }) }),
  deleteUser: (id: number) => request<{ deleted: number }>(`/api/v1/users/${id}`, { method: 'DELETE' }),

  // Clients (tenants).
  clients: () => request<{ items: Client[] }>('/api/v1/clients'),
  createClient: (body: { name: string; slug?: string; notes?: string }) =>
    request<Client>('/api/v1/clients', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  updateClient: (id: number, body: { name: string; notes?: string }) =>
    request<Client>(`/api/v1/clients/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteClient: (id: number) => request<{ deleted: number }>(`/api/v1/clients/${id}`, { method: 'DELETE' }),
  userClients: (id: number) => request<{ items: Client[] }>(`/api/v1/users/${id}/clients`),
  setUserClients: (id: number, clientIds: number[]) =>
    request<{ ok: boolean }>(`/api/v1/users/${id}/clients`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ client_ids: clientIds }) }),

  // Notification channels.
  channels: () => request<{ items: Channel[] }>('/api/v1/channels'),
  createChannel: (body: { client_id?: number | null; type: string; name: string; target: string }) =>
    request<Channel>('/api/v1/channels', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  updateChannel: (id: number, body: { name?: string; target?: string; enabled?: boolean }) =>
    request<Channel>(`/api/v1/channels/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteChannel: (id: number) => request<{ deleted: number }>(`/api/v1/channels/${id}`, { method: 'DELETE' }),

  // Escalation policies.
  escalationPolicies: () => request<{ items: EscalationPolicy[] }>('/api/v1/escalation-policies'),
  createEscalationPolicy: (body: { client_id?: number | null; name: string; is_default?: boolean; steps?: EscalationStep[] }) =>
    request<EscalationPolicy>('/api/v1/escalation-policies', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  updateEscalationPolicy: (id: number, body: { name?: string; is_default?: boolean }) =>
    request<EscalationPolicy>(`/api/v1/escalation-policies/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  setPolicySteps: (id: number, steps: EscalationStep[]) =>
    request<{ ok: boolean }>(`/api/v1/escalation-policies/${id}/steps`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ steps }) }),
  deleteEscalationPolicy: (id: number) => request<{ deleted: number }>(`/api/v1/escalation-policies/${id}`, { method: 'DELETE' }),

  // On-call schedules.
  oncallSchedules: () => request<{ items: OnCallSchedule[] }>('/api/v1/oncall-schedules'),
  createOncallSchedule: (body: { client_id?: number | null; name: string }) =>
    request<OnCallSchedule>('/api/v1/oncall-schedules', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteOncallSchedule: (id: number) => request<{ deleted: number }>(`/api/v1/oncall-schedules/${id}`, { method: 'DELETE' }),
  addOncallShift: (id: number, body: { user_id: number; starts_at: string; ends_at: string }) =>
    request<OnCallShift>(`/api/v1/oncall-schedules/${id}/shifts`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteOncallShift: (id: number) => request<{ deleted: number }>(`/api/v1/oncall-shifts/${id}`, { method: 'DELETE' }),

  // Suppression windows.
  suppressions: () => request<{ items: Suppression[] }>('/api/v1/suppressions'),
  createSuppression: (body: { client_id?: number | null; asset_id?: number | null; reason?: string; starts_at: string; ends_at: string }) =>
    request<Suppression>('/api/v1/suppressions', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteSuppression: (id: number) => request<{ deleted: number }>(`/api/v1/suppressions/${id}`, { method: 'DELETE' }),

  // EASM (attack surface).
  easmScan: (assetId: number, profile: string, authorized = false) =>
    request<{ job_id: number }>('/api/v1/easm/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ asset_id: assetId, profile, authorized }) }),
  easmSummary: (assetId: number) => request<EasmSummary>(`/api/v1/easm/assets/${assetId}/summary`),
  easmRecords: (assetId: number, category?: string) =>
    request<{ items: EasmRecord[] }>(`/api/v1/easm/assets/${assetId}/records${category ? `?category=${encodeURIComponent(category)}` : ''}`),
  easmRuns: (assetId: number) => request<{ items: EasmRun[] }>(`/api/v1/easm/assets/${assetId}/runs`),
  easmPromote: (parentAssetId: number, value: string) =>
    request<{ id: number }>('/api/v1/easm/promote', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ parent_asset_id: parentAssetId, value }) }),
  easmAnalyzeDeps: (assetId: number) =>
    request<{ job_id: number; dependencies: number }>(`/api/v1/easm/assets/${assetId}/analyze-deps`, { method: 'POST' }),
  easmIngestManifest: (assetId: number, kind: string, content: string) =>
    request<{ ingested: number; parsed: number }>(`/api/v1/easm/assets/${assetId}/dependencies/manifest`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind, content }) }),
  threats: (params: { type?: string; source?: string; q?: string; malware?: string; threat_type?: string; facet?: string; value?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') qs.set(k, String(v))
    return request<IOCPage>(`/api/v1/threats?${qs.toString()}`)
  },
  threatStats: () => request<IOCStats>('/api/v1/threats/stats'),
  threatFacets: (type: string) => request<IOCFacets>(`/api/v1/threats/facets${type ? `?type=${type}` : ''}`),
  threat: (id: string) => request<IOCDetail>(`/api/v1/threats/${enc(id)}`),
  advisories: (params: { severity?: string; ecosystem?: string; q?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') qs.set(k, String(v))
    return request<AdvisoryPage>(`/api/v1/advisories?${qs.toString()}`)
  },
  cwes: (q?: string, limit = 300) => request<{ items: CWEItem[] }>(`/api/v1/cwes?limit=${limit}${q ? `&q=${encodeURIComponent(q)}` : ''}`),
  cweDetail: (id: string) => request<CWEDetail>(`/api/v1/cwes/${encodeURIComponent(id)}`),
  cweCapec: (id: string) => request<{ items: CapecPattern[] }>(`/api/v1/cwes/${encodeURIComponent(id)}/capec`),
  cweStandards: (id: string) => request<{ items: OpenCreTopic[] }>(`/api/v1/cwes/${encodeURIComponent(id)}/standards`),
  capec: (q?: string, limit = 300) => request<{ items: CapecItem[] }>(`/api/v1/capec?limit=${limit}${q ? `&q=${encodeURIComponent(q)}` : ''}`),
  capecDetail: (id: string) => request<CapecPattern>(`/api/v1/capec/${encodeURIComponent(id)}`),
  sboms: () => request<{ items: SbomSummary[] }>('/api/v1/sbom'),
  sbom: (id: number) => request<SbomDetail>(`/api/v1/sbom/${id}`),
  uploadSbom: (cyclonedx: string, name: string, clientId?: number, assetId?: number, version?: string) =>
    request<SbomDetail>(`/api/v1/sbom?name=${enc(name)}${clientId ? `&client_id=${clientId}` : ''}${assetId ? `&asset_id=${assetId}` : ''}${version ? `&version=${enc(version)}&source=upload` : ''}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: cyclonedx,
    }),
  deleteSbom: (id: number) => request<{ deleted: number }>(`/api/v1/sbom/${id}`, { method: 'DELETE' }),
  asvs: () => request<{ items: ASVSRequirement[] }>('/api/v1/asvs'),
  opencre: () => request<{ items: OpenCreTopic[] }>('/api/v1/opencre'),
  masvs: () => request<{ items: MASVSControl[] }>('/api/v1/masvs'),
  wstg: () => request<{ items: WSTGTest[] }>('/api/v1/wstg'),
  csf: () => request<{ items: CSFElement[] }>('/api/v1/csf'),
  frameworks: () => request<{ items: FrameworkMeta[] }>('/api/v1/frameworks'),
  frameworkControls: (fw: string) => request<{ items: FrameworkControl[] }>(`/api/v1/frameworks/${encodeURIComponent(fw)}/controls`),
  frameworkControl: (fw: string, id: string) => request<FrameworkControlDetail>(`/api/v1/frameworks/${encodeURIComponent(fw)}/controls/${encodeURIComponent(id)}`),
  frameworkGuide: (fw: string) => request<FrameworkGuide>(`/api/v1/frameworks/${encodeURIComponent(fw)}/guide`),
  frameworkDocuments: (fw: string) => request<{ items: FrameworkDocument[] }>(`/api/v1/frameworks/${encodeURIComponent(fw)}/documents`),
  frameworkDocument: (fw: string, slug: string) => request<FrameworkDocument>(`/api/v1/frameworks/${encodeURIComponent(fw)}/documents/${encodeURIComponent(slug)}`),
  car: () => request<{ items: CARAnalytic[] }>('/api/v1/car'),
  kbStats: () => request<KBStats>('/api/v1/kb/stats'),
  kbSearch: (q: string) => request<{ items: KBHit[] }>(`/api/v1/kb/search?q=${encodeURIComponent(q)}`),
  techniqueCAR: (id: string) => request<{ items: ControlRef[] }>(`/api/v1/attack/techniques/${encodeURIComponent(id)}/car`),
  d3fend: () => request<{ items: D3fendTechnique[] }>('/api/v1/d3fend'),
  d3fendDetail: (id: string) => request<D3fendDetail>(`/api/v1/d3fend/${encodeURIComponent(id)}`),
  techniqueCapec: (id: string) => request<{ items: CapecPattern[] }>(`/api/v1/attack/techniques/${encodeURIComponent(id)}/capec`),
  attackTechniques: (d: AttackDomain) => request<{ items: AttackTechniqueRow[] }>(`/api/v1/attack/techniques?domain=${d}`),
  attackMatrix: (d: AttackDomain) => request<AttackMatrix>(`/api/v1/attack/matrix?domain=${d}`),
  attackTechnique: (d: AttackDomain, id: string) => request<AttackTechniqueDetail>(`/api/v1/attack/techniques/${encodeURIComponent(id)}?domain=${d}`),
  attackGroups: (d: AttackDomain) => request<{ items: AttackEntityRow[] }>(`/api/v1/attack/groups?domain=${d}`),
  attackGroup: (d: AttackDomain, id: string) => request<AttackGroup>(`/api/v1/attack/groups/${encodeURIComponent(id)}?domain=${d}`),
  attackSoftwareList: (d: AttackDomain) => request<{ items: AttackEntityRow[] }>(`/api/v1/attack/software?domain=${d}`),
  attackSoftware: (d: AttackDomain, id: string) => request<AttackSoftware>(`/api/v1/attack/software/${encodeURIComponent(id)}?domain=${d}`),
  attackMitigations: (d: AttackDomain) => request<{ items: AttackEntityRow[] }>(`/api/v1/attack/mitigations?domain=${d}`),
  attackMitigation: (d: AttackDomain, id: string) => request<AttackMitigationEntity>(`/api/v1/attack/mitigations/${encodeURIComponent(id)}?domain=${d}`),
  attackCampaigns: (d: AttackDomain) => request<{ items: AttackEntityRow[] }>(`/api/v1/attack/campaigns?domain=${d}`),
  attackCampaign: (d: AttackDomain, id: string) => request<AttackCampaign>(`/api/v1/attack/campaigns/${encodeURIComponent(id)}?domain=${d}`),
  attackDataSources: (d: AttackDomain) => request<{ items: AttackDataSource[] }>(`/api/v1/attack/datasources?domain=${d}`),
  easmChanges: (assetId: number, since?: number) =>
    request<EasmChangeSet>(`/api/v1/easm/assets/${assetId}/changes${since ? `?since=${since}` : ''}`),
  // Report export is a browser file download (cookie-authenticated, same origin).
  easmReportUrl: (assetId: number, format: 'csv' | 'html') =>
    `/api/v1/easm/assets/${assetId}/report?format=${format}`,
}
