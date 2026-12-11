// Response shapes of the backend API (backend/internal/api, ARCHITECTURE.md §8).
// Keep in sync with the Go structs' JSON tags.

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE' | 'UNKNOWN'
export type Provider = 'cna' | 'adp' | 'nvd'

export interface CveSummary {
  id: string
  state: 'PUBLISHED' | 'REJECTED'
  assigner: string | null
  title: string | null
  description: string | null
  severity: Severity
  severity_source: string | null
  cvss_v4_score: number | null
  cvss_v3_score: number | null
  cvss_v2_score: number | null
  date_published: string | null
  date_updated: string | null
  kev: boolean
  kev_date_added: string | null
  ransomware: boolean
  epss_score: number | null
  epss_percentile: number | null
  has_exploit: boolean
  vendor: string | null
  ssvc_exploitation: string | null
  cwe_ids: string[]
}

export interface CveList {
  items: CveSummary[]
  total: number
  page: number
  page_size: number
}

// Severity breakdown + KEV count for a filter set (GET /api/v1/cves/facets),
// used by the explorer's graphical overview strip.
export interface CveFacets {
  total: number
  severity: Record<string, number>
  kev: number
}

export interface Metric {
  provider: Provider
  provider_name?: string
  version: string
  score: number
  vector: string
  severity: Severity
}

export interface Ssvc {
  exploitation?: string
  automatable?: string
  technical_impact?: string
}

export interface Kev {
  vendor_project: string | null
  product: string | null
  vulnerability_name: string | null
  short_description: string | null
  required_action: string | null
  date_added: string
  due_date: string | null
  known_ransomware_use: string | null
  forensic_triage: string | null
  notes: string | null
}

export interface EpssPoint {
  score_date: string
  score: number
  percentile: number
}

export interface Epss extends EpssPoint {
  history: EpssPoint[]
}

export interface Exploit {
  source: 'exploitdb' | 'metasploit' | 'nuclei' | 'github' | 'trickest'
  source_ref: string
  title: string | null
  url: string | null
  published_at: string | null
  // Metasploit: module type, non-destructive check, default port, targets.
  // Nuclei: severity and protocol (top-level template folder). Else null.
  meta: { type?: string; check?: boolean; rport?: string | number; targets?: string[]; post_auth?: boolean; aka?: string[]; severity?: string; protocol?: string } | null
}

export interface DetectionRule {
  source: 'sigma' | 'suricata' | 'nmap' | 'splunk' | 'elastic' | 'snort' | 'yara' | 'greenbone'
  rule_id: string
  title: string
  url: string | null
  // Sigma: the rule YAML. Suricata / Snort: the rule line. Nmap: the script
  // file name. Splunk: the SPL search. Elastic: the query. YARA: the rule.
  body: string
  meta: {
    // Sigma
    level?: string
    status?: string
    author?: string
    date?: string
    logsource?: { product?: string; service?: string; category?: string }
    attack?: string[]
    // Suricata
    enabled?: boolean
    classtype?: string
    signature_severity?: string
    confidence?: string
    created_at?: string
    updated_at?: string
    // Nmap
    categories?: string[]
    // Splunk, Elastic, Snort, YARA
    license?: string
    // The CVE is cited only in the rule's references: a behaviour rule
    // that also catches this CVE rather than one written for it.
    related?: boolean
    description?: string
    type?: string
    data_source?: string[]
    how_to_implement?: string
    language?: string
    severity?: string
    risk_score?: number
    index?: string[]
    name?: string
    score?: string
    file?: string
    reference?: string
    // YARA: modules the rule uses, and the texts of the file's other rules
    // its condition needs (dependencies first).
    imports?: string[]
    requires?: string[]
    // Greenbone: test family, how it checks (remote: over the network;
    // authenticated: needs SSH / SMB credentials), quality-of-detection type.
    family?: string
    check?: 'remote' | 'authenticated'
    qod_type?: string
    solution_type?: string
    cvss_vector?: string
    modified?: string
  }
  cve_ids: string[]
}

export interface TimelineEvent {
  date: string
  type: string
  detail?: string
}

export interface Reference {
  url: string
  name?: string
  tags?: string[]
}

// CNA/ADP version entries (CVE JSON 5).
export interface CnaVersion {
  version?: string
  status?: string
  lessThan?: string
  lessThanOrEqual?: string
  versionType?: string
}

// NVD cpeMatch entries.
export interface CpeMatch {
  vulnerable: boolean
  criteria: string
  versionStartIncluding?: string
  versionStartExcluding?: string
  versionEndIncluding?: string
  versionEndExcluding?: string
}

export interface Affected {
  source: Provider
  // Canonical keys (URLs, filters) and published spellings (display).
  vendor: string
  product: string
  vendor_label: string
  product_label: string
  cpes: string[]
  versions: CnaVersion[] | CpeMatch[]
}

export interface CveDetail {
  id: string
  state: 'PUBLISHED' | 'REJECTED'
  assigner: string | null
  date_reserved: string | null
  date_published: string | null
  date_updated: string | null
  title: string | null
  description: string | null
  cwe_ids: string[]
  cwes: { id: string; name: string | null }[]
  severity: Severity
  severity_source: string | null
  cvss: { v4: Metric | null; v3: Metric | null; v2: Metric | null }
  metrics: Metric[]
  ssvc: Ssvc | null
  nvd_status: string | null
  nvd_last_modified: string | null
  has_exploit: boolean
  assessment: Assessment
  advisory: Advisory
  kev: Kev | null
  epss: Epss | null
  exploits: Exploit[]
  timeline: TimelineEvent[]
  references: Reference[]
  affected: Affected[]
  // Nicknames such as "Log4Shell".
  aliases: string[]
  // ENISA EUVD's exploited list.
  euvd: { euvd_id: string; exploited_since: string | null } | null
  // VulnCheck KEV (only when VULNCHECK_API_TOKEN is set).
  vulncheck: VulnCheckKev | null
  debian: DebianStatus[]
}

export interface VulnCheckKev {
  name: string | null
  date_added: string | null
  ransomware: boolean
  // VulnCheck's own canaries saw exploitation.
  canary: boolean
  reported: { url: string; date_added?: string }[]
  xdb: { id: string; url: string; type?: string; repo?: string; date_added?: string }[]
}

export interface DebianStatus {
  package: string
  release: string
  status: 'resolved' | 'open' | 'undetermined' | string
  // "0" means the release was never affected.
  fixed_version: string | null
  urgency: string | null
}

export interface AttackMapping {
  technique_id: string
  mapping_type: 'exploitation_technique' | 'primary_impact' | 'secondary_impact' | 'uncategorized' | string
  technique_name: string
  capability_group: string | null
  comments: string | null
  refs: string[]
}

export interface CapecPattern {
  id: string
  name: string
  abstraction: string | null
  likelihood: string | null
  severity: string | null
  description: string | null
  prerequisites: string[]
  execution_flow: string[]
  indicators: string[]
  mitigations: string[]
  cwes: string[]
  attack: { id: string; name: string }[]
}

// AttackDomainTechnique is a technique in a non-Enterprise ATT&CK matrix.
export type AttackDomain = 'enterprise' | 'ics' | 'mobile'

// CSFElement is one NIST CSF 2.0 Core element (function/category/subcategory).
export interface CSFElement {
  id: string
  kind: 'function' | 'category' | 'subcategory'
  parent?: string
  func: string
  title: string
  body?: string
}

// MASVSControl is one OWASP MASVS control.
export interface MASVSControl {
  id: string
  group_id: string
  group_title: string
  statement: string
  description?: string
}

// WSTGTest is one OWASP WSTG checklist test.
export interface WSTGTest {
  id: string
  category: string
  category_id: string
  name: string
  reference?: string
  objectives: string[]
}

// KBStats holds knowledge-base resource counts for the hub.
export interface KBStats {
  cwe: number
  capec: number
  attack: number
  asvs: number
  d3fend: number
  controls: number
  csf: number
  car: number
  opencre: number
}

// KBHit is one cross-knowledge-base search result.
export interface KBHit {
  kind: string
  id: string
  title: string
}

// CARAnalytic is one MITRE CAR detection analytic.
export interface CARAnalytic {
  id: string
  title: string
  fields: string[]
  techniques: { id: string; coverage?: string; tactics?: string[] }[]
}

// OpenCreTopic is an OpenCRE security topic and the standards that cover it.
export interface OpenCreTopic {
  id: string
  name: string
  group: string
  standards: { name: string; section?: string; hyperlink?: string }[]
}

// ControlRef is a NIST 800-53 control id + name.
export interface ControlRef {
  id: string
  name: string
}

// ControlEntry is one NIST 800-53 control with the ATT&CK techniques it mitigates.
export interface ControlEntry {
  control_id: string
  control_name: string
  family: string
  techniques: { id: string; name: string }[]
}

// SbomSummary is one uploaded SBOM in the supply-chain module list.
export interface SbomSummary {
  id: number
  name: string
  client_id?: number
  client_name?: string
  created_at: string
  component_count: number
  vulnerable_count: number
  vuln_count: number
  asset_id?: number
  asset_label?: string
  version?: string
  source?: string
}

export interface SbomComponent {
  name: string
  version: string
  ecosystem?: string
  purl?: string
  vuln_ids: string[]
}

export interface SbomDetail extends SbomSummary {
  components: SbomComponent[]
}

// ASVSRequirement is one OWASP ASVS verification requirement.
export interface ASVSRequirement {
  req_id: string
  chapter_id: string
  chapter_name: string
  section_id: string
  section_name: string
  description: string
  level: number
}

// D3fendTechnique is one node of the MITRE D3FEND defensive taxonomy.
export interface D3fendTechnique {
  id: string
  name: string
  tactic: string
  parent?: string
  is_branch: boolean
  definition?: string
  attack_count?: number
}

export interface D3fendDetail {
  technique: D3fendTechnique
  parent: D3fendTechnique | null
  children: D3fendTechnique[]
}

// CapecItem is one row in the CAPEC explorer list.
export interface CapecItem {
  id: string
  name: string
  abstraction: string | null
  likelihood: string | null
  severity: string | null
  description: string | null
  cwe_count: number
  attack_count: number
}

export interface HistoryChange {
  event: string
  created: string
  source?: string
  details: { action: string; type: string; old?: string; new?: string }[]
}

export interface Commit {
  repo: string
  sha: string
  url: string
  message: string
  author?: string
  date?: string
  additions: number
  deletions: number
  files: { name: string; status: string; additions: number; deletions: number; patch?: string; truncated?: boolean }[]
  more_files?: number
}

export interface Assessment {
  exploitation: 'active' | 'poc' | 'none'
  // P1 patch now … P4 monitor; empty for rejected CVEs.
  priority: 'P1' | 'P2' | 'P3' | 'P4' | ''
  reasons: string[]
}

export interface Advisory {
  solutions: string[]
  workarounds: string[]
  exploit_statements: string[]
  configurations: string[]
  credits: { name: string; type?: string }[]
  capec: { id: string; description: string }[]
  timeline: { date: string; value: string }[]
}

export interface SeverityCounts {
  cves: number
  critical: number
  high: number
  medium: number
  low: number
  kev: number
  latest_published: string | null
}

export interface VendorSummary extends SeverityCounts {
  vendor: string
  label: string
  products: number
}

export interface ProductSummary extends SeverityCounts {
  vendor: string
  vendor_label: string
  product: string
  label: string
}

export interface YearCount {
  year: number
  cves: number
}

export interface VendorDetail extends VendorSummary {
  years: YearCount[]
  top_products: ProductSummary[]
}

export interface ProductDetail extends ProductSummary {
  years: YearCount[]
}

export interface SyncState {
  source: string
  cursor: string | null
  last_success_at: string | null
}

export interface SyncRun {
  id: number
  source: string
  kind: 'bootstrap' | 'incremental'
  status: 'running' | 'success' | 'failed'
  started_at: string
  finished_at: string | null
  inserted: number
  updated: number
  deleted: number
  error: string | null
}

export interface SyncStatus {
  scheduler_enabled: boolean
  sources: SyncState[]
  recent_runs: SyncRun[]
}

// GET /api/v1/sync/sources: per-source health for the sources views.
export interface SourceHealth {
  source: string
  last_success_at: string | null
  interval_seconds: number // effective
  default_seconds: number // built-in
  paused: boolean
  schedule_by?: string
  schedule_at?: string
  records: number | null
  runs: SyncRun[] // newest first, up to 20
  plan?: SourcePlan
  insight?: SourceInsight
}

// What a source has put into Pahredar: labelled facts and its newest records.
export interface SourceInsight {
  facts: { label: string; value: number }[]
  latest: { title: string; sub?: string; link?: string; at?: string }[]
}

// What a source's sync does (backend syncer.Plans).
export interface SourcePlan {
  mode: 'incremental' | 'snapshot' | 'derived'
  steps: { method: string; url: string; what: string }[]
  writes: string[]
  needs?: string
  notes?: string
}

export interface SeverityMix {
  critical: number
  high: number
  medium: number
  low: number
  // NONE plus UNKNOWN (not yet scored).
  other: number
}

export interface DailyCount extends SeverityMix {
  date: string
}

export interface EpssMover {
  id: string
  title: string | null
  severity: Severity
  kev: boolean
  from: number
  to: number
  score_date: string
}

export interface Dashboard {
  generated_at: string
  published_today: number
  published_7d: number
  published_30d: number
  critical_7d: number
  total_published: number
  kev_total: number
  kev_added_30d: number
  severity_30d: SeverityMix
  daily: DailyCount[]
  epss_movers: EpssMover[]
}

export interface Series {
  metric: string
  label: string
  // Stacking order, bottom first.
  keys: { key: string; label: string }[]
  // One point per UTC day, every key present.
  points: { date: string; values: Record<string, number> }[]
}

export type ReportSource = 'osv' | 'redhat' | 'ubuntu' | 'msrc' | 'advisories' | 'news' | 'discussions' | 'history' | 'commits' | 'otx' | 'threatfox' | 'bluesky' | 'mastodon'

export interface ReportStatus {
  source: ReportSource
  // disabled: the source's key is not set in .env.
  status: 'ok' | 'not_found' | 'error' | 'disabled'
  fetched_at: string | null
  error?: string
}

export interface OsvAdvisory {
  id: string
  summary?: string
  details?: string
  published?: string
  modified?: string
  affected: { ecosystem: string; package: string; introduced: string[]; fixed: string[]; last_affected: string[] }[]
  references: { type?: string; url: string }[]
  url: string
}

export interface RedHatReport {
  threat_severity?: string
  public_date?: string
  statement?: string
  mitigation?: string
  summary?: string
  bugzilla_url?: string
  details: string[]
  cvss3_score?: string
  cvss3_vector?: string
  cwe?: string
  fixed_in: { product: string; package?: string; advisory?: string; release_date?: string }[]
  states: { product: string; package: string; fix_state: string }[]
  url: string
}

export interface UbuntuReport {
  priority?: string
  description?: string
  ubuntu_description?: string
  mitigation?: string
  notes: { author: string; note: string }[]
  packages: { name: string; statuses: { release: string; status: string; description?: string }[] }[]
  url: string
}

export interface CveReports {
  sources: ReportStatus[]
  reports: {
    osv?: OsvAdvisory[]
    redhat?: RedHatReport
    ubuntu?: UbuntuReport
    msrc?: MsrcReport
    advisories?: AdvisoryPreview[]
    news?: NewsItem[]
    discussions?: NewsItem[]
    history?: HistoryChange[]
    commits?: Commit[]
    otx?: OtxReport
    threatfox?: ThreatFoxReport
    bluesky?: NewsItem[]
    mastodon?: NewsItem[]
  }
}

export interface OtxReport {
  pulse_count: number
  // Pulses naming more than 10 CVEs (daily digests, scanner lists); not shown.
  bulk_pulses: number
  pulses: OtxPulse[]
  adversaries: string[]
  malware: string[]
  industries: string[]
  countries: string[]
  techniques: { id: string; name: string }[]
  url: string
}

export interface OtxPulse {
  id: string
  name: string
  url: string
  created: string
  modified: string
  author: string
  adversary?: string
  malware: string[]
  industries: string[]
  countries: string[]
  techniques: string[]
  tags: string[]
  indicators: number
  references: string[]
}

export interface ThreatFoxReport {
  iocs: { ioc: string; type: string; threat_type: string; malware: string; confidence: number; first_seen: string; last_seen?: string; reporter?: string; reference?: string; tags: string[]; url: string }[]
  malware: { name: string; malpedia?: string; iocs: number }[]
  url: string
}

export interface MsrcReport {
  title: string
  release_date?: string
  severity?: string
  impact?: string
  exploited?: string
  publicly_disclosed?: string
  products: {
    family?: string
    product: string
    severity?: string
    action_required: boolean
    kb: { article: string; url?: string; fixed_build?: string; download_url?: string; download?: string }[]
  }[]
  url: string
}

export interface AdvisoryPreview {
  url: string
  host: string
  title?: string
  description?: string
  site_name?: string
  published?: string
  error?: string
}

export interface NewsItem {
  title: string
  url: string
  source?: string
  published?: string
  discussion_url?: string
  points?: number
  comments?: number
}

export interface RelatedGroup {
  kind: 'advisory' | 'product'
  label: string
  url?: string
  vendor?: string
  product?: string
  total: number
  items: CveSummary[]
}

export type FeedKind = 'vendor' | 'government' | 'research' | 'news'

export interface FeedArticle {
  feed: string
  feed_name: string
  feed_kind: FeedKind | ''
  url: string
  title: string
  summary: string | null
  published: string
  cve_ids: string[]
}

// GET /api/v1/news: feed articles with a top-story score and a badge per
// CVE they name.
export interface NewsArticle extends FeedArticle {
  // Best of the article's CVEs: exploited 3, critical 2, high 1, plus 1 per
  // other feed covering it in the window (≤ 4). Roundups score 0.
  score: number
  // Bookmarked articles are kept past their kind's retention.
  bookmarked: boolean
  id: number
  entities: ArticleEntities
}

// What an article mentions that Pahredar links to (backend feeds.Entities).
export interface EntityRef { id?: string; name: string; type?: string }
export interface ArticleEntities {
  ips?: string[]
  domains?: string[]
  urls?: string[]
  hashes?: string[]
  techniques?: EntityRef[]
  actors?: EntityRef[]
  malware?: EntityRef[]
  vendors?: EntityRef[]
  topics?: string[]
}

export interface FacetCount { id?: string; name: string; type?: string; count: number }
export interface ArticleFacets {
  total: number
  with_cves: number
  with_iocs: number
  with_kev: number
  topics: FacetCount[]
  actors: FacetCount[]
  malware: FacetCount[]
  vendors: FacetCount[]
  feeds: (FacetCount & { kind: FeedKind })[]
}

export interface ArticleDetail {
  id: number
  feed: string
  feed_name: string
  feed_kind: FeedKind | ''
  url: string
  title: string
  summary: string | null
  excerpt: string
  published: string
  bookmarked: boolean
  entities: ArticleEntities
  cves: { id: string; title: string | null; severity: Severity; score: number | null; kev: boolean }[]
  products: { vendor: string; vendor_label: string; product: string; product_label: string; cves: number }[]
  known_iocs: { id: number; type: string; value: string; malware: string }[]
  assets_hit: number
  related: { id: number; feed: string; feed_name: string; feed_kind: FeedKind | ''; title: string; published: string }[]
}

export interface CveBadge {
  severity: Severity
  score: number | null
  kev: boolean
  // CISA KEV, ENISA EUVD, or VulnCheck KEV.
  exploited: boolean
}

export interface NewsPage {
  items: NewsArticle[]
  total: number
  cves: Record<string, CveBadge>
}

export interface NewsQuery {
  // 'advisories' is a meta-kind: vendor PSIRTs + national CERTs together.
  kind?: FeedKind | 'advisories' | 'newsroom'
  feed?: string
  topic?: string
  actor?: string
  malware?: string
  vendor?: string
  has?: 'iocs' | 'cves' | 'kev' | ''
  q?: string
  days?: number
  cves?: boolean
  bookmarked?: boolean
  sort?: 'top' | 'newest'
  page?: number
  limit?: number
}

export interface TrendingItem {
  id: string
  sources: number
  articles: number
  latest: string
  headline: string
  url: string
  // Null when the CVE is not in the CVE List yet.
  cve: CveSummary | null
}

export interface FeedInfo {
  key: string
  name: string
  kind: FeedKind
  url: string
  articles: number
  with_cve: number
  latest: string | null
}

// --- Endpoint scanner (POST /api/v1/scan) ------------------------------------

export type ScanSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'good'

export interface ScanEvidence {
  request: string
  response: string
  snippet?: string
}

export interface ScanFinding {
  severity: ScanSeverity
  category: string
  title: string
  detail?: string
  // Present on Pahredar's own active checks: the request sent and the
  // response that proves the finding.
  evidence?: ScanEvidence
}

export interface ScanTechCve {
  id: string
  severity: string
  kev: boolean
}

export interface ScanTech {
  name: string
  version?: string
  from: string
  cves?: {
    vendor: string
    product: string
    total: number
    kev: number
    critical: number
    examples: ScanTechCve[]
  }
}

export interface ScanReport {
  target: string
  url: string
  host: string
  ip: string
  scanned_at: string
  duration: string
  grade: string
  score: number
  findings: ScanFinding[]
  domain: {
    domain: string
    registrar?: string
    registrant_org?: string
    created?: string
    updated?: string
    expires?: string
    statuses: string[]
    nameservers: string[]
    dnssec: boolean
  } | null
  net: {
    ip: string
    ptr?: string
    asn?: string
    as_org?: string
    net_name?: string
    net_range?: string
    country?: string
    org?: string
  } | null
  dns: {
    a: string[]
    aaaa: string[]
    mx: string[]
    ns: string[]
    txt: string[]
    caa: string[]
    spf: string
    dmarc: string
    dkim: string[]
    mta_sts: string
    tls_rpt: boolean
    bimi: boolean
  } | null
  tls: {
    supported: boolean
    version: string
    min_observed: string
    cipher: string
    issuer: string
    subject: string
    sans: string[]
    not_before: string
    not_after: string
    days_left: number
    key_type: string
    self_signed: boolean
    host_match: boolean
  } | null
  http: {
    final_url: string
    status: number
    server: string
    powered_by: string
    https_redirect: boolean
    methods: string[]
  } | null
  waf: string
  favicon: { url: string; mmh3: string; sha256: string; size: number } | null
  headers: { name: string; present: boolean; value?: string }[]
  all_headers: { name: string; value: string }[]
  cookies: { name: string; secure: boolean; http_only: boolean; same_site: string }[]
  tech: ScanTech[]
  paths: { path: string; status: number; exposed: boolean }[]
  subdomains: string[]
  ports: { port: number; service: string; open: boolean }[]
  related: {
    security_txt: boolean
    contacts: string[]
    subdomains: string[]
    assets: string[]
    disallowed: string[]
  } | null
  active: {
    ran: boolean
    engine: string
    duration: string
    note?: string
    findings: {
      template_id: string
      name: string
      severity: string
      tags: string[]
      cves: string[]
      matched_at: string
      reference?: string[]
      count: number
    }[]
  } | null
  errors: string[]
}

export interface ScanCategory {
  key: string
  count: number
}

export interface AssetCVE {
  cve_id: string
  product: string
  kev: boolean
  first_seen: string
}

export interface Alert {
  id: number
  type: string
  asset_id?: number
  cve_id?: string
  severity: string
  title: string
  detail?: string
  created_at: string
  read_at?: string
  accepted_at?: string
  accepted_reason?: string
  asset_value?: string
}

// Me is the current principal from /auth/me (anonymous when not logged in).
export interface Me {
  authenticated: boolean
  user_id: number
  name: string
  role: 'anonymous' | 'viewer' | 'operator' | 'admin'
  all_clients: boolean
  client_ids: number[] | null
}

// Client is a tenant.
export interface Client {
  id: number
  name: string
  slug: string
  notes?: string
  created_at: string
  engagement: string
  contact_name: string
  contact_email: string
  scope: string
  started_on?: string
  status: 'onboarding' | 'active' | 'paused' | 'offboarded'
  steps: Record<string, { at: string; by: string }>
  offboarded_at?: string
  offboard_reason: string
}

export interface ClientEvent {
  at: string
  actor: string
  kind: string
  summary: string
  detail: Record<string, unknown>
}

export interface OffboardResult {
  revoked_users: number[]
  disabled_channels: number[]
  retired_assets: number[]
}

export interface ClientProfile {
  name: string
  notes: string
  engagement: string
  contact_name: string
  contact_email: string
  scope: string
  started_on: string | null
  status: string
}

// The client workflow view (GET /clients/{id}/overview).
export interface ClientOverview {
  client: Client
  steps: { key: string; title: string; done: boolean; detail: string; manual: boolean }[]
  done: number
  counts: {
    accounts: number; assets: number; by_kind: Record<string, number>; relations: number
    sbom_targets: number; sbom_covered: number; without_owner: number; review_due: number
    scannable: number; scanned: number; users: number; channels: number
    open_incidents: number; unread_alerts: number; vulnerable_components: number; matched_cves: number; kevs: number
  }
  users: { id: number; email: string; role: string }[]
  activity: { at: string; actor: string; field: string; new: string; asset_id: number; asset: string; kind: string }[]
  events: ClientEvent[]
}

// Channel is a notification target (webhook/email), global or per-client.
export interface Channel {
  id: number
  client_id?: number
  type: 'webhook' | 'email'
  name: string
  target: string
  enabled: boolean
  created_at: string
}

// EscalationStep notifies a channel and/or the on-call user, then waits.
export interface EscalationStep {
  id?: number
  position?: number
  delay_minutes: number
  channel_id?: number | null
  notify_oncall: boolean
}

// EscalationPolicy is an ordered set of steps.
export interface EscalationPolicy {
  id: number
  client_id?: number
  name: string
  is_default: boolean
  created_at: string
  steps: EscalationStep[]
}

// OnCallShift is one user on call for a window.
export interface OnCallShift {
  id: number
  schedule_id: number
  user_id: number
  user_email?: string
  starts_at: string
  ends_at: string
}

// OnCallSchedule is a rota, global or per-client.
export interface OnCallSchedule {
  id: number
  client_id?: number
  name: string
  created_at: string
  shifts?: OnCallShift[]
}

// Suppression mutes notifications for a scope during a window.
export interface Suppression {
  id: number
  client_id?: number
  asset_id?: number
  reason?: string
  starts_at: string
  ends_at: string
  created_at: string
  client_name?: string
  asset_value?: string
}

// Incident is a per-asset rollup of its problems.
export interface Incident {
  id: number
  asset_id: number
  client_id?: number
  status: 'triggered' | 'acknowledged' | 'resolved'
  severity: string
  title: string
  item_count: number
  opened_at: string
  last_event_at: string
  acknowledged_at?: string
  resolved_at?: string
  read_at?: string
  asset_value?: string
  client_name?: string
}

// User is an account (admin user-management views).
export interface User {
  id: number
  email: string
  role: string
  created_at: string
  disabled_at?: string
}

// EASM (attack-surface) types — see docs/scanner-easm.md.
export interface EasmRun {
  id: number
  asset_id: number
  profile: string
  status: 'running' | 'done' | 'failed'
  started_at: string
  finished_at?: string
  record_count: number
  error?: string
}

export interface EasmRecord {
  id: number
  category: string
  key: string
  method: 'passive' | 'active'
  source: string
  data: Record<string, unknown>
  confidence: string
  verification: string
  scope: string
  first_seen: string
  last_seen: string
}

export interface Advisory {
  ghsa_id: string
  cve_id?: string
  summary: string
  severity: string
  published?: string
  url?: string
  ecosystems: string[]
  packages: string[]
  cwe_ids: string[]
}

export interface AdvisoryPage {
  items: Advisory[]
  total: number
  limit: number
  offset: number
}

export interface AttackTactic {
  id: string
  name: string
  shortname: string
  description?: string
  url?: string
  order: number
}

export interface AttackTechnique {
  id: string
  name: string
  description?: string
  tactics: string[]
  is_sub: boolean
  parent?: string
  url?: string
  detection?: string
  platforms?: string[]
  mitigations?: { id: string; name: string; description: string }[]
  groups?: string[]
  software?: string[]
  data_sources?: string[]
}

export interface AttackRef { id: string; name: string }
export interface AttackEntityRow {
  id: string; name: string; summary?: string; type?: string
  aliases?: string[]; platforms?: string[]; groups?: string[]; software?: string[]
  first_seen?: string; last_seen?: string; technique_count: number
}
export interface AttackTechniqueRow {
  id: string; name: string; summary?: string; tactics: string[]; is_sub: boolean; parent?: string
  platforms: string[]; data_sources: string[]; mitigations: string[]; group_count: number; software_count: number
}

export interface AttackGroup {
  id: string; name: string; description?: string; url?: string
  aliases: string[]; techniques: string[]; software: string[]
}
export interface AttackSoftware {
  id: string; name: string; type: string; description?: string; url?: string
  aliases: string[]; platforms: string[]; techniques: string[]; groups: string[]
}
export interface AttackMitigationEntity {
  id: string; name: string; description?: string; url?: string; techniques: string[]
}
export interface AttackCampaign {
  id: string; name: string; description?: string; url?: string; aliases: string[]
  first_seen?: string; last_seen?: string; techniques: string[]; groups: string[]; software: string[]
}
export interface AttackDataSource {
  id: string; name: string; description?: string; url?: string; platforms: string[]
}

export interface AttackMatrix {
  tactics: AttackTactic[]
  techniques: AttackTechnique[]
}

export interface AttackTechniqueDetail {
  technique: AttackTechnique
  sub_techniques: AttackTechnique[]
  cves: string[]
}

export interface CWEItem {
  id: string
  name: string
  description?: string
  cve_count: number
  abstraction?: string
  status?: string
  likelihood?: string
  scopes: string[]
  capec_count: number
}

export interface CWEDetail {
  id: string
  name: string
  description?: string
  cve_count: number
  detail: {
    status?: string
    abstraction?: string
    extended?: string
    likelihood?: string
    has_diagram?: boolean
    alternates?: { term: string; description?: string }[]
    consequences?: { scopes: string[]; impacts: string[]; note?: string }[]
    detection?: { method: string; description?: string }[]
    mitigations?: { phase?: string; description: string }[]
    demos?: { blocks: { kind: 'text' | 'code'; language?: string; nature?: string; text: string }[] }[]
    observed?: { reference: string; description?: string }[]
    related?: { nature: string; cwe: string }[]
  }
}

export interface IOC {
  id: number
  type: 'ip' | 'domain' | 'url' | 'hash'
  value: string
  source: string
  threat_type?: string
  malware?: string
  confidence: number
  reference?: string
  first_seen?: string
  last_seen?: string
  synced_at: string
  detail?: Record<string, unknown>
}

export interface IOCFacets {
  total: number
  new_24h: number
  new_7d: number
  high_confidence: number
  last_synced: string | null
  daily: { name: string; count: number }[]
  malware: { name: string; count: number }[]
  threat_types: { name: string; count: number }[]
  sources: { name: string; count: number }[]
  groups: { key: string; label: string; items: { name: string; count: number }[] }[]
  types?: { type: string; count: number; new_7d: number; malware: { name: string; count: number }[] }[]
}

export interface IOCDetail extends IOC {
  other_sources: IOC[]
  same_malware: IOC[]
  malware_total: number
  assets: { id: number; kind: string; value: string; label: string }[]
}

export interface IOCPage {
  items: IOC[]
  total: number
  limit: number
  offset: number
}

export interface IOCStats {
  total: number
  by_type: Record<string, number>
  by_source: Record<string, number>
  insights: {
    malware: { name: string; count: number; by_type: Record<string, number> }[]
    threat_types: { name: string; count: number }[]
    daily: { name: string; count: number }[]
    new_24h: number
    new_7d: number
    high_confidence: number
    last_synced: string | null
  }
}

export interface EasmSummary {
  asset_id: number
  registration?: Record<string, unknown>
  counts: Record<string, number>
  subdomains: string[]
  ips: { ip: string; org?: string; network?: string; country?: string }[]
  certs: { count: number; soonest_not_after?: string }
  email: { spf?: boolean; dmarc?: boolean; dmarc_policy?: string; dkim: boolean; mta_sts: boolean; tls_rpt: boolean; bimi: boolean }
  cdn_waf: { provider: string; kind: string }[]
  exposed_paths: { path: string; status: number; severity: string; label: string }[]
  apis: string[]
  related_domains: string[]
  repos: string[]
  smtp: { mx: string; starttls: boolean }[]
  well_known: Record<string, boolean>
  archived_urls: number
  scripts: number
  last_run?: EasmRun
}

export interface EasmRecordChange {
  category: string
  key: string
  source: string
  method: string
  first_seen: string
  last_seen: string
}

export interface EasmChangeSet {
  asset_id: number
  since_run?: EasmRun
  latest_run?: EasmRun
  added: EasmRecordChange[]
  removed: EasmRecordChange[]
  added_by_category: Record<string, number>
  removed_by_category: Record<string, number>
  note?: string
}

export interface Asset {
  id: number
  client_id?: number
  kind: string
  value: string
  label: string
  tags: string[]
  last_scan_id?: number
  last_scanned_at?: string
  created_at: string
  last_grade?: string
  last_score?: number
  cve_count: number
  kev_count: number
  // Inventory document (migration 00061)
  account_id?: number
  description: string
  environment: string
  owner: string
  criticality: string
  status: string
  attrs: Record<string, unknown>
  notes: string
  source: string
  verified_at?: string
  updated_at: string
  sbom_count: number
  link_count: number
}

// The editable part of an asset.
export interface AssetDoc {
  account_id?: number | null
  label: string
  description: string
  environment: string
  owner: string
  criticality: string
  status: string
  tags: string[]
  attrs: Record<string, unknown>
  notes: string
}

// A cloud account, on-prem site or SaaS (DNS host) a client's assets live in.
export interface Account {
  id: number
  client_id: number
  name: string
  kind: 'cloud' | 'onprem' | 'saas'
  provider: string
  external_id: string
  region: string
  description: string
  attrs: Record<string, unknown>
  created_at: string
  asset_count: number
}

export interface AssetLink {
  kind: string
  direction: 'out' | 'in'
  note: string
  other_id: number
  other_kind: string
  value: string
  label: string
  status: string
}

export interface AssetChange {
  at: string
  actor: string
  field: string
  old: string
  new: string
}

export interface AssetRelation {
  from_id: number
  to_id: number
  kind: string
}

export interface IPScanReport {
  ip: string
  version: number
  type: string
  ptr?: string
  net: {
    ip: string
    ptr?: string
    asn?: string
    as_org?: string
    net_name?: string
    net_range?: string
    country?: string
    org?: string
  } | null
  geo: {
    country?: string
    country_code?: string
    region?: string
    city?: string
    zip?: string
    timezone?: string
    lat?: number
    lon?: number
    isp?: string
    org?: string
    as?: string
    as_name?: string
    mobile: boolean
    proxy: boolean
    hosting: boolean
  } | null
  blocklist: {
    checked: number
    listed: number
    hits: { zone: string; codes: string[]; reason?: string }[]
    lists: string[]
  } | null
  flags: string[]
  score: number
  verdict: 'clean' | 'suspicious' | 'malicious'
  scanned_at: string
  duration: string
  errors: string[]
}

export interface ScanConfig {
  active_available: boolean
  allow_private: boolean
  // Nuclei template categories the active scan covers, largest first.
  active_catalog?: ScanCategory[]
  active_total?: number
}

export interface ScanPhase {
  name: string
  status: 'pending' | 'running' | 'done'
}

export interface ScanProgress {
  phases: ScanPhase[]
  active?: {
    templates: number
    requests: number
    total: number
    percent: number
    matched: number
  }
  // Findings recorded so far, sorted by severity — streamed as each check
  // completes so the UI can show results before the scan finishes.
  findings?: ScanFinding[]
}

export interface ScanJob {
  id: number
  target: string
  host: string
  active: boolean
  status: 'queued' | 'running' | 'done' | 'error'
  progress: ScanProgress
  report?: ScanReport
  stored_id?: number
  error?: string
  cached: boolean
}

export interface ScanSummary {
  id: number
  target: string
  host: string
  grade: string
  score: number
  created_at: string
}

// Security frameworks in the Standards explorer (800-53, 800-171, SSDF, CPG,
// and plain-language summaries of ISO 27001, PCI DSS, SOC 2, CIS).
export interface FrameworkMeta {
  id: string
  name: string
  short: string
  publisher: string
  version: string
  url: string
  kind: 'official' | 'summary'
  category: 'framework' | 'catalogue' | 'standard'
  description: string
  notice?: string
  count: number
  kinds: Record<string, number>
}

export interface FrameworkRef {
  source: string
  framework?: string
  ids: string[]
}

export interface FrameworkControl {
  id: string
  parent?: string
  kind: string
  title: string
  statement?: string
  guidance?: string
  practice?: string[]
  related?: string[]
  refs?: FrameworkRef[]
  attrs?: Record<string, unknown>
  children: number
  attack_count: number
}

export interface FrameworkControlDetail {
  control: FrameworkControl
  ancestors: FrameworkControl[]
  children: FrameworkControl[]
  referred_by: { framework: string; id: string; title: string }[]
  techniques: { id: string; name: string }[]
  detail?: ControlGuidance
}

// Pahredar's written guidance for one control (backend frameworks.Detail).
export interface ControlGuidance {
  id: string
  summary: string
  intent: string
  requirements: string[]
  risks: string[]
  attributes: Record<string, string[] | string>
  applicability: { exclusion: 'never' | 'rare' | 'possible'; notes: string; examples: string[] }
  implement: { small: string[]; growing: string[]; enterprise: string[]; examples: GuidanceExample[] }
  maturity: { level: number; name: string; text: string }[]
  documents: { slug: string; mandatory: boolean; why: string }[]
  evidence: GuidanceEvidence[]
  audit: { questions: string[]; inspect: string[]; sampling: string; nonconformities: { major: string[]; minor: string[] }; tips: string[] }
  pitfalls: string[]
  related: string[]
  mappings: Record<string, string[]>
  pahredar: { feature: string; provides: string; path: string }[]
}

export interface GuidanceExample { title: string; text: string; code?: string }

export interface GuidanceEvidence {
  id: string
  name: string
  type: string
  good: string
  collect: string[]
  commands?: GuidanceExample[]
  frequency: string
  owner: string
  retention: string
  sample: string
}

export interface FrameworkDocument {
  slug: string
  title: string
  kind: string
  mandatory: boolean
  clauses: string[]
  controls: string[]
  owner: string
  approver: string
  review: string
  purpose: string
  audience: string
  tips: string[]
  body?: string
  used_by: string[]
}

export interface GuideSection { title: string; text: string; items?: string[] }

export interface FrameworkGuide {
  overview: string
  structure: GuideSection[]
  journey: { key: string; title: string; duration: string; what: string; steps: string[]; outputs: string[]; clauses: string[]; tips: string[] }[]
  audits: GuideSection[]
  roles: GuideSection[]
  timeline: GuideSection[]
  faq: GuideSection[]
  detailed: string[]
  mandatory_documents: FrameworkDocument[]
}

// CveLibrary is what a CVE connects to in the knowledge base: CWE → CAPEC →
// ATT&CK (direct CTID mapping or via CAPEC) → D3FEND / CAR / NIST 800-53,
// plus OpenCRE topics covering the CWEs.
export interface CveLibLink { id: string; name: string; group?: string; count: number }
export interface CveLibrary {
  mappings: { technique_id: string; mapping_type: string; technique_name: string; capability_group: string | null; comments: string | null }[]
  cwes: { id: string; name: string; abstraction?: string; cve_count: number }[]
  capec: { id: string; name: string; abstraction: string | null; severity: string | null; likelihood: string | null; description: string | null; execution_flow: string[]; prerequisites: string[]; indicators: string[]; mitigations: string[]; via_cwe: string[]; techniques: string[] }[]
  techniques: { id: string; name: string; tactics: string[]; direct: boolean; mapping_types: string[]; via_capec: string[] }[]
  d3fend: CveLibLink[]
  car: CveLibLink[]
  controls: CveLibLink[]
  standards: OpenCreTopic[]
}
