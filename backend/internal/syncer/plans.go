package syncer

// Plan describes what a source's sync does, for the sources views: the
// upstream requests it makes, whether it updates incrementally from a cursor
// or replaces a snapshot, the tables it writes and what it needs to run.
type Plan struct {
	Mode   string   `json:"mode"` // incremental | snapshot | derived
	Steps  []Step   `json:"steps"`
	Writes []string `json:"writes"`
	Needs  string   `json:"needs,omitempty"`
	Notes  string   `json:"notes,omitempty"`
}

// Step is one upstream request (or local job) a sync makes.
type Step struct {
	Method string `json:"method"` // GET, POST, SQL
	URL    string `json:"url"`
	What   string `json:"what"`
}

func get(url, what string) Step  { return Step{Method: "GET", URL: url, What: what} }
func post(url, what string) Step { return Step{Method: "POST", URL: url, What: what} }
func sql(what string) Step       { return Step{Method: "SQL", What: what} }

const gh = "https://raw.githubusercontent.com/"

// Plans is the description of every source the scheduler knows.
var Plans = map[string]Plan{
	"oci": {Mode: "snapshot", Writes: []string{"asset (compute: packages, kernel, services, ports, ingress rules)", "sbom (when the package set changes)", "asset_change"},
		Steps: []Step{
			get("https://iaas.{region}.oraclecloud.com/20160918/instances/{id}", "Each active compute asset whose identifier is an OCI instance OCID: state and shape"),
			get("https://iaas.{region}.oraclecloud.com/20160918/vnicAttachments · vnics · networkSecurityGroups/{id}/securityRules · securityLists/{id}", "IPs and every ingress rule that reaches the instance"),
			post("https://iaas.{region}.oraclecloud.com/20180530/instanceAgentCommands", "Run Command: uname, os-release, reboot flag, apt upgradable count, running services, listening ports (ss), dpkg-query — all read-only, as the agent's unprivileged user"),
			get("https://objectstorage.{region}.oraclecloud.com/n/{ns}/b/pahredar-collect/o/inventory/{host}/{time}.txt", "The command output the instance wrote"),
			post("https://api.osv.dev/v1/querybatch", "New OS SBOM checked against OSV, only when the package set changed"),
		},
		Needs: "OCI_COLLECT_TENANCY, OCI_COLLECT_USER, OCI_COLLECT_FINGERPRINT, OCI_COLLECT_REGION, OCI_COLLECT_NAMESPACE, OCI_COLLECT_KEY; the pahredar-collector user and the pahredar-collect-targets dynamic group (infra/stacks/oci/pahredar.tf)",
		Notes: "No SSH: the Oracle Cloud Agent's Run Command plugin must be running on each instance. Paused and offboarded clients and retired assets are skipped."},
	SourceCVEList: {Mode: "incremental", Writes: []string{"cve", "cve_affected"},
		Steps: []Step{
			get("https://github.com/CVEProject/cvelistV5/releases", "Bootstrap: the daily baseline release (all CVE JSON 5 records)"),
			get("https://api.github.com/repos/CVEProject/cvelistV5", "Updates: delta files published since the cursor"),
		},
		Notes: "The cursor is the last delta read; if it is too old the next run re-reads the baseline."},
	SourceNVD: {Mode: "incremental", Writes: []string{"cve (scores, CPEs, CWE, NVD status)"},
		Steps: []Step{get("https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=…&lastModEndDate=…", "CVEs modified since the cursor, in 120-day windows")},
		Needs: "NVD_API_KEY (optional; about 10× faster)", Notes: "Paged at 2,000 records with the NVD rate limit."},
	SourceKEV: {Mode: "snapshot", Writes: []string{"kev"},
		Steps: []Step{get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "The whole KEV catalog")}},
	SourceEPSS: {Mode: "snapshot", Writes: []string{"epss", "epss_history"},
		Steps: []Step{get("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", "Today's score and percentile for every CVE")}},
	SourceEUVD: {Mode: "snapshot", Writes: []string{"euvd_exploited"},
		Steps: []Step{get("https://euvdservices.enisa.europa.eu/api/search?exploited=true&size=100&page=…", "ENISA's exploited list, paged")}},
	SourceVulnCheck: {Mode: "snapshot", Writes: []string{"vulncheck_kev"},
		Steps: []Step{get("https://api.vulncheck.com/v3/index/vulncheck-kev", "VulnCheck KEV index, paged")}, Needs: "VULNCHECK_API_TOKEN"},
	SourceGHSA: {Mode: "incremental", Writes: []string{"advisory"},
		Steps: []Step{get("https://api.github.com/advisories?type=reviewed&per_page=100&sort=published&direction=desc", "Reviewed advisories, newest first, until the cursor")}, Needs: "GITHUB_TOKEN"},
	SourceDebian: {Mode: "snapshot", Writes: []string{"debian_status"},
		Steps: []Step{get("https://security-tracker.debian.org/tracker/data/json", "Per-package, per-release status for every CVE")}},
	"exploitdb": {Mode: "snapshot", Writes: []string{"exploit (source exploitdb)"},
		Steps: []Step{get("https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", "The Exploit-DB index")}},
	"metasploit": {Mode: "snapshot", Writes: []string{"exploit (source metasploit)"},
		Steps: []Step{get(gh+"rapid7/metasploit-framework/master/db/modules_metadata_base.json", "Module metadata, with CVE references and check support")}},
	"nuclei": {Mode: "snapshot", Writes: []string{"exploit (source nuclei)"},
		Steps: []Step{get(gh+"projectdiscovery/nuclei-templates/main/cves.json", "CVE templates index")}},
	"github": {Mode: "snapshot", Writes: []string{"exploit (source github)"},
		Steps: []Step{get(gh+"nomi-sec/PoC-in-GitHub/master/README.md", "PoC repositories per CVE")}},
	"trickest": {Mode: "snapshot", Writes: []string{"exploit (source trickest)"},
		Steps: []Step{get(gh+"trickest/cve/main/references.txt", "Exploit and write-up references per CVE")}},
	"sigma": {Mode: "snapshot", Writes: []string{"detection_rule (source sigma)"},
		Steps: []Step{get("https://codeload.github.com/SigmaHQ/sigma/tar.gz/refs/heads/master", "The SigmaHQ repository; rules naming a CVE are kept")}},
	"suricata": {Mode: "snapshot", Writes: []string{"detection_rule (source suricata)"},
		Steps: []Step{get("https://rules.emergingthreats.net/open/suricata-7.0/emerging-all.rules", "ET Open ruleset; rules referencing a CVE are kept")}},
	"snort": {Mode: "snapshot", Writes: []string{"detection_rule (source snort)"},
		Steps: []Step{get("https://www.snort.org/downloads/community/snort3-community-rules.tar.gz", "Snort 3 community rules")}},
	"nmap": {Mode: "snapshot", Writes: []string{"detection_rule (source nmap)"},
		Steps: []Step{get("https://svn.nmap.org/nmap/scripts/script.db", "NSE script list, then each vuln script's CVE references")}},
	"splunk": {Mode: "snapshot", Writes: []string{"detection_rule (source splunk)"},
		Steps: []Step{get("https://codeload.github.com/splunk/security_content/tar.gz/refs/heads/develop", "Splunk ESCU detections")}},
	"elastic": {Mode: "snapshot", Writes: []string{"detection_rule (source elastic)"},
		Steps: []Step{get("https://codeload.github.com/elastic/detection-rules/tar.gz/refs/heads/main", "Elastic detection rules")}},
	"yara": {Mode: "snapshot", Writes: []string{"detection_rule (source yara)"},
		Steps: []Step{get("https://codeload.github.com/Neo23x0/signature-base/tar.gz/refs/heads/master", "signature-base YARA rules")}},
	"greenbone": {Mode: "snapshot", Writes: []string{"detection_rule (source greenbone)"},
		Steps: []Step{get("https://registry.community.greenbone.net", "Greenbone Community Feed NASL tests (OCI registry)")}, Notes: "Weekly; the registry intermittently resets HTTP/2 streams."},
	SourceIOC: {Mode: "snapshot", Writes: []string{"ioc"},
		Steps: []Step{
			get("https://feodotracker.abuse.ch/downloads/ipblocklist.json", "Feodo Tracker botnet C2 IPs"),
			post("https://threatfox-api.abuse.ch/api/v1/", `ThreatFox {"query":"get_iocs","days":3}`),
			get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/", "URLhaus: the 1,000 newest malware URLs"),
			post("https://mb-api.abuse.ch/api/v1/", "MalwareBazaar query=get_recent&selector=time (last hour)"),
		},
		Needs: "ABUSECH_AUTH_KEY", Notes: "Upserted on type + value + source; feed details kept in ioc.detail."},
	SourceFeeds: {Mode: "snapshot", Writes: []string{"feed_article"},
		Steps: []Step{
			get("(~80 RSS / Atom / GitHub feeds)", "Every news, research, vendor PSIRT and government feed — listed on the News and Advisories sources tabs"),
			get("(article pages)", "Up to 150 new pages + 120 backfill pages per run, for CVEs, IOCs and a preview"),
			sql("Tag articles: topics, actors, malware, vendors, techniques, indicators"),
		},
		Notes: "Kept 7 days (news, research), 30 days (vendor) or 60 days (government); bookmarked articles are kept."},
	SourceStats: {Mode: "derived", Writes: []string{"vendor_stats", "product stats"},
		Steps: []Step{sql("Refresh the vendor and product rollups from cve_affected")}, Notes: "Also runs after CVE List, NVD or KEV change data."},
	SourceAttack: {Mode: "snapshot", Writes: []string{"attack_mapping"},
		Steps: []Step{get(gh+"center-for-threat-informed-defense/mappings-explorer/main/mappings/kev/…/enterprise.json", "CTID KEV → ATT&CK mappings")}},
	SourceAttackMatrix: {Mode: "snapshot", Writes: []string{"attack_tactic", "attack_technique", "attack_group", "attack_software", "attack_mitigation", "attack_campaign", "attack_datasource"},
		Steps: []Step{get(gh+"mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json", "Enterprise ATT&CK STIX bundle")}},
	SourceAttackDomains: {Mode: "snapshot", Writes: []string{"attack_* (domain ics, mobile)"},
		Steps: []Step{
			get(gh+"mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json", "ICS ATT&CK STIX bundle"),
			get(gh+"mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json", "Mobile ATT&CK STIX bundle"),
		}},
	SourceCAPEC: {Mode: "snapshot", Writes: []string{"capec"},
		Steps: []Step{get("https://capec.mitre.org/data/csv/1000.csv.zip", "CAPEC mechanisms-of-attack view")}},
	SourceCWE: {Mode: "snapshot", Writes: []string{"cwe", "cwe_count"},
		Steps: []Step{get("https://cwe.mitre.org/data/xml/cwec_latest.xml.zip", "The full CWE catalogue")}},
	SourceD3fend: {Mode: "snapshot", Writes: []string{"d3fend_technique"},
		Steps: []Step{get("https://d3fend.mitre.org/ontologies/d3fend.csv", "D3FEND countermeasures")}},
	SourceD3fendMap: {Mode: "snapshot", Writes: []string{"attack_d3fend"},
		Steps: []Step{get("https://d3fend.mitre.org/api/offensive-technique/attack/{technique}.json", "Countermeasures per ATT&CK technique")}},
	SourceCAR: {Mode: "snapshot", Writes: []string{"car_analytic"},
		Steps: []Step{get("https://car.mitre.org/data/analytics.json", "CAR analytics")}},
	SourceControls: {Mode: "snapshot", Writes: []string{"attack_control"},
		Steps: []Step{get(gh+"center-for-threat-informed-defense/mappings-explorer/main/mappings/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/nist_800_53-rev5_attack-16.1-enterprise.json", "CTID 800-53 → ATT&CK mappings")}},
	SourceFrameworks: {Mode: "snapshot", Writes: []string{"framework_control"},
		Steps: []Step{
			get(gh+"usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/…", "NIST 800-53 catalog and baselines (OSCAL)"),
			get(gh+"usnistgov/oscal-content/main/nist.gov/SP800-171/…", "NIST 800-171 and SSDF (OSCAL)"),
			sql("CISA CPG, ISO 27001, PCI DSS, SOC 2, CIS summaries embedded in Pahredar"),
		}},
	SourceCSF: {Mode: "snapshot", Writes: []string{"csf_element"},
		Steps: []Step{get(gh+"usnistgov/oscal-content/main/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json", "CSF 2.0 catalog (OSCAL)")}},
	SourceOpenCRE: {Mode: "snapshot", Writes: []string{"opencre_topic"},
		Steps: []Step{get("https://www.opencre.org/rest/v1/root_cres", "OpenCRE root topics, then each topic's links")}},
	SourceASVS: {Mode: "snapshot", Writes: []string{"asvs_requirement"},
		Steps: []Step{get("https://github.com/OWASP/ASVS/releases/download/latest/…flat.json", "ASVS requirements")}},
	SourceMASVS: {Mode: "snapshot", Writes: []string{"masvs_control"},
		Steps: []Step{get("https://github.com/OWASP/masvs/releases/download/v2.1.0/OWASP_MASVS.yaml", "MASVS controls")}},
	SourceWSTG: {Mode: "snapshot", Writes: []string{"wstg_test"},
		Steps: []Step{get(gh+"OWASP/wstg/master/checklists/checklist.json", "WSTG test checklist")}},
}
