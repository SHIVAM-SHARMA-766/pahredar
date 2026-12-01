package feeds

import (
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// TagVersion is bumped whenever entity extraction changes, so stored
// articles are re-tagged on the next feed sync.
const TagVersion = 4

// Entities is what an article mentions that Pahredar can link to, beyond
// its CVE IDs.
type Entities struct {
	IPs        []string `json:"ips,omitempty"`
	Domains    []string `json:"domains,omitempty"`
	URLs       []string `json:"urls,omitempty"`
	Hashes     []string `json:"hashes,omitempty"`
	Techniques []Ref    `json:"techniques,omitempty"`
	Actors     []Ref    `json:"actors,omitempty"`
	Malware    []Ref    `json:"malware,omitempty"`
	Vendors    []Ref    `json:"vendors,omitempty"`
	Topics     []string `json:"topics,omitempty"`
}

// Ref names a Pahredar entity: an ATT&CK id (G0007, S0154, T1059), a vendor
// key, or empty for a malware family known only from threat-intel feeds
// (Type then names the indicator type most of its IOCs have).
type Ref struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

// Dictionary is the set of names an Extractor recognises, built from
// Pahredar's own data (ATT&CK, threat-intel families, CVE vendors).
type Dictionary struct {
	Actors     []DictEntry // ATT&CK groups: name + aliases
	Malware    []DictEntry // ATT&CK software + IOC malware families
	Vendors    []DictEntry // CVE vendors
	Techniques map[string]string
}

type DictEntry struct {
	Ref   Ref
	Names []string
}

// Extractor finds entities in article text.
type Extractor struct {
	actors, malware, vendors *matcher
	techniques               map[string]string
}

type matcher struct {
	re   *regexp.Regexp
	refs map[string]Ref
}

// Names that are ordinary words or too generic to mean the entity in prose:
// stopNames for actors and malware, stopVendors for vendors.
var stopNames, stopVendors = map[string]bool{}, map[string]bool{}

func init() {
	for _, n := range strings.Split("Empire,Havoc,Ninja,Prestige,Royal,Explosive,Mosquito,Spark,Sliver,Responder,Chaos,Pandora,Phoenix,Carbon,Crutch,Machete,Rover,Proton,Pony,Flame,Maze,Medusa,Cactus,Denis,Ramsay,Matryoshka,Starship,Agent,Unknown,Remote,Hammer,Thunder,Shadow,Reaver,Dragon,Tiger,Panda,Kitten,Spider,Bear,Axiom,Lead,Gold,Iron,Silence,Patchwork,Windows,Linux,Android,Apple,Google,Microsoft,Amazon,Cloud,Office,Outlook,Chrome,Python,Golang,Mobile,Windows Defender,Mirage,Komplex,Cherry,Peppy,Pupy,Kasidet,Prometheus,Ursa,Hydra,Titan,Orion,Nebula,Zeus,Atlas,Apollo,Mercury,Neptune,Pluto,Venus,Saturn,Mars,Jupiter,Ghost,Phantom,Specter,Spectre,Mustang,Stealth,Cobalt,Chimera,Hermes,Comet,Raccoon,Snake,Turtle,Dropbox,Slack,Telegram,Discord,GitHub,Signal,Teams,Zoom,Expand,Milan,Kevin,Solar,Octopus,Wiper,Escobar,ConnectWise,Play,Inception,Hydraq,Spring,Quest,Gentlemen,Prometei,Mythic,Rhino,Volt,Storm,Typhoon,Blizzard,Sleet,Tempest,Sandstorm,Hazel,Cadet,Aria,Ruby,Opal,Jade,Amber", ",") {
		stopNames[n] = true
	}
	for _, n := range strings.Split("Open,Data,Digital,Global,Security,Systems,Software,Network,Networks,Cloud,Mobile,Office,Online,Media,Technologies,Technology,Solutions,Services,Group,Labs,Project,Foundation,Team,Community,Free,Simple,Smart,Advanced,Total,Express,Unknown,Generic,Server,Studio,Plugin,Theme,Code,Web,Apps,Home,Core,Node,Next,Ruby,Rust,Swift,Go,Java,Linux,Debian,Ubuntu,Python,Jenkins,Grafana,Docker,Spring,Quest,Intel,Signal,Zoom,Apache,Mitel,Avaya,Unify,Progress,Epic,Ivy,Zone,Fortra,Sage", ",") {
		stopVendors[n] = true
	}
}

func newMatcher(entries []DictEntry, minLen int, stop map[string]bool) *matcher {
	m := &matcher{refs: map[string]Ref{}}
	var names []string
	for _, e := range entries {
		if stop[e.Ref.Name] { // a stopped entity is skipped with all its aliases
			continue
		}
		for _, n := range e.Names {
			n = strings.TrimSpace(n)
			if len(n) < minLen || stop[n] {
				continue
			}
			if _, dup := m.refs[n]; dup {
				continue
			}
			m.refs[n] = e.Ref
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return m
	}
	// Longest first, so "Lazarus Group" wins over a shorter alias.
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = regexp.QuoteMeta(n)
	}
	m.re = regexp.MustCompile(`(?:^|[^\pL\pN_-])(` + strings.Join(quoted, "|") + `)(?:$|[^\pL\pN_])`)
	return m
}

func (m *matcher) find(text string) []Ref {
	if m.re == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Ref
	for _, sm := range m.re.FindAllStringSubmatch(text, -1) {
		r := m.refs[sm[1]]
		key := r.ID + "|" + r.Name
		if !seen[key] {
			seen[key] = true
			out = append(out, r)
		}
	}
	return out
}

func NewExtractor(d Dictionary) *Extractor {
	return &Extractor{
		actors:     newMatcher(d.Actors, 4, stopNames),
		malware:    newMatcher(d.Malware, 5, stopNames),
		vendors:    newMatcher(d.Vendors, 4, stopVendors),
		techniques: d.Techniques,
	}
}

var (
	// Defanged forms: hxxp, [.], (.), {.}, [dot], [:]
	refangers  = strings.NewReplacer("hxxps", "https", "hxxp", "http", "HXXPS", "https", "HXXP", "http", "[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "(dot)", ".", "[:]", ":", "[://]", "://")
	defangMark = regexp.MustCompile(`(?i)hxxp|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[:\]`)
	ipRe       = regexp.MustCompile(`(?:^|[^\d.])((?:\d{1,3}\.){3}\d{1,3})(?:$|[^\d.])`)
	urlRe      = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>()\[\]{}]+`)
	domainRe   = regexp.MustCompile(`(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b`)
	hashRe     = regexp.MustCompile(`\b([a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b`)
	techRe     = regexp.MustCompile(`\bT\d{4}(?:\.\d{3})?\b`)
	versionPre = regexp.MustCompile(`(?i)(version|v|ver\.?|build|release)\s*$`)
	sha1Word   = regexp.MustCompile(`(?i)\bsha-?1\b`)
	// iocContext: the text presents indicators (an IOC section, C2 talk,
	// malware samples). Without it, plain IPs and hashes are usually package
	// checksums, examples or infrastructure, not indicators.
	iocContext = regexp.MustCompile(`(?i)indicators? of compromise|\bIoCs?\b|\bc2\b|command[- ]and[- ]control|malware samples?|malicious (ip|domain|url|file|hash|infrastructure)|file hash(es)?|sha-?256 hash(es)?|md5 hash(es)?|network indicators|host-based indicators`)
)

// Extract finds entities in an article. Topics and vendors come from the
// title and summary only (the body names many companies in passing);
// indicators, techniques, actors and malware also from the body.
func (x *Extractor) Extract(title, summary, body string) Entities {
	head := title + "\n" + summary
	all := head + "\n" + body
	e := Entities{
		Topics:  Topics(head),
		Vendors: x.vendors.find(head),
		Actors:  x.actors.find(all),
		Malware: x.malware.find(all),
	}
	for _, id := range uniq(techRe.FindAllString(all, -1)) {
		if name, ok := x.techniques[id]; ok {
			e.Techniques = append(e.Techniques, Ref{ID: id, Name: name})
		}
	}
	e.IPs, e.Domains, e.URLs, e.Hashes = IOCs(all)
	// A named threat actor makes it an APT / threat-actor story.
	if len(e.Actors) > 0 && !slices.Contains(e.Topics, "apt") {
		e.Topics = append(e.Topics, "apt")
	}
	return e
}

// IOCs returns the indicators in text. Domains and URLs count only when
// defanged (evil[.]com, hxxp://…): ordinary links in an article are its
// sources, not indicators. IPs must be public and not part of a version
// string; 40-hex values count as SHA-1 only when the text says SHA-1 (they
// are usually git commits otherwise).
func IOCs(text string) (ips, domains, urls, hashes []string) {
	refanged := refangers.Replace(text)
	context := iocContext.MatchString(text)
	for _, m := range ipRe.FindAllStringSubmatchIndex(refanged, -1) {
		ip := refanged[m[2]:m[3]]
		if versionPre.MatchString(refanged[max(0, m[2]-12):m[2]]) {
			continue
		}
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() || a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || ip[0] == '0' {
			continue
		}
		// A plain IP counts only in IOC context; a defanged one always.
		if !context && !strings.Contains(text, strings.Replace(ip, ".", "[.]", -1)) && !defangedIP(text, ip) {
			continue
		}
		ips = append(ips, ip)
	}
	// Defanged spans: tokens of the original text carrying a defang mark.
	for _, tok := range strings.Fields(text) {
		if !defangMark.MatchString(tok) {
			continue
		}
		t := strings.Trim(refangers.Replace(tok), `.,;:!?"'()[]{}<>`)
		if u := urlRe.FindString(t); u != "" {
			urls = append(urls, strings.TrimRight(u, ".,;:"))
			if d := domainRe.FindString(strings.SplitN(strings.SplitN(u, "://", 2)[1], "/", 2)[0]); d != "" && !isIP(d) {
				domains = append(domains, strings.ToLower(d))
			}
			continue
		}
		if d := domainRe.FindString(t); d != "" && !isIP(d) && strings.Contains(d, ".") {
			domains = append(domains, strings.ToLower(d))
		}
	}
	allowSHA1 := sha1Word.MatchString(text)
	if !context {
		return uniq(ips), uniq(domains), uniq(urls), nil
	}
	for _, h := range hashRe.FindAllString(text, -1) {
		if len(h) == 40 && !allowSHA1 {
			continue
		}
		if strings.Count(h, string(h[0])) == len(h) || !strings.ContainsAny(strings.ToLower(h), "abcdef") || !strings.ContainsAny(h, "0123456789") {
			continue
		}
		hashes = append(hashes, strings.ToLower(h))
	}
	return uniq(ips), uniq(domains), uniq(urls), uniq(hashes)
}

// defangedIP reports whether ip appears defanged in text, e.g. 1.2.3[.]4.
func defangedIP(text, ip string) bool {
	for _, tok := range strings.Fields(text) {
		if defangMark.MatchString(tok) && strings.Contains(refangers.Replace(tok), ip) {
			return true
		}
	}
	return false
}

func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func uniq(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// topicRules: a topic applies when one of its patterns matches the title or
// summary. Upper-case acronyms are matched case-sensitively.
var topicRules = []struct {
	key string
	re  *regexp.Regexp
}{
	{"ransomware", regexp.MustCompile(`(?i)\b(ransomware|ransom note|extortion|double extortion|lockbit|blackcat|alphv|akira|clop|cl0p|black basta|rhysida|qilin|play ransomware|medusa ransomware)\b`)},
	{"breach", regexp.MustCompile(`(?i)\b(data breach|breach(ed)?|data leak|leaked|stolen data|exposed data|hacked|compromised (accounts|data|systems)|records exposed)\b`)},
	{"vulnerability", regexp.MustCompile(`(?i)\b(vulnerabilit(y|ies)|zero-day|0-day|zero day|cve-\d{4}-\d+|flaw|security update|patch(es|ed)?|remote code execution|exploit(ed|ation|s)?)\b|\bRCE\b`)},
	{"malware", regexp.MustCompile(`(?i)\b(malware|trojan|backdoor|botnet|infostealer|info-stealer|stealer|loader|spyware|worm|rootkit|wiper|keylogger|dropper)\b|\bRATs?\b`)},
	{"phishing", regexp.MustCompile(`(?i)\b(phishing|smishing|vishing|spear-phishing|credential harvesting|business email compromise|social engineering|fake (login|site|page)s?)\b|\bBEC\b`)},
	{"apt", regexp.MustCompile(`(?i)\b(state-sponsored|nation-state|state-backed|cyber ?espionage|espionage|threat actors?|hacking group|advanced persistent threat)\b|\bAPT\s?\d*\b`)},
	{"policy", regexp.MustCompile(`(?i)\b(regulation|regulators?|legislation|new law|laws|executive order|sanction(s|ed)?|compliance|gdpr|nis2|directive|fined|fines|lawsuit|settlement|policy)\b|\bSEC\b`)},
	{"law-enforcement", regexp.MustCompile(`(?i)\b(arrest(ed|s)?|takedown|taken down|seized|seizure|indicted|charged|sentenced|extradited|europol|interpol|fbi|police|law enforcement|operation [A-Z][a-z]+)\b`)},
	{"ai", regexp.MustCompile(`(?i)\b(artificial intelligence|generative ai|genai|llms?|large language model|chatgpt|openai|gemini|copilot|deepfakes?|machine learning|ai agents?|prompt injection)\b|\bAI\b`)},
	{"cloud", regexp.MustCompile(`(?i)\b(cloud|aws|azure|google cloud|gcp|kubernetes|container|saas|s3 bucket|entra|okta|snowflake)\b`)},
	{"supply-chain", regexp.MustCompile(`(?i)\b(supply[- ]chain|npm|pypi|rubygems|crates\.io|open[- ]source package|malicious packages?|typosquat\w*|dependency|github actions)\b`)},
	{"crypto", regexp.MustCompile(`(?i)\b(crypto(currency)?|bitcoin|ethereum|wallet|defi|blockchain|crypto exchange|pig butchering|scam|fraud)\b`)},
	{"ddos", regexp.MustCompile(`(?i)\b(ddos|denial[- ]of[- ]service)\b`)},
	{"ics", regexp.MustCompile(`(?i)\b(industrial control|scada|plc|critical infrastructure|operational technology|water utility|power grid|energy sector)\b|\b(ICS|OT)\b`)},
	{"mobile", regexp.MustCompile(`(?i)\b(android|ios|iphone|ipad|mobile app|google play|app store|smartphone)\b`)},
	{"privacy", regexp.MustCompile(`(?i)\b(privacy|surveillance|tracking|personal data|data protection|facial recognition)\b`)},
}

// Topics returns the topic keys whose patterns match text.
func Topics(text string) []string {
	var out []string
	for _, r := range topicRules {
		if r.re.MatchString(text) {
			out = append(out, r.key)
		}
	}
	return out
}
