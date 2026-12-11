// Package frameworks loads the security frameworks shown in the Standards
// explorer: NIST SP 800-53, SP 800-171 and the SSDF from NIST's official OSCAL
// catalogs; CISA's CPGs (public domain) and original plain-language summaries
// of ISO/IEC 27001, PCI DSS, SOC 2 and CIS Controls from embedded data files.
package frameworks

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/oscal"
)

//go:embed data/*.json
var dataFS embed.FS

// Meta describes one framework. Kind "official" is the publisher's own text;
// "summary" is Pahredar's original wording, not the standard itself.
type Meta struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Short       string `json:"short"`
	Publisher   string `json:"publisher"`
	Version     string `json:"version"`
	URL         string `json:"url"`
	Kind        string `json:"kind"`
	Category    string `json:"category"` // framework | catalogue | standard
	Description string `json:"description"`
	Notice      string `json:"notice,omitempty"`
}

const summaryNotice = "Original plain-language summaries written for Pahredar — not the official text. Control numbers and short names identify the published requirements; consult the official standard from its publisher for the authoritative wording."

// Registry lists the frameworks in display order.
var Registry = []Meta{
	{ID: "nist-800-53", Category: "catalogue", Name: "NIST SP 800-53 Rev. 5", Short: "800-53", Publisher: "NIST", Version: "5.2.0", Kind: "official",
		URL:         "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
		Description: "The full catalogue of security and privacy controls for information systems, with Low, Moderate, High and Privacy baselines."},
	{ID: "nist-800-171", Category: "catalogue", Name: "NIST SP 800-171 Rev. 3", Short: "800-171", Publisher: "NIST", Version: "Rev. 3", Kind: "official",
		URL:         "https://csrc.nist.gov/pubs/sp/800/171/r3/final",
		Description: "Requirements for protecting Controlled Unclassified Information in non-federal systems — the basis of CMMC."},
	{ID: "nist-ssdf", Category: "framework", Name: "NIST SSDF (SP 800-218)", Short: "SSDF", Publisher: "NIST", Version: "1.1", Kind: "official",
		URL:         "https://csrc.nist.gov/pubs/sp/800/218/final",
		Description: "Secure Software Development Framework: practices and tasks for building secure software, cross-referenced to other standards."},
	{ID: "cisa-cpg", Category: "framework", Name: "CISA Cross-Sector CPGs", Short: "CPG", Publisher: "CISA", Version: "1.0.1", Kind: "official",
		URL:         "https://www.cisa.gov/cross-sector-cybersecurity-performance-goals",
		Description: "Baseline cybersecurity performance goals for critical infrastructure, each with the ATT&CK techniques it addresses."},
	{ID: "iso-27001", Category: "standard", Name: "ISO/IEC 27001:2022 Annex A", Short: "ISO 27001", Publisher: "ISO/IEC", Version: "2022", Kind: "summary",
		URL: "https://www.iso.org/standard/27001", Notice: summaryNotice,
		Description: "The management-system clauses (4–10) and the 93 Annex A controls, each with implementation steps, audit evidence and common gaps."},
	{ID: "pci-dss", Category: "standard", Name: "PCI DSS v4.0", Short: "PCI DSS", Publisher: "PCI SSC", Version: "4.0", Kind: "summary",
		URL: "https://www.pcisecuritystandards.org/document_library/", Notice: summaryNotice,
		Description: "The twelve requirements for protecting payment card data and their second-level requirements, with implementation steps and what assessors review."},
	{ID: "soc2", Category: "standard", Name: "SOC 2 Trust Services Criteria", Short: "SOC 2", Publisher: "AICPA", Version: "2017 (rev. 2022)", Kind: "summary",
		URL: "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services", Notice: summaryNotice,
		Description: "Common Criteria for security plus availability, confidentiality, processing integrity and privacy, with points of focus and typical evidence."},
	{ID: "cis-controls", Category: "catalogue", Name: "CIS Critical Security Controls v8", Short: "CIS", Publisher: "Center for Internet Security", Version: "8.1", Kind: "summary",
		URL: "https://www.cisecurity.org/controls", Notice: summaryNotice,
		Description: "Eighteen prioritised controls and their safeguards, tagged by implementation group (IG1–IG3)."},
}

// Control is one framework entry, ready to store.
type Control struct {
	ID, Parent, Kind, Title, Statement, Guidance string
	Practice                                     []string
	Related                                      []string
	Refs                                         []Ref
	Attrs                                        map[string]any
	Order                                        int
}

// Ref points into another framework or catalogue. Framework is set when the
// target is browsable here (nist-800-53, attack, nist-csf…).
type Ref struct {
	Source    string   `json:"source"`
	Framework string   `json:"framework,omitempty"`
	IDs       []string `json:"ids"`
}

const oscalBase = "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/"

// Fetch loads every framework, keyed by framework id. A framework that
// cannot be fetched (NIST's OSCAL catalogs live on GitHub, which some
// networks block) is left out and reported in the error; the rest — the
// embedded data above all — still load, so one blocked download does not
// hold back every other framework.
func Fetch(ctx context.Context, c *http.Client) (map[string][]Control, error) {
	out := map[string][]Control{}
	var errs []string
	for id, fn := range map[string]func(context.Context, *http.Client) ([]Control, error){
		"nist-800-53": fetch80053, "nist-800-171": fetch800171, "nist-ssdf": fetchSSDF,
	} {
		cs, err := fn(ctx, c)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", id, err))
			continue
		}
		out[id] = cs
	}
	for _, m := range Registry {
		if m.ID == "nist-800-53" || m.ID == "nist-800-171" || m.ID == "nist-ssdf" {
			continue
		}
		cs, err := loadEmbedded(m.ID)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", m.ID, err))
			continue
		}
		out[m.ID] = cs
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return out, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return out, nil
}

func get(ctx context.Context, c *http.Client, url string) ([]byte, error) {
	resp, err := fetch.Get(ctx, c, url, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

func fetch80053(ctx context.Context, c *http.Client) ([]Control, error) {
	data, err := get(ctx, c, oscalBase+"SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json")
	if err != nil {
		return nil, err
	}
	cs, err := oscal.ParseCatalog(data, strings.ToUpper, oscal.DefaultLabel)
	if err != nil {
		return nil, err
	}
	// Baselines: profiles list OSCAL ids (ac-2.1); map to display labels.
	baselines := map[string][]string{}
	byOSCAL := map[string]string{}
	for _, x := range cs {
		byOSCAL[x.OSCALID] = x.ID
	}
	for b, name := range map[string]string{"LOW": "Low", "MODERATE": "Moderate", "HIGH": "High", "PRIVACY": "Privacy"} {
		pdata, err := get(ctx, c, oscalBase+"SP800-53/rev5/json/NIST_SP-800-53_rev5_"+b+"-baseline_profile.json")
		if err != nil {
			return nil, fmt.Errorf("%s baseline: %w", b, err)
		}
		ids, err := oscal.ParseProfile(pdata)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			if lb, ok := byOSCAL[id]; ok {
				baselines[lb] = append(baselines[lb], name)
			}
		}
	}
	out := make([]Control, 0, len(cs))
	for _, x := range cs {
		kind := x.Kind
		switch kind {
		case "SP800-53":
			kind = "control"
		case "SP800-53-enhancement":
			kind = "enhancement"
		}
		attrs := map[string]any{}
		if b := baselines[x.ID]; len(b) > 0 {
			sort.Slice(b, func(i, j int) bool { return baselineRank[b[i]] < baselineRank[b[j]] })
			attrs["baselines"] = b
		}
		out = append(out, Control{ID: x.ID, Parent: x.Parent, Kind: kind, Title: x.Title, Statement: x.Statement, Guidance: x.Guidance,
			Related: x.Related, Attrs: attrs, Order: x.Order})
	}
	return out, nil
}

func fetch800171(ctx context.Context, c *http.Client) ([]Control, error) {
	data, err := get(ctx, c, oscalBase+"SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json")
	if err != nil {
		return nil, err
	}
	cs, err := oscal.ParseCatalog(data, func(g string) string { return strings.TrimPrefix(g, "SP_800_171_") }, oscal.SortIDLabel)
	if err != nil {
		return nil, err
	}
	out := make([]Control, 0, len(cs))
	for _, x := range cs {
		stmt := itemLabel171RE.ReplaceAllString(x.Statement, "$1$2. ")
		out = append(out, Control{ID: x.ID, Parent: x.Parent, Kind: x.Kind, Title: x.Title, Statement: stmt, Guidance: x.Guidance, Order: x.Order})
	}
	return out, nil
}

// 800-171 labels statement items "SR-03.01.01.a"; within the requirement the
// trailing "a" is enough.
var itemLabel171RE = regexp.MustCompile(`(?m)^(\s*)SR-[\d.]+\.([a-z0-9]+)\s+`)

// SSDF reference sources that are browsable in Pahredar.
var ssdfLinked = map[string]string{"SP80053": "nist-800-53"}

// ssdfSourceNames turns the SSDF's back-matter keys into readable names.
var ssdfSourceNames = map[string]string{
	"SP80053": "NIST SP 800-53", "SP800161": "NIST SP 800-161", "SP800160": "NIST SP 800-160", "SP800181": "NICE (SP 800-181)",
	"NISTCSF": "NIST CSF 1.1", "EO14028": "Executive Order 14028", "BSIMM": "BSIMM", "BSAFSS": "BSA Framework for Secure Software",
	"IEC62443": "IEC 62443", "OWASPSAMM": "OWASP SAMM", "OWASPASVS": "OWASP ASVS 4", "OWASPMASVS": "OWASP MASVS 1", "OWASPSCVS": "OWASP SCVS",
	"PCISSLC": "PCI Secure SLC", "SCAGILE": "SAFECode Agile", "SCFPSSD": "SAFECode Fundamental Practices", "SCSIC": "SAFECode Software Integrity Controls",
	"SCTPC": "SAFECode Third-Party Components", "SCTTM": "SAFECode Tactical Threat Modeling", "SCSSCP": "SAFECode Supply Chain Practices",
	"CNCFSSCP": "CNCF Supply Chain Best Practices", "NISTLABEL": "NIST IoT/Software Labeling", "SP800216": "NIST SP 800-216", "IR8397": "NIST IR 8397",
}

func fetchSSDF(ctx context.Context, c *http.Client) ([]Control, error) {
	data, err := get(ctx, c, oscalBase+"SP800-218/ver1/json/NIST_SP800-218_ver1_catalog.json")
	if err != nil {
		return nil, err
	}
	// SSDF labels practices with their full title; the OSCAL id (PO.1) is the id.
	cs, err := oscal.ParseCatalog(data, func(g string) string { return g }, oscal.IDLabel)
	if err != nil {
		return nil, err
	}
	out := make([]Control, 0, len(cs))
	for _, x := range cs {
		title := x.Title
		if x.Kind == "task" {
			// Task titles are just their ids; lead with the statement instead.
			title = firstSentence(x.Statement)
		}
		var refs []Ref
		for _, r := range x.Refs {
			ids := splitIDs(r.Text)
			if len(ids) == 0 {
				continue
			}
			name := ssdfSourceNames[r.Source]
			if name == "" {
				name = r.Source
			}
			ref := Ref{Source: name, IDs: ids}
			if fw, ok := ssdfLinked[r.Source]; ok {
				ref.Framework = fw
				for i, id := range ref.IDs {
					ref.IDs[i] = Normalize80053(id)
				}
			}
			refs = append(refs, ref)
		}
		out = append(out, Control{ID: x.ID, Parent: x.Parent, Kind: x.Kind, Title: title, Statement: x.Statement,
			Practice: x.Examples, Refs: refs, Order: x.Order})
	}
	return out, nil
}

type embedded struct {
	Framework string `json:"framework"`
	Controls  []struct {
		ID       string         `json:"id"`
		Parent   string         `json:"parent"`
		Kind     string         `json:"kind"`
		Title    string         `json:"title"`
		Summary  string         `json:"summary"`
		Guidance string         `json:"guidance"`
		Practice []string       `json:"practice"`
		Attrs    map[string]any `json:"attrs"`
		Refs     []Ref          `json:"refs"`
	} `json:"controls"`
}

func loadEmbedded(id string) ([]Control, error) {
	data, err := dataFS.ReadFile("data/" + id + ".json")
	if err != nil {
		return nil, err
	}
	var doc embedded
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Framework != id {
		return nil, fmt.Errorf("data file declares framework %q", doc.Framework)
	}
	out := make([]Control, len(doc.Controls))
	for i, c := range doc.Controls {
		out[i] = Control{ID: c.ID, Parent: c.Parent, Kind: c.Kind, Title: c.Title, Statement: c.Summary, Guidance: c.Guidance,
			Practice: c.Practice, Refs: c.Refs, Attrs: c.Attrs, Order: i}
	}
	return out, nil
}

var baselineRank = map[string]int{"Low": 0, "Moderate": 1, "High": 2, "Privacy": 3}

var id80053RE = regexp.MustCompile(`^([A-Za-z]{2})-(\d+)(?:\((\d+)\))?$`)

// Normalize80053 zero-pads an 800-53 id the way the OSCAL catalog labels it:
// "SA-1" → "SA-01", "AC-2(1)" → "AC-02(01)".
func Normalize80053(id string) string {
	m := id80053RE.FindStringSubmatch(strings.TrimSpace(id))
	if m == nil {
		return strings.TrimSpace(id)
	}
	n, _ := strconv.Atoi(m[2])
	out := fmt.Sprintf("%s-%02d", strings.ToUpper(m[1]), n)
	if m[3] != "" {
		e, _ := strconv.Atoi(m[3])
		out += fmt.Sprintf("(%02d)", e)
	}
	return out
}

func splitIDs(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func firstSentence(s string) string {
	s = strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
	if i := strings.Index(s, ". "); i > 0 && i < 160 {
		return s[:i+1]
	}
	if len(s) > 160 {
		return s[:157] + "…"
	}
	return s
}
