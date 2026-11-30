package attack

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

// matrixURL is the MITRE ATT&CK Enterprise STIX bundle (free, ~40 MB).
const matrixURL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

// Domain STIX bundles for the non-Enterprise matrices.
const (
	ICSURL    = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json"
	MobileURL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json"
)

// KB is the parsed ATT&CK Enterprise knowledge base.
type KB struct {
	Tactics     []Tactic
	Techniques  []MatrixTechnique
	Groups      []Group
	Software    []Software
	Mitigations []MitigationEntity
	Campaigns   []Campaign
	DataSources []DataSource
}

type Tactic struct {
	ID          string
	Name        string
	Shortname   string
	Description string
	URL         string
	Order       int
}

type MatrixTechnique struct {
	ID          string
	Name        string
	Description string
	Tactics     []string
	IsSub       bool
	Parent      string
	URL         string
	Detection   string
	Platforms   []string
	Mitigations []Mitigation // {id,name,description} inline
	Groups      []string     // G-ids that use this technique
	Software    []string     // S-ids that use this technique
	DataSources []string     // data-source names that detect it
}

// Mitigation is the inline form attached to a technique.
type Mitigation struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// MitigationEntity is a first-class mitigation with the techniques it counters.
type MitigationEntity struct {
	ID          string
	Name        string
	Description string
	URL         string
	Techniques  []string
}

type Group struct {
	ID          string
	Name        string
	Description string
	URL         string
	Aliases     []string
	Techniques  []string
	Software    []string
}

type Software struct {
	ID          string
	Name        string
	Type        string // malware | tool
	Description string
	URL         string
	Aliases     []string
	Platforms   []string
	Techniques  []string
	Groups      []string
}

type Campaign struct {
	ID          string
	Name        string
	Description string
	URL         string
	Aliases     []string
	FirstSeen   string
	LastSeen    string
	Techniques  []string
	Groups      []string
	Software    []string
}

type DataSource struct {
	ID          string
	Name        string
	Description string
	URL         string
	Platforms   []string
}

type stixObject struct {
	Type         string   `json:"type"`
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Descr        string   `json:"description"`
	Shortname    string   `json:"x_mitre_shortname"`
	IsSub        bool     `json:"x_mitre_is_subtechnique"`
	Deprecated   bool     `json:"x_mitre_deprecated"`
	Revoked      bool     `json:"revoked"`
	Detection    string   `json:"x_mitre_detection"`
	Platforms    []string `json:"x_mitre_platforms"`
	MitreAliases []string `json:"x_mitre_aliases"`
	Aliases      []string `json:"aliases"`
	FirstSeen    string   `json:"first_seen"`
	LastSeen     string   `json:"last_seen"`
	TacticRefs   []string `json:"tactic_refs"`
	// relationship fields
	RelType   string `json:"relationship_type"`
	SourceRef string `json:"source_ref"`
	TargetRef string `json:"target_ref"`
	// data-component → data-source
	DataSourceRef string `json:"x_mitre_data_source_ref"`
	KillChain     []struct {
		KillChainName string `json:"kill_chain_name"`
		PhaseName     string `json:"phase_name"`
	} `json:"kill_chain_phases"`
	ExternalRefs []extRef `json:"external_references"`
}

type extRef struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id"`
	URL        string `json:"url"`
}

// Enterprise fetches and parses the full Enterprise ATT&CK knowledge base.
func Enterprise(ctx context.Context, c *http.Client) (*KB, error) {
	return Fetch(ctx, c, matrixURL)
}

// Fetch downloads and parses any ATT&CK STIX bundle (Enterprise, ICS or Mobile)
// into a KB.
func Fetch(ctx context.Context, c *http.Client, url string) (*KB, error) {
	resp, err := fetch.Get(ctx, c, url, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 160<<20))
	if err != nil {
		return nil, err
	}
	var bundle struct {
		Objects []stixObject `json:"objects"`
	}
	if err := json.Unmarshal(body, &bundle); err != nil {
		return nil, err
	}
	return parseKB(bundle.Objects), nil
}

func parseKB(objects []stixObject) *KB {
	order := map[string]int{}
	// STIX id → external id, for resolving relationships.
	techID := map[string]string{}
	softID := map[string]string{}
	groupID := map[string]string{}
	mitID := map[string]string{}
	dataCompToSource := map[string]string{} // data-component stix → data-source name
	dsStixName := map[string]string{}       // data-source stix → name

	// objects we keep, indexed by stix id
	techObj := map[string]*stixObject{}
	softObj := map[string]*stixObject{}
	groupObj := map[string]*stixObject{}
	mitObj := map[string]*stixObject{}
	campObj := map[string]*stixObject{}
	dsObj := map[string]*stixObject{}
	var rels []*stixObject

	for i := range objects {
		o := &objects[i]
		if o.Type == "x-mitre-matrix" {
			for j, ref := range o.TacticRefs {
				order[ref] = j
			}
			continue
		}
		if o.Type == "relationship" {
			rels = append(rels, o)
			continue
		}
		if o.Type == "x-mitre-data-component" {
			dataCompToSource[o.ID] = o.DataSourceRef // resolved to name later
			continue
		}
		// Data sources are captured regardless of deprecation: ATT&CK deprecated
		// the standalone data-source objects in favour of data components, but
		// their names remain the canonical detection taxonomy.
		if o.Type == "x-mitre-data-source" {
			if id, _ := mitreRef(o.ExternalRefs); id != "" {
				dsObj[o.ID] = o
				dsStixName[o.ID] = o.Name
			}
			continue
		}
		if o.Deprecated || o.Revoked {
			continue
		}
		switch o.Type {
		case "attack-pattern":
			if id, _ := mitreRef(o.ExternalRefs); id != "" {
				techID[o.ID] = id
				techObj[o.ID] = o
			}
		case "malware", "tool":
			if id, _ := mitreRef(o.ExternalRefs); id != "" {
				softID[o.ID] = id
				softObj[o.ID] = o
			}
		case "intrusion-set":
			if id, _ := mitreRef(o.ExternalRefs); id != "" {
				groupID[o.ID] = id
				groupObj[o.ID] = o
			}
		case "course-of-action":
			if id, _ := mitreRef(o.ExternalRefs); id != "" {
				mitID[o.ID] = id
				mitObj[o.ID] = o
			}
		case "campaign":
			if id, _ := mitreRef(o.ExternalRefs); id != "" {
				campObj[o.ID] = o
			}
		}
	}
	// Resolve data-component → data-source name.
	for comp, ds := range dataCompToSource {
		dataCompToSource[comp] = dsStixName[ds]
	}

	// Relationship link sets, keyed by the external ids.
	type links struct{ set map[string]bool }
	newLinks := func() *links { return &links{set: map[string]bool{}} }
	techGroups := map[string]*links{}
	techSoft := map[string]*links{}
	techDS := map[string]*links{}
	techMits := map[string]*links{} // technique stix → mitigation stix
	groupTech := map[string]*links{}
	groupSoft := map[string]*links{}
	softTech := map[string]*links{}
	softGroup := map[string]*links{}
	campTech := map[string]*links{}
	campGroup := map[string]*links{}
	campSoft := map[string]*links{}
	mitTech := map[string]*links{}
	add := func(m map[string]*links, k, v string) {
		if v == "" {
			return
		}
		if m[k] == nil {
			m[k] = newLinks()
		}
		m[k].set[v] = true
	}

	for _, r := range rels {
		s, t := r.SourceRef, r.TargetRef
		switch r.RelType {
		case "uses":
			switch {
			case groupID[s] != "" && techID[t] != "":
				add(groupTech, s, techID[t])
				add(techGroups, t, groupID[s])
			case groupID[s] != "" && softID[t] != "":
				add(groupSoft, s, softID[t])
				add(softGroup, t, groupID[s])
			case softID[s] != "" && techID[t] != "":
				add(softTech, s, techID[t])
				add(techSoft, t, softID[s])
			case strings.HasPrefix(s, "campaign--") && techID[t] != "":
				add(campTech, s, techID[t])
			case strings.HasPrefix(s, "campaign--") && softID[t] != "":
				add(campSoft, s, softID[t])
			}
		case "mitigates":
			if mitID[s] != "" && techID[t] != "" {
				add(mitTech, s, techID[t])
				add(techMits, t, s) // keep mitigation stix for inline resolution
			}
		case "detects":
			// data-component (source) detects technique (target)
			if name := dataCompToSource[s]; name != "" && techID[t] != "" {
				add(techDS, t, name)
			}
		case "attributed-to":
			// campaign (source) attributed-to group (target)
			if strings.HasPrefix(s, "campaign--") && groupID[t] != "" {
				add(campGroup, s, groupID[t])
			}
		}
	}

	sortedKeys := func(l *links) []string {
		if l == nil {
			return nil
		}
		out := make([]string, 0, len(l.set))
		for k := range l.set {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	kb := &KB{}
	for _, o := range objects {
		if o.Type == "x-mitre-tactic" && !o.Deprecated && !o.Revoked {
			id, url := mitreRef(o.ExternalRefs)
			kb.Tactics = append(kb.Tactics, Tactic{ID: id, Name: o.Name, Shortname: o.Shortname, Description: clip(o.Descr), URL: url, Order: order[o.ID]})
		}
	}

	for stix, o := range techObj {
		id, url := mitreRef(o.ExternalRefs)
		var phases []string
		for _, kc := range o.KillChain {
			// Enterprise uses "mitre-attack"; ICS "mitre-ics-attack"; Mobile
			// "mitre-mobile-attack". Accept any ATT&CK kill chain.
			if strings.HasSuffix(kc.KillChainName, "-attack") {
				phases = append(phases, kc.PhaseName)
			}
		}
		parent := ""
		if o.IsSub {
			if i := strings.IndexByte(id, '.'); i >= 0 {
				parent = id[:i]
			}
		}
		var mits []Mitigation
		for _, mStix := range sortedKeys(techMits[stix]) {
			if mo := mitObj[mStix]; mo != nil {
				mid, _ := mitreRef(mo.ExternalRefs)
				mits = append(mits, Mitigation{ID: mid, Name: mo.Name, Description: clipN(mo.Descr, 600)})
			}
		}
		sort.Slice(mits, func(i, j int) bool { return mits[i].ID < mits[j].ID })
		kb.Techniques = append(kb.Techniques, MatrixTechnique{
			ID: id, Name: o.Name, Description: clipN(o.Descr, 4000), Tactics: phases, IsSub: o.IsSub, Parent: parent, URL: url,
			Detection: clipN(o.Detection, 2000), Platforms: o.Platforms, Mitigations: mits,
			Groups: sortedKeys(techGroups[stix]), Software: sortedKeys(techSoft[stix]), DataSources: sortedKeys(techDS[stix]),
		})
	}
	sort.Slice(kb.Techniques, func(i, j int) bool { return kb.Techniques[i].ID < kb.Techniques[j].ID })

	for stix, o := range groupObj {
		id, url := mitreRef(o.ExternalRefs)
		kb.Groups = append(kb.Groups, Group{ID: id, Name: o.Name, Description: clipN(o.Descr, 4000), URL: url,
			Aliases: o.Aliases, Techniques: sortedKeys(groupTech[stix]), Software: sortedKeys(groupSoft[stix])})
	}
	sort.Slice(kb.Groups, func(i, j int) bool { return kb.Groups[i].Name < kb.Groups[j].Name })

	for stix, o := range softObj {
		id, url := mitreRef(o.ExternalRefs)
		kb.Software = append(kb.Software, Software{ID: id, Name: o.Name, Type: o.Type, Description: clipN(o.Descr, 3000), URL: url,
			Aliases: o.MitreAliases, Platforms: o.Platforms, Techniques: sortedKeys(softTech[stix]), Groups: sortedKeys(softGroup[stix])})
	}
	sort.Slice(kb.Software, func(i, j int) bool { return kb.Software[i].Name < kb.Software[j].Name })

	for stix, o := range mitObj {
		id, url := mitreRef(o.ExternalRefs)
		kb.Mitigations = append(kb.Mitigations, MitigationEntity{ID: id, Name: o.Name, Description: clipN(o.Descr, 3000), URL: url, Techniques: sortedKeys(mitTech[stix])})
	}
	sort.Slice(kb.Mitigations, func(i, j int) bool { return kb.Mitigations[i].ID < kb.Mitigations[j].ID })

	for stix, o := range campObj {
		id, url := mitreRef(o.ExternalRefs)
		kb.Campaigns = append(kb.Campaigns, Campaign{ID: id, Name: o.Name, Description: clipN(o.Descr, 3000), URL: url,
			Aliases: o.Aliases, FirstSeen: o.FirstSeen, LastSeen: o.LastSeen,
			Techniques: sortedKeys(campTech[stix]), Groups: sortedKeys(campGroup[stix]), Software: sortedKeys(campSoft[stix])})
	}
	sort.Slice(kb.Campaigns, func(i, j int) bool { return kb.Campaigns[i].Name < kb.Campaigns[j].Name })

	for _, o := range dsObj {
		id, url := mitreRef(o.ExternalRefs)
		kb.DataSources = append(kb.DataSources, DataSource{ID: id, Name: o.Name, Description: clipN(o.Descr, 2000), URL: url, Platforms: o.Platforms})
	}
	sort.Slice(kb.DataSources, func(i, j int) bool { return kb.DataSources[i].Name < kb.DataSources[j].Name })

	return kb
}

func mitreRef(refs []extRef) (string, string) {
	for _, r := range refs {
		if r.SourceName == "mitre-attack" {
			return r.ExternalID, r.URL
		}
	}
	return "", ""
}

func clip(s string) string { return clipN(s, 2000) }

func clipN(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}
