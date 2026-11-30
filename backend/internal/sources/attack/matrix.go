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

// matrixURL is the MITRE ATT&CK Enterprise STIX bundle (free, ~35 MB).
const matrixURL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

// Tactic is one ATT&CK tactic (a matrix column).
type Tactic struct {
	ID          string // TA0001
	Name        string // Initial Access
	Shortname   string // initial-access (kill-chain phase name)
	Description string
	URL         string
	Order       int
}

// MatrixTechnique is one ATT&CK (sub-)technique.
type MatrixTechnique struct {
	ID          string // T1059 or T1059.001
	Name        string
	Description string
	Tactics     []string // tactic shortnames it belongs to
	IsSub       bool
	Parent      string // parent technique id for sub-techniques
	URL         string
	Detection   string
	Platforms   []string
	Mitigations []Mitigation
}

// Mitigation is an ATT&CK course-of-action that counters a technique.
type Mitigation struct {
	ID          string `json:"id"` // Mxxxx
	Name        string `json:"name"`
	Description string `json:"description"`
}

// stixObject is the subset of STIX fields we read.
type stixObject struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Descr      string   `json:"description"`
	Shortname  string   `json:"x_mitre_shortname"`
	IsSub      bool     `json:"x_mitre_is_subtechnique"`
	Deprecated bool     `json:"x_mitre_deprecated"`
	Revoked    bool     `json:"revoked"`
	Detection  string   `json:"x_mitre_detection"`
	Platforms  []string `json:"x_mitre_platforms"`
	TacticRefs []string `json:"tactic_refs"`
	// relationship fields
	RelType   string `json:"relationship_type"`
	SourceRef string `json:"source_ref"`
	TargetRef string `json:"target_ref"`
	KillChain []struct {
		KillChainName string `json:"kill_chain_name"`
		PhaseName     string `json:"phase_name"`
	} `json:"kill_chain_phases"`
	ExternalRefs []struct {
		SourceName string `json:"source_name"`
		ExternalID string `json:"external_id"`
		URL        string `json:"url"`
	} `json:"external_references"`
}

// Matrix fetches and parses the Enterprise ATT&CK matrix into tactics and
// (sub-)techniques. Deprecated/revoked objects are dropped.
func Matrix(ctx context.Context, c *http.Client) ([]Tactic, []MatrixTechnique, error) {
	resp, err := fetch.Get(ctx, c, matrixURL, nil)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
	if err != nil {
		return nil, nil, err
	}
	var bundle struct {
		Objects []stixObject `json:"objects"`
	}
	if err := json.Unmarshal(body, &bundle); err != nil {
		return nil, nil, err
	}
	tactics, techniques := parseMatrix(bundle.Objects)
	return tactics, techniques, nil
}

func parseMatrix(objects []stixObject) ([]Tactic, []MatrixTechnique) {
	order := map[string]int{}                 // tactic STIX id → column order
	mitByStix := map[string]Mitigation{}      // course-of-action STIX id → mitigation
	techStixToObj := map[string]*stixObject{} // technique STIX id → object
	mitigates := map[string][]string{}        // technique STIX id → mitigation STIX ids
	for i := range objects {
		o := &objects[i]
		switch o.Type {
		case "x-mitre-matrix":
			for j, ref := range o.TacticRefs {
				order[ref] = j
			}
		case "course-of-action":
			if o.Deprecated || o.Revoked {
				continue
			}
			id, _ := mitreRef(o.ExternalRefs)
			mitByStix[o.ID] = Mitigation{ID: id, Name: o.Name, Description: clipN(o.Descr, 600)}
		case "attack-pattern":
			if !o.Deprecated && !o.Revoked {
				techStixToObj[o.ID] = o
			}
		case "relationship":
			if o.RelType == "mitigates" && strings.HasPrefix(o.TargetRef, "attack-pattern--") {
				mitigates[o.TargetRef] = append(mitigates[o.TargetRef], o.SourceRef)
			}
		}
	}

	var tactics []Tactic
	for _, o := range objects {
		if o.Type == "x-mitre-tactic" && !o.Deprecated && !o.Revoked {
			tid, url := mitreRef(o.ExternalRefs)
			tactics = append(tactics, Tactic{
				ID: tid, Name: o.Name, Shortname: o.Shortname,
				Description: clip(o.Descr), URL: url, Order: order[o.ID],
			})
		}
	}

	var techniques []MatrixTechnique
	for stixID, o := range techStixToObj {
		tid, url := mitreRef(o.ExternalRefs)
		if tid == "" {
			continue
		}
		var phases []string
		for _, kc := range o.KillChain {
			if kc.KillChainName == "mitre-attack" {
				phases = append(phases, kc.PhaseName)
			}
		}
		parent := ""
		if o.IsSub {
			if i := strings.IndexByte(tid, '.'); i >= 0 {
				parent = tid[:i]
			}
		}
		var mits []Mitigation
		for _, mStix := range mitigates[stixID] {
			if m, ok := mitByStix[mStix]; ok && m.ID != "" {
				mits = append(mits, m)
			}
		}
		sort.Slice(mits, func(i, j int) bool { return mits[i].ID < mits[j].ID })
		techniques = append(techniques, MatrixTechnique{
			ID: tid, Name: o.Name, Description: clipN(o.Descr, 4000), Tactics: phases,
			IsSub: o.IsSub, Parent: parent, URL: url,
			Detection: clipN(o.Detection, 2000), Platforms: o.Platforms, Mitigations: mits,
		})
	}
	sort.Slice(techniques, func(i, j int) bool { return techniques[i].ID < techniques[j].ID })
	return tactics, techniques
}

// mitreRef returns the ATT&CK external id (TA.../T...) and url from the refs.
func mitreRef(refs []struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id"`
	URL        string `json:"url"`
}) (string, string) {
	for _, r := range refs {
		if r.SourceName == "mitre-attack" {
			return r.ExternalID, r.URL
		}
	}
	return "", ""
}

// clip trims an ATT&CK description to a storable length.
func clip(s string) string { return clipN(s, 2000) }

func clipN(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}
