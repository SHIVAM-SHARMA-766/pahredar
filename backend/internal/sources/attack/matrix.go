package attack

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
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
	TacticRefs []string `json:"tactic_refs"`
	KillChain  []struct {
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
	// Matrix object gives the tactic order (by STIX id).
	order := map[string]int{}
	for _, o := range objects {
		if o.Type == "x-mitre-matrix" {
			for i, ref := range o.TacticRefs {
				order[ref] = i
			}
		}
	}

	var tactics []Tactic
	var techniques []MatrixTechnique
	for _, o := range objects {
		if o.Deprecated || o.Revoked {
			continue
		}
		switch o.Type {
		case "x-mitre-tactic":
			tid, url := mitreRef(o.ExternalRefs)
			tactics = append(tactics, Tactic{
				ID: tid, Name: o.Name, Shortname: o.Shortname,
				Description: clip(o.Descr), URL: url, Order: order[o.ID],
			})
		case "attack-pattern":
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
			techniques = append(techniques, MatrixTechnique{
				ID: tid, Name: o.Name, Description: clip(o.Descr), Tactics: phases,
				IsSub: o.IsSub, Parent: parent, URL: url,
			})
		}
	}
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
func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2000 {
		s = s[:2000]
	}
	return s
}
