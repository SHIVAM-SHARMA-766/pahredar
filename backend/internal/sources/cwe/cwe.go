// Package cwe downloads the comprehensive CWE dictionary from MITRE and parses
// the full weakness detail out of the XML catalogue (cwec_latest.xml.zip).
//
// The XML — unlike the per-view CSV we used before — carries every weakness in
// the dictionary (including DEPRECATED and Obsolete entries), the Status of each
// entry, the illustration diagram path, demonstrative code examples, detection
// methods and alternate terms. Categories and Views in the catalogue are ignored.
package cwe

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

const feedURL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"

// baseURL is where diagram images live; Diagram paths are site-relative.
const baseURL = "https://cwe.mitre.org"

type Weakness struct {
	ID          string // CWE-79
	Name        string
	Status      string // Stable | Draft | Incomplete | Obsolete | Deprecated
	Description string
	Abstraction string
	Extended    string
	Likelihood  string
	Diagram     string // site path of the illustration, "" if none
	Alternates  []Alternate
	Consequence []Consequence
	Detection   []Detection
	Mitigation  []Mitigation
	Demos       []Demo
	Observed    []Observed
	Related     []Related
}

// Alternate is an alternate name/acronym for the weakness (SSRF, XSPA, …).
type Alternate struct {
	Term        string `json:"term"`
	Description string `json:"description,omitempty"`
}

// Consequence is a Common-Consequences entry (what an exploit affects).
type Consequence struct {
	Scopes  []string `json:"scopes"`
	Impacts []string `json:"impacts"`
	Note    string   `json:"note,omitempty"`
}

// Detection is a Detection-Methods entry (how the weakness can be found).
type Detection struct {
	Method      string `json:"method"`
	Description string `json:"description,omitempty"`
}

// Mitigation is a Potential-Mitigations entry.
type Mitigation struct {
	Phase       string `json:"phase,omitempty"`
	Description string `json:"description"`
}

// Demo is one Demonstrative Example: an ordered run of prose and code blocks.
type Demo struct {
	Blocks []DemoBlock `json:"blocks"`
}

// DemoBlock is a single piece of a demonstrative example, kept in document order
// so the prose and the code it refers to stay interleaved as MITRE wrote them.
type DemoBlock struct {
	Kind     string `json:"kind"` // "text" | "code"
	Language string `json:"language,omitempty"`
	Nature   string `json:"nature,omitempty"` // Good | Bad | Informative | Attack …
	Text     string `json:"text"`
}

// Observed is an Observed-Examples entry (a real CVE demonstrating the weakness).
type Observed struct {
	Reference   string `json:"reference"` // CVE id
	Description string `json:"description"`
}

// Related is a related weakness (ChildOf / PeerOf / CanPrecede …).
type Related struct {
	Nature string `json:"nature"`
	CWE    string `json:"cwe"` // CWE-74
}

// --- XML catalogue shape (only the parts we read) --------------------------

type xmlCatalog struct {
	Weaknesses struct {
		Weakness []xmlWeakness `xml:"Weakness"`
	} `xml:"Weaknesses"`
}

type xmlWeakness struct {
	ID          string   `xml:"ID,attr"`
	Name        string   `xml:"Name,attr"`
	Abstraction string   `xml:"Abstraction,attr"`
	Status      string   `xml:"Status,attr"`
	Diagram     string   `xml:"Diagram,attr"`
	Description xmlMixed `xml:"Description"`
	Extended    xmlMixed `xml:"Extended_Description"`
	Likelihood  string   `xml:"Likelihood_Of_Exploit"`
	Alternates  struct {
		T []struct {
			Term        string   `xml:"Term"`
			Description xmlMixed `xml:"Description"`
		} `xml:"Alternate_Term"`
	} `xml:"Alternate_Terms"`
	Consequences struct {
		C []struct {
			Scope  []string `xml:"Scope"`
			Impact []string `xml:"Impact"`
			Note   xmlMixed `xml:"Note"`
		} `xml:"Consequence"`
	} `xml:"Common_Consequences"`
	Detection struct {
		D []struct {
			Method      string   `xml:"Method"`
			Description xmlMixed `xml:"Description"`
		} `xml:"Detection_Method"`
	} `xml:"Detection_Methods"`
	Mitigations struct {
		M []struct {
			Phase       []string `xml:"Phase"`
			Description xmlMixed `xml:"Description"`
		} `xml:"Mitigation"`
	} `xml:"Potential_Mitigations"`
	Demos struct {
		D []struct {
			Items []xmlDemoItem `xml:",any"`
		} `xml:"Demonstrative_Example"`
	} `xml:"Demonstrative_Examples"`
	Observed struct {
		O []struct {
			Reference   string   `xml:"Reference"`
			Description xmlMixed `xml:"Description"`
		} `xml:"Observed_Example"`
	} `xml:"Observed_Examples"`
	Related struct {
		R []struct {
			Nature string `xml:"Nature,attr"`
			CWEID  string `xml:"CWE_ID,attr"`
			ViewID string `xml:"View_ID,attr"`
		} `xml:"Related_Weakness"`
	} `xml:"Related_Weaknesses"`
}

// xmlDemoItem is any child of a Demonstrative_Example; XMLName tells us which.
type xmlDemoItem struct {
	XMLName  xml.Name
	Nature   string `xml:"Nature,attr"`
	Language string `xml:"Language,attr"`
	Inner    string `xml:",innerxml"`
}

// xmlMixed captures an element's raw inner XML so mixed xhtml content (<xhtml:p>,
// <xhtml:br/>, …) survives; callers flatten it with plainText.
type xmlMixed struct {
	Inner string `xml:",innerxml"`
}

func (m xmlMixed) text() string { return plainText(m.Inner) }

// Fetch returns every weakness in the comprehensive CWE dictionary.
func Fetch(ctx context.Context, c *http.Client) ([]Weakness, error) {
	resp, err := fetch.Get(ctx, c, feedURL, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, fmt.Errorf("open CWE zip: %w", err)
	}
	if len(zr.File) != 1 {
		return nil, fmt.Errorf("CWE zip has %d files, want 1", len(zr.File))
	}
	f, err := zr.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 256<<20))
	if err != nil {
		return nil, err
	}
	return parse(raw)
}

func parse(raw []byte) ([]Weakness, error) {
	var cat xmlCatalog
	if err := xml.Unmarshal(raw, &cat); err != nil {
		return nil, fmt.Errorf("parse CWE xml: %w", err)
	}
	out := make([]Weakness, 0, len(cat.Weaknesses.Weakness))
	for _, x := range cat.Weaknesses.Weakness {
		if x.ID == "" || x.Name == "" {
			continue
		}
		w := Weakness{
			ID:          "CWE-" + x.ID,
			Name:        x.Name,
			Status:      x.Status,
			Abstraction: x.Abstraction,
			Description: x.Description.text(),
			Extended:    clip(x.Extended.text(), 1500),
			Likelihood:  strings.TrimSpace(x.Likelihood),
			Diagram:     strings.TrimSpace(x.Diagram),
		}
		for _, a := range x.Alternates.T {
			if t := strings.TrimSpace(a.Term); t != "" {
				w.Alternates = append(w.Alternates, Alternate{Term: t, Description: clip(a.Description.text(), 200)})
			}
		}
		for _, c := range x.Consequences.C {
			if len(c.Scope) == 0 && len(c.Impact) == 0 {
				continue
			}
			w.Consequence = append(w.Consequence, Consequence{
				Scopes: trimAll(c.Scope), Impacts: trimAll(c.Impact), Note: clip(c.Note.text(), 400),
			})
		}
		for _, d := range x.Detection.D {
			m := strings.TrimSpace(d.Method)
			if m == "" {
				continue
			}
			w.Detection = append(w.Detection, Detection{Method: m, Description: clip(d.Description.text(), 500)})
		}
		for _, m := range x.Mitigations.M {
			desc := clip(m.Description.text(), 600)
			if desc == "" {
				continue
			}
			mit := Mitigation{Description: desc}
			if ph := trimAll(m.Phase); len(ph) > 0 {
				mit.Phase = strings.Join(ph, ", ")
			}
			w.Mitigation = append(w.Mitigation, mit)
		}
		for _, d := range x.Demos.D {
			if demo := parseDemo(d.Items); len(demo.Blocks) > 0 {
				w.Demos = append(w.Demos, demo)
			}
		}
		for _, o := range x.Observed.O {
			ref := strings.TrimSpace(o.Reference)
			if ref == "" {
				continue
			}
			w.Observed = append(w.Observed, Observed{Reference: ref, Description: clip(o.Description.text(), 300)})
		}
		seen := map[string]bool{}
		for _, r := range x.Related.R {
			nat, id := strings.TrimSpace(r.Nature), strings.TrimSpace(r.CWEID)
			if nat == "" || id == "" {
				continue
			}
			// Keep the research-view (1000) hierarchy relations only, deduped.
			if v := strings.TrimSpace(r.ViewID); v != "" && v != "1000" {
				continue
			}
			rel := Related{Nature: nat, CWE: "CWE-" + id}
			if key := rel.Nature + rel.CWE; !seen[key] {
				seen[key] = true
				w.Related = append(w.Related, rel)
			}
		}
		out = append(out, w)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no weaknesses parsed from CWE xml")
	}
	return out, nil
}

// parseDemo flattens one demonstrative example's children into ordered blocks.
func parseDemo(items []xmlDemoItem) Demo {
	var d Demo
	for _, it := range items {
		switch it.XMLName.Local {
		case "Intro_Text", "Body_Text":
			if t := clip(plainText(it.Inner), 800); t != "" {
				d.Blocks = append(d.Blocks, DemoBlock{Kind: "text", Text: t})
			}
		case "Example_Code":
			if t := clip(codeText(it.Inner), 2000); t != "" {
				d.Blocks = append(d.Blocks, DemoBlock{Kind: "code", Language: strings.TrimSpace(it.Language), Nature: strings.TrimSpace(it.Nature), Text: t})
			}
		}
	}
	return d
}

var tagRE = regexp.MustCompile(`<[^>]*>`)
var wsRE = regexp.MustCompile(`[ \t]*\n[ \t]*`)
var spaceRE = regexp.MustCompile(`\s+`)

// plainText flattens mixed xhtml content to a single run of prose.
func plainText(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "<xhtml:br/>", " ")
	s = strings.ReplaceAll(s, "<xhtml:br />", " ")
	s = tagRE.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = spaceRE.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// codeText reconstructs an Example_Code block, keeping line breaks but dropping
// the xhtml wrapper markup.
func codeText(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "<xhtml:br/>", "\n")
	s = strings.ReplaceAll(s, "<xhtml:br />", "\n")
	s = strings.ReplaceAll(s, "</xhtml:div>", "\n")
	s = strings.ReplaceAll(s, "</xhtml:p>", "\n")
	s = tagRE.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = wsRE.ReplaceAllString(s, "\n")
	// Collapse runs of blank lines.
	for strings.Contains(s, "\n\n\n") {
		s = strings.ReplaceAll(s, "\n\n\n", "\n\n")
	}
	return strings.Trim(s, "\n ")
}

func trimAll(in []string) []string {
	out := in[:0]
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = strings.TrimSpace(s[:n]) + "…"
	}
	return s
}

// DiagramURL returns the absolute URL for a weakness's illustration, or "".
func DiagramURL(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if strings.HasPrefix(path, "http") {
		return path
	}
	return baseURL + path
}
