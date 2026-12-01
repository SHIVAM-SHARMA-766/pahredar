// Package oscal reads NIST OSCAL catalogs and profiles (JSON) into flat,
// display-ready controls: groups become families, nested controls keep their
// parent, statements are rendered with their item labels and parameter
// placeholders, and withdrawn entries are dropped.
package oscal

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Control is one catalog entry. Group rows have Kind "family".
type Control struct {
	ID        string // display label, e.g. AC-02(01), 03.01.02, PO.1.1
	OSCALID   string
	Parent    string // parent display label ('' for families)
	Kind      string // family | the OSCAL class (control, enhancement, task…)
	Title     string
	Statement string
	Guidance  string
	Examples  []string
	Related   []string // display labels of rel=related links
	Refs      []Ref    // links to back-matter resources (other frameworks, publications)
	Order     int
}

// Ref is a link to a back-matter resource, e.g. {Source: "SP80053", Text: "SA-1, SA-8"}.
type Ref struct {
	Source string
	Text   string
}

type part struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Class string `json:"class"`
	Title string `json:"title"`
	Prose string `json:"prose"`
	Props []prop `json:"props"`
	Parts []part `json:"parts"`
}

type prop struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Class string `json:"class"`
}

type link struct {
	Href string `json:"href"`
	Rel  string `json:"rel"`
	Text string `json:"text"`
}

type param struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Guidelines []struct {
		Prose string `json:"prose"`
	} `json:"guidelines"`
	Select *struct {
		HowMany string   `json:"how-many"`
		Choice  []string `json:"choice"`
	} `json:"select"`
}

type control struct {
	ID       string    `json:"id"`
	Class    string    `json:"class"`
	Title    string    `json:"title"`
	Props    []prop    `json:"props"`
	Links    []link    `json:"links"`
	Parts    []part    `json:"parts"`
	Params   []param   `json:"params"`
	Controls []control `json:"controls"`
}

type group struct {
	ID       string    `json:"id"`
	Class    string    `json:"class"`
	Title    string    `json:"title"`
	Props    []prop    `json:"props"`
	Parts    []part    `json:"parts"`
	Controls []control `json:"controls"`
}

// LabelFunc picks a control's display id from its OSCAL id and props.
type LabelFunc func(oscalID string, props []prop) string

// DefaultLabel prefers the zero-padded label (800-53 style "AC-02"), then any
// label, then the OSCAL id.
func DefaultLabel(id string, props []prop) string {
	var plain string
	for _, p := range props {
		if p.Name != "label" {
			continue
		}
		if p.Class == "zero-padded" {
			return p.Value
		}
		if plain == "" && p.Class == "" {
			plain = p.Value
		}
	}
	if plain != "" {
		return plain
	}
	return id
}

// IDLabel uses the OSCAL id as the display id.
func IDLabel(id string, _ []prop) string { return id }

// SortIDLabel uses the sort-id prop (800-171 style "03.01.02").
func SortIDLabel(id string, props []prop) string {
	for _, p := range props {
		if p.Name == "sort-id" {
			return p.Value
		}
	}
	return id
}

// ParseCatalog flattens a catalog. groupLabel maps an OSCAL group id to its
// display id; labelOf picks control display ids.
func ParseCatalog(data []byte, groupLabel func(string) string, labelOf LabelFunc) ([]Control, error) {
	var doc struct {
		Catalog struct {
			Groups     []group `json:"groups"`
			BackMatter struct {
				Resources []struct {
					UUID  string `json:"uuid"`
					Title string `json:"title"`
				} `json:"resources"`
			} `json:"back-matter"`
		} `json:"catalog"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse OSCAL catalog: %w", err)
	}
	resources := map[string]string{}
	for _, r := range doc.Catalog.BackMatter.Resources {
		resources[r.UUID] = r.Title
	}

	// First pass: OSCAL id → display label and every parameter, so related
	// links and {{ insert: param }} placeholders resolve across controls.
	labels := map[string]string{}
	params := map[string]param{}
	var index func(cs []control)
	index = func(cs []control) {
		for _, c := range cs {
			labels[c.ID] = labelOf(c.ID, c.Props)
			for _, p := range c.Params {
				params[p.ID] = p
			}
			index(c.Controls)
		}
	}
	for _, g := range doc.Catalog.Groups {
		index(g.Controls)
	}

	var out []Control
	ord := 0
	var walk func(cs []control, parent string)
	walk = func(cs []control, parent string) {
		for _, c := range cs {
			if withdrawn(c.Props) {
				continue
			}
			x := Control{ID: labels[c.ID], OSCALID: c.ID, Parent: parent, Kind: c.Class, Title: strings.TrimSpace(c.Title), Order: ord}
			ord++
			var stmt []string
			for _, p := range c.Parts {
				switch p.Name {
				case "statement":
					stmt = append(stmt, renderStatement(p, 0, params)...)
				case "guidance":
					if p.Class == "example" {
						x.Examples = append(x.Examples, strings.TrimSpace(p.Prose))
					} else {
						x.Guidance = joinProse(p)
					}
				case "example":
					x.Examples = append(x.Examples, strings.TrimSpace(p.Prose))
				}
			}
			x.Statement = strings.Join(stmt, "\n")
			for _, l := range c.Links {
				target := strings.TrimPrefix(l.Href, "#")
				switch l.Rel {
				case "related":
					if lb, ok := labels[target]; ok {
						x.Related = append(x.Related, lb)
					}
				case "reference", "external_reference":
					if title, ok := resources[target]; ok {
						x.Refs = append(x.Refs, Ref{Source: title, Text: strings.TrimSpace(l.Text)})
					}
				}
			}
			out = append(out, x)
			walk(c.Controls, x.ID)
		}
	}
	for _, g := range doc.Catalog.Groups {
		fam := Control{ID: groupLabel(g.ID), OSCALID: g.ID, Kind: "family", Title: strings.TrimSpace(g.Title), Order: ord}
		ord++
		for _, p := range g.Parts {
			if p.Name == "overview" {
				fam.Statement = strings.TrimSpace(p.Prose)
			}
		}
		out = append(out, fam)
		walk(g.Controls, fam.ID)
	}
	return out, nil
}

// ParseProfile returns the control ids a profile (e.g. a baseline) includes.
func ParseProfile(data []byte) ([]string, error) {
	var doc struct {
		Profile struct {
			Imports []struct {
				IncludeControls []struct {
					WithIDs []string `json:"with-ids"`
				} `json:"include-controls"`
			} `json:"imports"`
		} `json:"profile"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse OSCAL profile: %w", err)
	}
	var ids []string
	for _, im := range doc.Profile.Imports {
		for _, ic := range im.IncludeControls {
			ids = append(ids, ic.WithIDs...)
		}
	}
	return ids, nil
}

func withdrawn(props []prop) bool {
	for _, p := range props {
		if p.Name == "status" && (p.Value == "withdrawn" || p.Value == "moved") {
			return true
		}
	}
	return false
}

// renderStatement writes a statement and its nested items one per line,
// indented two spaces per level, with item labels ("a.", "1.").
func renderStatement(p part, depth int, params map[string]param) []string {
	var lines []string
	text := strings.TrimSpace(fillParams(p.Prose, params))
	label := ""
	for _, pr := range p.Props {
		if pr.Name == "label" {
			label = pr.Value
		}
	}
	if text != "" || label != "" {
		lines = append(lines, strings.Repeat("  ", depth)+strings.TrimSpace(label+" "+text))
	}
	next := depth
	if text != "" || label != "" {
		next = depth + 1
	}
	for _, sp := range p.Parts {
		if sp.Name == "item" || sp.Name == "statement" {
			lines = append(lines, renderStatement(sp, next, params)...)
		}
	}
	return lines
}

func joinProse(p part) string {
	var b []string
	if s := strings.TrimSpace(p.Prose); s != "" {
		b = append(b, s)
	}
	for _, sp := range p.Parts {
		if s := joinProse(sp); s != "" {
			b = append(b, s)
		}
	}
	return strings.Join(b, "\n\n")
}

var insertRE = regexp.MustCompile(`\{\{\s*insert:\s*param,\s*([^}\s]+)\s*\}\}`)

// fillParams renders parameter placeholders the way NIST prints them:
// [Assignment: …] or [Selection: a; b].
func fillParams(s string, params map[string]param) string {
	return insertRE.ReplaceAllStringFunc(s, func(m string) string {
		id := insertRE.FindStringSubmatch(m)[1]
		p, ok := params[id]
		if !ok {
			return "[Assignment: organization-defined value]"
		}
		if p.Select != nil && len(p.Select.Choice) > 0 {
			choices := make([]string, len(p.Select.Choice))
			for i, c := range p.Select.Choice {
				choices[i] = fillParams(c, params)
			}
			kind := "Selection"
			if p.Select.HowMany == "one-or-more" {
				kind = "Selection (one or more)"
			}
			return "[" + kind + ": " + strings.Join(choices, "; ") + "]"
		}
		label := p.Label
		if label == "" && len(p.Guidelines) > 0 {
			label = strings.TrimSuffix(strings.TrimSpace(p.Guidelines[0].Prose), ";")
		}
		if label == "" {
			label = "organization-defined value"
		}
		return "[Assignment: organization-defined " + label + "]"
	})
}
