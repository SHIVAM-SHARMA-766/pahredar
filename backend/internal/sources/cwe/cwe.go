// Package cwe downloads CWE names from MITRE's research view (CWE-1000).
package cwe

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

const feedURL = "https://cwe.mitre.org/data/csv/1000.csv.zip"

type Weakness struct {
	ID          string // CWE-79
	Name        string
	Description string
	Abstraction string
	Extended    string
	Likelihood  string
	Consequence []Consequence
	Mitigation  []Mitigation
	Observed    []Observed
	Related     []Related
}

// Consequence is a Common-Consequences entry (what an exploit affects).
type Consequence struct {
	Scopes  []string `json:"scopes"`
	Impacts []string `json:"impacts"`
	Note    string   `json:"note,omitempty"`
}

// Mitigation is a Potential-Mitigations entry.
type Mitigation struct {
	Phase       string `json:"phase,omitempty"`
	Description string `json:"description"`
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

// Fetch returns every weakness in the view. The zip holds one CSV whose first
// two columns are "CWE-ID" (a bare number) and "Name".
func Fetch(ctx context.Context, c *http.Client) ([]Weakness, error) {
	resp, err := fetch.Get(ctx, c, feedURL, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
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
	return parse(f)
}

func parse(r io.Reader) ([]Weakness, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	header, err := cr.Read()
	if err != nil {
		return nil, err
	}
	if len(header) < 2 || header[0] != "CWE-ID" || header[1] != "Name" {
		return nil, fmt.Errorf("unexpected CWE header %q", header)
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.TrimSpace(h)] = i
	}
	get := func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	var out []Weakness
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		id, name := strings.TrimSpace(rec[0]), strings.TrimSpace(rec[1])
		if id == "" || name == "" {
			continue
		}
		out = append(out, Weakness{
			ID: "CWE-" + id, Name: name,
			Description: get(rec, "Description"),
			Abstraction: get(rec, "Weakness Abstraction"),
			Extended:    get(rec, "Extended Description"),
			Likelihood:  get(rec, "Likelihood of Exploit"),
			Consequence: parseConsequences(get(rec, "Common Consequences")),
			Mitigation:  parseMitigations(get(rec, "Potential Mitigations")),
			Observed:    parseObserved(get(rec, "Observed Examples")),
			Related:     parseRelated(get(rec, "Related Weaknesses")),
		})
	}
	return out, nil
}

// MITRE packs structured fields as "::KEY:value:KEY:value::KEY:value...". Entries
// are split on "::"; within an entry, known KEY: markers delimit the values.

func splitEntries(field string) []string {
	s := strings.TrimPrefix(strings.TrimSpace(field), "::")
	s = strings.TrimSuffix(s, "::")
	if s == "" {
		return nil
	}
	return strings.Split(s, "::")
}

// entryKV splits one entry into key→[]values using the given known keys, which
// may contain spaces. A value runs until the next known key marker.
func entryKV(entry string, keys []string) map[string][]string {
	out := map[string][]string{}
	quoted := make([]string, len(keys))
	for i, k := range keys {
		quoted[i] = regexp.QuoteMeta(k)
	}
	re := regexp.MustCompile(`(?:^|:)(` + strings.Join(quoted, "|") + `):`)
	m := re.FindAllStringSubmatchIndex(entry, -1)
	for i, idx := range m {
		key := entry[idx[2]:idx[3]]
		valStart := idx[1]
		valEnd := len(entry)
		if i+1 < len(m) {
			valEnd = m[i+1][0]
		}
		val := strings.TrimSpace(strings.Trim(entry[valStart:valEnd], ":"))
		if val != "" {
			out[key] = append(out[key], val)
		}
	}
	return out
}

func parseConsequences(field string) []Consequence {
	var out []Consequence
	for _, e := range splitEntries(field) {
		kv := entryKV(e, []string{"SCOPE", "IMPACT", "NOTE", "LIKELIHOOD"})
		if len(kv["SCOPE"]) == 0 && len(kv["IMPACT"]) == 0 {
			continue
		}
		c := Consequence{Scopes: kv["SCOPE"], Impacts: kv["IMPACT"]}
		if len(kv["NOTE"]) > 0 {
			c.Note = clip(kv["NOTE"][0], 400)
		}
		out = append(out, c)
	}
	return out
}

func parseMitigations(field string) []Mitigation {
	var out []Mitigation
	for _, e := range splitEntries(field) {
		kv := entryKV(e, []string{"PHASE", "STRATEGY", "DESCRIPTION", "EFFECTIVENESS", "EFFECTIVENESS NOTES"})
		if len(kv["DESCRIPTION"]) == 0 {
			continue
		}
		m := Mitigation{Description: clip(kv["DESCRIPTION"][0], 600)}
		if len(kv["PHASE"]) > 0 {
			m.Phase = strings.Join(kv["PHASE"], ", ")
		}
		out = append(out, m)
	}
	return out
}

func parseObserved(field string) []Observed {
	var out []Observed
	for _, e := range splitEntries(field) {
		kv := entryKV(e, []string{"REFERENCE", "DESCRIPTION", "LINK"})
		if len(kv["REFERENCE"]) == 0 {
			continue
		}
		o := Observed{Reference: kv["REFERENCE"][0]}
		if len(kv["DESCRIPTION"]) > 0 {
			o.Description = clip(kv["DESCRIPTION"][0], 300)
		}
		out = append(out, o)
	}
	return out
}

func parseRelated(field string) []Related {
	var out []Related
	seen := map[string]bool{}
	for _, e := range splitEntries(field) {
		kv := entryKV(e, []string{"NATURE", "CWE ID", "VIEW ID", "ORDINAL", "CHAIN ID"})
		if len(kv["NATURE"]) == 0 || len(kv["CWE ID"]) == 0 {
			continue
		}
		// Keep the research view (1000) relations only, deduped.
		if len(kv["VIEW ID"]) > 0 && kv["VIEW ID"][0] != "1000" {
			continue
		}
		r := Related{Nature: kv["NATURE"][0], CWE: "CWE-" + kv["CWE ID"][0]}
		key := r.Nature + r.CWE
		if !seen[key] {
			seen[key] = true
			out = append(out, r)
		}
	}
	return out
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}
